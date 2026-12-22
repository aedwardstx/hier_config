#!/usr/bin/env python3
"""Zero-dependency stdlib AST codegen for NeutralConfig JSON Schema and TypedDicts.

Parses ``crates/hier_config_ir/src/*.rs`` directly (single source of truth) and
generates:
  1. ``schemas/neutral_config.v1.schema.json`` (Draft 2020-12, 100%
     ``additionalProperties: false`` except ``NeutralConfig.custom``)
  2. ``hier_config/experimental/_neutral_typed_dicts.py`` (strict stdlib
     ``TypedDict`` + ``Literal`` definitions for 100% of Ring 1 types)

Run with ``--check`` in CI/lint to fail on any drift.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
IR_SRC_DIR = REPO_ROOT / "crates" / "hier_config_ir" / "src"
SCHEMA_OUT = REPO_ROOT / "schemas" / "neutral_config.v1.schema.json"
TYPED_DICTS_OUT = REPO_ROOT / "hier_config" / "experimental" / "_neutral_typed_dicts.py"

EXCLUDED_FILES = frozenset(
    {
        "catalog.rs",
        "codec.rs",
        "device.rs",
        "json_schema.rs",
        "lib.rs",
        "merge.rs",
        "residual.rs",
        "secret.rs",
        "semantic_diff.rs",
        "structure_graph.rs",
        "validate.rs",
        "vendor_ext.rs",
        "vlan_set.rs",
    },
)

PRIMITIVE_JSON_TYPES: dict[str, dict[str, object]] = {
    "bool": {"type": "boolean"},
    "String": {"type": "string"},
    "str": {"type": "string"},
    "u8": {"type": "integer", "minimum": 0, "maximum": 255},
    "u16": {"type": "integer", "minimum": 0, "maximum": 65535},
    "u32": {"type": "integer", "minimum": 0, "maximum": 4294967295},
    "u64": {"type": "integer", "minimum": 0},
    "usize": {"type": "integer", "minimum": 0},
    "i8": {"type": "integer", "minimum": -128, "maximum": 127},
    "i16": {"type": "integer", "minimum": -32768, "maximum": 32767},
    "i32": {"type": "integer"},
    "i64": {"type": "integer"},
    "f32": {"type": "number"},
    "f64": {"type": "number"},
    "IpAddr": {"type": "string"},
    "Ipv4Addr": {"type": "string"},
    "Ipv6Addr": {"type": "string"},
    "Ipv4Prefix": {"type": "string"},
    "Ipv6Prefix": {"type": "string"},
    "IpPrefix": {"type": "string"},
    "SecretValue": {"type": "string"},
    "VlanSet": {
        "type": "array",
        "items": {"type": "integer", "minimum": 1, "maximum": 4094},
    },
    "SharedStr": {"type": "string"},
    "SharedStrSet": {"type": "array", "items": {"type": "string"}},
    "Value": {"type": "object", "additionalProperties": True},
}

PRIMITIVE_PY_TYPES: dict[str, str] = {
    "bool": "bool",
    "String": "str",
    "str": "str",
    "u8": "int",
    "u16": "int",
    "u32": "int",
    "u64": "int",
    "usize": "int",
    "i8": "int",
    "i16": "int",
    "i32": "int",
    "i64": "int",
    "f32": "float",
    "f64": "float",
    "IpAddr": "str",
    "Ipv4Addr": "str",
    "Ipv6Addr": "str",
    "Ipv4Prefix": "str",
    "Ipv6Prefix": "str",
    "IpPrefix": "str",
    "SecretValue": "str",
    "VlanSet": "list[int]",
    "SharedStr": "str",
    "SharedStrSet": "list[str]",
    "Value": "object",
}

BACKWARD_COMPAT_ALIASES: tuple[tuple[str, str], ...] = (
    ("AclEntryDict", "AclLineDict"),
    ("InterfaceMulticastDict", "InterfaceMulticastConfigDict"),
    ("InterfaceSecurityDict", "InterfaceSecurityConfigDict"),
    ("InterfaceServicesDict", "InterfaceServicesConfigDict"),
    ("Layer3InterfaceDict", "Layer3InterfaceConfigDict"),
    ("VlanConfigDict", "NeutralVlanDict"),
    ("VrfConfigDict", "NeutralVrfDict"),
)


@dataclass(frozen=True)
class FieldDef:
    """Single parsed Rust struct field."""

    name: str
    rust_type: str
    has_default: bool
    is_optional: bool
    doc: str = ""
    rename: str | None = None

    @property
    def wire_name(self) -> str:
        """JSON wire key name."""
        return self.rename if self.rename is not None else self.name


@dataclass(frozen=True)
class StructDef:
    """Parsed Rust ``pub struct`` definition."""

    name: str
    fields: tuple[FieldDef, ...]
    type_params: tuple[str, ...] = ()
    doc: str = ""


@dataclass(frozen=True)
class VariantDef:
    """Single parsed Rust enum variant."""

    name: str
    kind: str  # "unit" | "tuple" | "struct"
    payload_types: tuple[str, ...] = ()
    fields: tuple[FieldDef, ...] = ()
    rename: str | None = None


@dataclass(frozen=True)
class EnumDef:
    """Parsed Rust ``pub enum`` definition."""

    name: str
    variants: tuple[VariantDef, ...]
    rename_all: str | None = None
    tag: str | None = None
    content: str | None = None
    doc: str = ""


def _empty_struct_map() -> dict[str, StructDef]:
    return {}


def _empty_enum_map() -> dict[str, EnumDef]:
    return {}


def _empty_str_map() -> dict[str, str]:
    return {}


@dataclass
class IrCatalog:
    """All Ring 1 types parsed from ``crates/hier_config_ir/src/*.rs``."""

    structs: dict[str, StructDef] = field(default_factory=_empty_struct_map)
    enums: dict[str, EnumDef] = field(default_factory=_empty_enum_map)
    type_aliases: dict[str, str] = field(default_factory=_empty_str_map)


def to_snake_case(name: str) -> str:
    """Convert CamelCase Rust identifier to serde ``snake_case``."""
    step1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", step1).lower()


def strip_rust_comments(text: str) -> str:
    """Remove non-doc ``//`` comments and ``/* ... */`` block comments."""
    no_block = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    lines: list[str] = []
    for line in no_block.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("//") and not stripped.startswith("///"):
            continue
        lines.append(line)
    return "\n".join(lines)


def _find_matching_brace(text: str, open_idx: int) -> int:
    """Return index of matching ``}`` for ``{`` at ``open_idx``."""
    depth = 0
    idx = open_idx
    n = len(text)
    in_str = False
    while idx < n:
        ch = text[idx]
        if not in_str and text.startswith("//", idx):
            nl = text.find("\n", idx)
            idx = n if nl == -1 else nl + 1
            continue
        if ch == '"' and (idx == 0 or text[idx - 1] != "\\"):
            in_str = not in_str
        elif not in_str:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return idx
        idx += 1
    msg = f"Unmatched '{{' at offset {open_idx}"
    raise ValueError(msg)


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split ``text`` on ``sep`` outside comments, strings, and bracket groups."""
    parts: list[str] = []
    depth = 0
    in_str = False
    start = 0
    idx = 0
    n = len(text)
    while idx < n:
        ch = text[idx]
        if not in_str and text.startswith("//", idx):
            nl = text.find("\n", idx)
            idx = n if nl == -1 else nl + 1
            continue
        if ch == '"' and (idx == 0 or text[idx - 1] != "\\"):
            in_str = not in_str
            idx += 1
            continue
        if in_str:
            idx += 1
            continue
        if ch in "<([{":
            depth += 1
        elif ch in ">)]}":
            depth = max(0, depth - 1)
        elif ch == sep and depth == 0:
            part = text[start:idx].strip()
            if part:
                parts.append(part)
            start = idx + 1
        idx += 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_serde_attr_kv(attrs: str) -> dict[str, str]:
    """Extract key=value string pairs from ``#[serde(...)]`` attributes."""
    result: dict[str, str] = {}
    for match in re.finditer(r"#\[serde\(([^)]*)\)\]", attrs):
        body = match.group(1)
        for kv in re.finditer(r'(\w+)\s*=\s*"([^"]*)"', body):
            result[kv.group(1)] = kv.group(2)
        if re.search(r"\bdefault\b", body):
            result["default"] = "true"
    return result


def _parse_fields(body: str) -> tuple[FieldDef, ...]:
    """Parse named ``pub field: Type`` declarations from a struct or variant body."""
    fields: list[FieldDef] = []
    for raw_item in _split_top_level(body, ","):
        item = raw_item.strip()
        if not item:
            continue
        # Strip doc comments and single/multi-line `#[...]` attributes before matching `pub field: Type`.
        no_docs = "\n".join(
            line for line in item.splitlines() if not line.lstrip().startswith("///")
        )
        no_attrs = re.sub(r"#\[[^\]]*\]", "", no_docs, flags=re.DOTALL)
        code = " ".join(no_attrs.split())
        match = re.match(
            r"^(?:pub\s+)?(\w+)\s*:\s*([^=]+?)(?:\s*=\s*.+)?$",
            code,
        )
        if not match:
            continue
        fname = match.group(1)
        ftype = match.group(2).strip()
        doc_lines = [
            line.lstrip()[3:].strip()
            for line in item.splitlines()
            if line.lstrip().startswith("///")
        ]
        serde_kv = _extract_serde_attr_kv(item)
        is_opt = ftype.startswith("Option<")
        has_default = "default" in serde_kv
        fields.append(
            FieldDef(
                name=fname,
                rust_type=ftype,
                has_default=has_default,
                is_optional=is_opt,
                doc=" ".join(doc_lines),
                rename=serde_kv.get("rename"),
            ),
        )
    return tuple(fields)


def _parse_enum_variants(body: str) -> tuple[VariantDef, ...]:
    """Parse Rust enum variants (unit, tuple, or struct)."""
    variants: list[VariantDef] = []
    for raw_item in _split_top_level(body, ","):
        item = raw_item.strip()
        if not item:
            continue
        serde_kv = _extract_serde_attr_kv(item)
        # Strip doc comments and attributes before variant identifier.
        cleaned_lines = [
            line
            for line in item.splitlines()
            if not line.lstrip().startswith(("///", "#["))
        ]
        cleaned = " ".join(" ".join(cleaned_lines).split())
        if not cleaned:
            continue
        struct_m = re.match(r"^(\w+)\s*\{(.*)\}$", cleaned, flags=re.DOTALL)
        if struct_m:
            variants.append(
                VariantDef(
                    name=struct_m.group(1),
                    kind="struct",
                    fields=_parse_fields(struct_m.group(2)),
                    rename=serde_kv.get("rename"),
                ),
            )
            continue
        tuple_m = re.match(r"^(\w+)\s*\((.*)\)$", cleaned, flags=re.DOTALL)
        if tuple_m:
            payloads = tuple(
                " ".join(p.split()) for p in _split_top_level(tuple_m.group(2), ",")
            )
            variants.append(
                VariantDef(
                    name=tuple_m.group(1),
                    kind="tuple",
                    payload_types=payloads,
                    rename=serde_kv.get("rename"),
                ),
            )
            continue
        unit_m = re.match(r"^(\w+)(?:\s*=\s*[^,]+)?$", cleaned)
        if unit_m:
            variants.append(
                VariantDef(
                    name=unit_m.group(1),
                    kind="unit",
                    rename=serde_kv.get("rename"),
                ),
            )
    return tuple(variants)


def _parse_bgp_peer_macro(text: str, catalog: IrCatalog) -> None:
    """Expand ``define_bgp_peer_struct!`` invocations in ``routing.rs``."""
    common_fields = _extract_bgp_macro_common_fields(text)
    if not common_fields:
        return
    for inv in re.finditer(r"define_bgp_peer_struct!\s*\(", text):
        inv_body = _extract_paren_group(text, inv.end())
        sm = re.search(r"pub struct (\w+)\s*\{", inv_body)
        if not sm:
            continue
        se = _find_matching_brace(inv_body, sm.end() - 1)
        extra_fields = _parse_fields(inv_body[sm.end() : se])
        all_fields = extra_fields[:1] + common_fields + extra_fields[1:]
        catalog.structs[sm.group(1)] = StructDef(
            name=sm.group(1),
            fields=all_fields,
        )


def _extract_bgp_macro_common_fields(text: str) -> tuple[FieldDef, ...]:
    """Extract shared fields from the ``define_bgp_peer_struct!`` template."""
    macro_m = re.search(r"macro_rules!\s+define_bgp_peer_struct\s*\{", text)
    if not macro_m:
        return ()
    macro_end = _find_matching_brace(text, macro_m.end() - 1)
    macro_body = text[macro_m.end() : macro_end]
    struct_m = re.search(r"pub struct \$name\s*\{", macro_body)
    if not struct_m:
        return ()
    struct_end = _find_matching_brace(macro_body, struct_m.end() - 1)
    cleaned = macro_body[struct_m.end() : struct_end]
    for pat in (
        r"\$\(\s*#\[\$\w+:meta\]\s*\)\*\s*pub \$\w+:\s*\$\w+,",
        r"\$\(\s*\$\(\s*#\[\$\w+\]\s*\)\*\s*pub \$\w+:\s*\$\w+,\s*\)\*",
        r"\$\(\s*#\[\$\w+\]\s*\)\*\s*pub \$\w+:\s*\$\w+,",
    ):
        cleaned = re.sub(pat, "", cleaned)
    return _parse_fields(cleaned)


def _extract_paren_group(text: str, start: int) -> str:
    """Return substring from ``start`` up to the matching closing ``)``."""
    depth = 1
    idx = start
    while idx < len(text) and depth > 0:
        if text[idx] == "(":
            depth += 1
        elif text[idx] == ")":
            depth -= 1
        idx += 1
    return text[start : idx - 1]


def parse_ir_sources(src_dir: Path = IR_SRC_DIR) -> IrCatalog:
    """Parse all Ring 1 Rust source files in ``src_dir`` into an :class:`IrCatalog`."""
    catalog = IrCatalog()
    for path in sorted(src_dir.glob("*.rs")):
        if path.name in EXCLUDED_FILES:
            continue
        text = strip_rust_comments(path.read_text(encoding="utf-8"))

        if path.name == "routing.rs":
            _parse_bgp_peer_macro(text, catalog)

        # Parse pub type aliases (e.g. pub type AclLine = AclEntry<Ipv4Prefix>;)
        for alias_m in re.finditer(
            r"^\s*pub type (\w+)\s*=\s*([^;]+);",
            text,
            flags=re.MULTILINE,
        ):
            catalog.type_aliases[alias_m.group(1)] = " ".join(
                alias_m.group(2).split(),
            )

        # Parse pub struct & pub enum declarations (plus private `<Name>Wire` serde helpers).
        decl_pat = re.compile(
            r"((?:^\s*(?:///[^\n]*|#\[[^\]]*\])\n)*)"
            r"^\s*(?:pub\s+)?(struct|enum) (\w+)(?:<([^>]+)>)?\s*\{",
            flags=re.MULTILINE,
        )
        for m in decl_pat.finditer(text):
            attrs, kind, name, generics = m.groups()
            is_pub = bool(re.search(r"^\s*pub\s+", m.group(0), flags=re.MULTILINE))
            if not is_pub:
                if kind == "struct" and name.endswith("Wire") and "Deserialize" in attrs:
                    name = name[: -len("Wire")]
                else:
                    continue
            elif "Deserialize" not in attrs and name != "NeutralConfig":
                continue
            body_start = m.end()
            body_end = _find_matching_brace(text, body_start - 1)
            body = text[body_start:body_end]
            doc = " ".join(
                line.lstrip()[3:].strip()
                for line in attrs.splitlines()
                if line.lstrip().startswith("///")
            )
            if kind == "struct":
                tparams = (
                    tuple(p.strip().split(":")[0].strip() for p in generics.split(","))
                    if generics
                    else ()
                )
                catalog.structs[name] = StructDef(
                    name=name,
                    fields=_parse_fields(body),
                    type_params=tparams,
                    doc=doc,
                )
            else:
                serde_kv = _extract_serde_attr_kv(attrs)
                catalog.enums[name] = EnumDef(
                    name=name,
                    variants=_parse_enum_variants(body),
                    rename_all=serde_kv.get("rename_all"),
                    tag=serde_kv.get("tag"),
                    content=serde_kv.get("content"),
                    doc=doc,
                )
    return catalog


def _strip_rust_path(ty: str) -> str:
    """Normalize ``crate::routing::BgpMaximumPrefix`` -> ``BgpMaximumPrefix``."""
    ty = ty.strip()
    if "<" in ty:
        outer, inner = ty.split("<", 1)
        outer = outer.rsplit("::", 1)[-1].strip()
        return f"{outer}<{inner}"
    return ty.rsplit("::", 1)[-1].strip()


def _unwrap_generic(ty: str, wrapper: str) -> str | None:
    """If ``ty`` is ``wrapper<Inner>``, return ``Inner``."""
    norm = _strip_rust_path(ty)
    prefix = f"{wrapper}<"
    if norm.startswith(prefix) and norm.endswith(">"):
        return norm[len(prefix) : -1].strip()
    return None


def _resolve_type(
    ty: str,
    catalog: IrCatalog,
    subst: dict[str, str] | None = None,
) -> str:
    """Resolve type parameters and transparent wrappers (``Option``, ``Box``, ``Arc``)."""
    norm = _strip_rust_path(ty)
    if subst and norm in subst:
        norm = _strip_rust_path(subst[norm])
    if norm in catalog.structs or norm in catalog.enums:
        return norm
    if norm in catalog.type_aliases:
        return _resolve_type(catalog.type_aliases[norm], catalog, subst)
    return norm


def _monomorphized_name(name: str, args: list[str]) -> str:
    """Map generic instantiation (e.g. ``AclEntry<Ipv4Prefix>``) to a clean name."""
    if name == "AclEntry" and args == ["Ipv4Prefix"]:
        return "AclLine"
    if name == "AclEntry" and args == ["Ipv6Prefix"]:
        return "Ipv6AclLine"
    return f"{name}_{'_'.join(args)}"


def _ensure_monomorphized(
    base_name: str,
    args: list[str],
    catalog: IrCatalog,
) -> str:
    """Instantiate a generic struct like ``AclEntry<Ipv4Prefix>`` into ``catalog``."""
    mono = _monomorphized_name(base_name, args)
    if mono in catalog.structs:
        return mono
    tmpl = catalog.structs[base_name]
    subst = dict(zip(tmpl.type_params, args, strict=False))
    new_fields = tuple(
        FieldDef(
            name=f.name,
            rust_type=_substitute_type(f.rust_type, subst),
            has_default=f.has_default,
            is_optional=f.is_optional,
            doc=f.doc,
            rename=f.rename,
        )
        for f in tmpl.fields
    )
    catalog.structs[mono] = StructDef(name=mono, fields=new_fields, doc=tmpl.doc)
    return mono


def _substitute_type(ty: str, subst: dict[str, str]) -> str:
    """Substitute type parameter identifiers inside a Rust type expression."""
    out = ty
    for k, v in subst.items():
        out = re.sub(rf"\b{re.escape(k)}\b", v, out)
    return out


def _unwrap_any(norm: str, wrappers: tuple[str, ...]) -> str | None:
    """Return inner type if ``norm`` matches any generic wrapper in ``wrappers``."""
    for wrapper in wrappers:
        inner = _unwrap_generic(norm, wrapper)
        if inner is not None:
            return inner
    return None


def _unwrap_map_value(norm: str) -> str | None:
    """Return map value type for ``BTreeMap<K, V>``, ``HashMap<K, V>``, or ``CatalogMap<V>``."""
    cat_inner = _unwrap_generic(norm, "CatalogMap")
    if cat_inner is not None:
        return cat_inner
    map_inner = _unwrap_any(norm, ("BTreeMap", "HashMap"))
    if map_inner is not None:
        parts = _split_top_level(map_inner, ",")
        if len(parts) == 2:
            return parts[1]
    return None


def _try_monomorphize(norm: str, catalog: IrCatalog) -> str | None:
    """Monomorphize a generic struct instantiation like ``AclEntry<Ipv4Prefix>``."""
    if "<" in norm and norm.endswith(">"):
        base, inner = norm.split("<", 1)
        args = [_strip_rust_path(a) for a in _split_top_level(inner[:-1], ",")]
        if base in catalog.structs:
            return _ensure_monomorphized(base, args, catalog)
    return None


def _collect_reachable(
    rust_type: str,
    catalog: IrCatalog,
    seen: set[str],
) -> None:
    """Recursively collect all struct and enum names reachable from ``rust_type``."""
    norm = _resolve_type(rust_type, catalog)
    wrapped = _unwrap_any(norm, ("Option", "Box", "Arc", "Vec", "BTreeSet"))
    if wrapped is not None:
        _collect_reachable(wrapped, catalog, seen)
        return
    map_val = _unwrap_map_value(norm)
    if map_val is not None:
        _collect_reachable(map_val, catalog, seen)
        return
    if norm.startswith("(") and norm.endswith(")"):
        for part in _split_top_level(norm[1:-1], ","):
            _collect_reachable(part, catalog, seen)
        return
    mono = _try_monomorphize(norm, catalog)
    if mono is not None:
        _collect_reachable(mono, catalog, seen)
        return
    _collect_named_type(norm, catalog, seen)


def _collect_named_type(norm: str, catalog: IrCatalog, seen: set[str]) -> None:
    """Traverse fields/variants of a concrete named struct or enum."""
    if norm in seen or norm in PRIMITIVE_JSON_TYPES:
        return
    if norm in catalog.structs:
        seen.add(norm)
        for f in catalog.structs[norm].fields:
            _collect_reachable(f.rust_type, catalog, seen)
    elif norm in catalog.enums:
        seen.add(norm)
        for v in catalog.enums[norm].variants:
            for pt in v.payload_types:
                _collect_reachable(pt, catalog, seen)
            for f in v.fields:
                _collect_reachable(f.rust_type, catalog, seen)


def rust_type_to_json_schema(
    rust_type: str,
    catalog: IrCatalog,
) -> dict[str, object]:
    """Convert a Rust field type expression to a Draft 2020-12 JSON Schema object."""
    norm = _resolve_type(rust_type, catalog)
    transparent = _unwrap_any(norm, ("Option", "Box", "Arc"))
    if transparent is not None:
        return rust_type_to_json_schema(transparent, catalog)
    seq_inner = _unwrap_any(norm, ("Vec", "BTreeSet"))
    if seq_inner is not None:
        return {"type": "array", "items": rust_type_to_json_schema(seq_inner, catalog)}
    map_val = _unwrap_map_value(norm)
    if map_val is not None:
        if _strip_rust_path(map_val) == "Value":
            return {"type": "object", "additionalProperties": True}
        return {
            "type": "object",
            "additionalProperties": rust_type_to_json_schema(map_val, catalog),
        }
    return _leaf_type_to_json_schema(norm, catalog)


def _leaf_type_to_json_schema(norm: str, catalog: IrCatalog) -> dict[str, object]:
    """Convert tuple, generic struct, primitive, or named type to JSON Schema."""
    if norm.startswith("(") and norm.endswith(")"):
        parts = _split_top_level(norm[1:-1], ",")
        return {
            "type": "array",
            "prefixItems": [rust_type_to_json_schema(p, catalog) for p in parts],
            "minItems": len(parts),
            "maxItems": len(parts),
        }
    mono = _try_monomorphize(norm, catalog)
    if mono is not None:
        return {"$ref": f"#/$defs/{mono}"}
    if norm in PRIMITIVE_JSON_TYPES:
        return dict(PRIMITIVE_JSON_TYPES[norm])
    if norm in catalog.structs or norm in catalog.enums:
        return {"$ref": f"#/$defs/{norm}"}
    return {"type": "string"}


def _variant_wire_name(variant: VariantDef, rename_all: str | None) -> str:
    """Compute serde JSON wire tag/string for an enum variant."""
    if variant.rename is not None:
        return variant.rename
    if rename_all == "snake_case":
        return to_snake_case(variant.name)
    if rename_all == "lowercase":
        return variant.name.lower()
    return variant.name


def _variant_fields_schema(
    fields: tuple[FieldDef, ...],
    catalog: IrCatalog,
    extra_props: dict[str, object] | None = None,
    extra_req: list[str] | None = None,
) -> dict[str, object]:
    """Build a strict JSON Schema object for struct-variant fields."""
    props: dict[str, object] = dict(extra_props) if extra_props else {}
    req: list[str] = list(extra_req) if extra_req else []
    for f in fields:
        props[f.wire_name] = rust_type_to_json_schema(f.rust_type, catalog)
        if not f.has_default and not f.is_optional:
            req.append(f.wire_name)
    obj: dict[str, object] = {
        "type": "object",
        "properties": props,
        "additionalProperties": False,
    }
    if req:
        obj["required"] = req
    return obj


def _variant_to_json_schema(
    v: VariantDef,
    edef: EnumDef,
    catalog: IrCatalog,
) -> dict[str, object]:
    """Build JSON Schema branch for a single enum variant."""
    vname = _variant_wire_name(v, edef.rename_all)
    if edef.tag is not None and edef.content is not None:
        props: dict[str, object] = {edef.tag: {"const": vname}}
        req = [edef.tag]
        if v.kind == "tuple" and len(v.payload_types) == 1:
            props[edef.content] = rust_type_to_json_schema(v.payload_types[0], catalog)
            req.append(edef.content)
        return {
            "type": "object",
            "required": req,
            "properties": props,
            "additionalProperties": v.kind not in {"unit", "tuple"},
        }
    if edef.tag is not None:
        return _variant_fields_schema(
            v.fields,
            catalog,
            extra_props={edef.tag: {"const": vname}},
            extra_req=[edef.tag],
        )
    if v.kind == "unit":
        return {"const": vname}
    if v.kind == "tuple" and len(v.payload_types) == 1:
        return {
            "type": "object",
            "required": [vname],
            "properties": {
                vname: rust_type_to_json_schema(v.payload_types[0], catalog),
            },
            "additionalProperties": False,
        }
    return {
        "type": "object",
        "required": [vname],
        "properties": {vname: _variant_fields_schema(v.fields, catalog)},
        "additionalProperties": False,
    }


def _enum_to_json_schema(edef: EnumDef, catalog: IrCatalog) -> dict[str, object]:
    """Generate a JSON Schema definition for a Rust enum."""
    all_unit = all(v.kind == "unit" for v in edef.variants)
    if all_unit and edef.tag is None:
        return {
            "type": "string",
            "enum": [_variant_wire_name(v, edef.rename_all) for v in edef.variants],
        }
    return {
        "oneOf": [_variant_to_json_schema(v, edef, catalog) for v in edef.variants],
    }


def _struct_to_json_schema(sdef: StructDef, catalog: IrCatalog) -> dict[str, object]:
    """Generate a Draft 2020-12 JSON Schema object with ``additionalProperties: false``."""
    props: dict[str, object] = {}
    required: list[str] = []
    for f in sdef.fields:
        props[f.wire_name] = rust_type_to_json_schema(f.rust_type, catalog)
        if not f.has_default and not f.is_optional:
            required.append(f.wire_name)
    out: dict[str, object] = {
        "type": "object",
        "additionalProperties": False,
        "properties": props,
    }
    if required:
        out["required"] = required
    return out


def generate_json_schema(catalog: IrCatalog) -> str:
    """Build the canonical ``schemas/neutral_config.v1.schema.json`` document."""
    reachable: set[str] = set()
    _collect_reachable("NeutralConfig", catalog, reachable)
    reachable.discard("NeutralConfig")

    root_sdef = catalog.structs["NeutralConfig"]
    root_props: dict[str, object] = {}
    for f in root_sdef.fields:
        root_props[f.wire_name] = rust_type_to_json_schema(f.rust_type, catalog)

    defs: dict[str, object] = {}
    for name in sorted(reachable):
        if name in catalog.structs:
            defs[name] = _struct_to_json_schema(catalog.structs[name], catalog)
        elif name in catalog.enums:
            defs[name] = _enum_to_json_schema(catalog.enums[name], catalog)

    doc: dict[str, object] = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://hier-config.readthedocs.io/schemas/neutral_config.v1.schema.json",
        "title": "NeutralConfig",
        "description": (
            "Vendor-neutral declarative network device configuration intent "
            "(Ring 1 IR v1, auto-generated from crates/hier_config_ir/src/*.rs)."
        ),
        "type": "object",
        "additionalProperties": False,
        "properties": root_props,
        "$defs": defs,
    }
    return f"{json.dumps(doc, indent=2)}\n"


def rust_type_to_py_type(rust_type: str, catalog: IrCatalog) -> str:
    """Convert a Rust field type expression to a strict Python type annotation."""
    norm = _resolve_type(rust_type, catalog)
    transparent = _unwrap_any(norm, ("Option", "Box", "Arc"))
    if transparent is not None:
        return rust_type_to_py_type(transparent, catalog)
    seq_inner = _unwrap_any(norm, ("Vec", "BTreeSet"))
    if seq_inner is not None:
        return f"list[{rust_type_to_py_type(seq_inner, catalog)}]"
    map_val = _unwrap_map_value(norm)
    if map_val is not None:
        val_py = (
            "object"
            if _strip_rust_path(map_val) == "Value"
            else rust_type_to_py_type(map_val, catalog)
        )
        return f"dict[str, {val_py}]"
    return _leaf_type_to_py_type(norm, catalog)


def _leaf_type_to_py_type(norm: str, catalog: IrCatalog) -> str:
    """Convert tuple, generic struct, primitive, or named type to Python type string."""
    if norm.startswith("(") and norm.endswith(")"):
        parts = _split_top_level(norm[1:-1], ",")
        inner_py = ", ".join(rust_type_to_py_type(p, catalog) for p in parts)
        return f"tuple[{inner_py}]"
    mono = _try_monomorphize(norm, catalog)
    if mono is not None:
        return f"{mono}Dict"
    if norm in PRIMITIVE_PY_TYPES:
        return PRIMITIVE_PY_TYPES[norm]
    if norm in catalog.structs:
        return f"{norm}Dict"
    if norm in catalog.enums:
        edef = catalog.enums[norm]
        is_unit_enum = all(v.kind == "unit" for v in edef.variants) and edef.tag is None
        return f"{norm}Literal" if is_unit_enum else "dict[str, object]"
    return "str"


def _format_literal_alias(alias_name: str, values: list[str]) -> list[str]:
    """Format a ``TypeAlias = Literal[...]`` respecting 88-char ruff line length."""
    joined = ", ".join(json.dumps(v) for v in values)
    single = f"{alias_name}: TypeAlias = Literal[{joined}]"
    if len(single) <= 88:
        return [single]
    out = [f"{alias_name}: TypeAlias = Literal["]
    out.extend(f"    {json.dumps(v)}," for v in values)
    out.append("]")
    return out


def _format_struct_typed_dict(sdef: StructDef, catalog: IrCatalog) -> list[str]:
    """Format a single ``TypedDict`` class with PEP 8 / ruff spacing."""
    out = [
        "",
        "",
        f"class {sdef.name}Dict(TypedDict, total=False):",
        f'    """Typed dictionary schema for Rust IR ``{sdef.name}``."""',
        "",
    ]
    if not sdef.fields:
        out.append("    pass")
        return out
    out.extend(
        f"    {f.wire_name}: {rust_type_to_py_type(f.rust_type, catalog)}"
        for f in sdef.fields
    )
    return out


def generate_typed_dicts(catalog: IrCatalog) -> str:
    """Build ``hier_config/experimental/_neutral_typed_dicts.py``."""
    reachable: set[str] = set()
    _collect_reachable("NeutralConfig", catalog, reachable)

    lines: list[str] = [
        "# pylint: disable=too-many-lines",
        '"""Auto-generated stdlib TypedDicts for Ring 1 ``NeutralConfig``.',
        "",
        "DO NOT EDIT BY HAND. Regenerate with:",
        "    uv run --no-sync python scripts/generate_neutral_schema.py",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "from typing import Literal, TypeAlias, TypedDict",
        "",
    ]
    exported: list[str] = []

    for name in sorted(reachable):
        edef = catalog.enums.get(name)
        if edef is None or edef.tag is not None:
            continue
        if not all(v.kind == "unit" for v in edef.variants):
            continue
        alias_name = f"{name}Literal"
        values = [_variant_wire_name(v, edef.rename_all) for v in edef.variants]
        lines.extend(_format_literal_alias(alias_name, values))
        exported.append(alias_name)

    for name in sorted(n for n in reachable if n in catalog.structs):
        exported.append(f"{name}Dict")
        lines.extend(_format_struct_typed_dict(catalog.structs[name], catalog))

    lines.extend(("", ""))
    for alias, target in BACKWARD_COMPAT_ALIASES:
        if target in exported:
            lines.append(f"{alias}: TypeAlias = {target}")
            exported.append(alias)

    lines.extend(("", "__all__ = ("))
    lines.extend(f'    "{sym}",' for sym in sorted(set(exported)))
    lines.extend((")", ""))
    return "\n".join(lines)


def run(*, check: bool) -> int:
    """Generate or verify both schema and TypedDict artifacts."""
    catalog = parse_ir_sources()
    schema_text = generate_json_schema(catalog)
    typed_dicts_text = generate_typed_dicts(catalog)

    if check:
        drifted: list[Path] = []
        for path, expected in (
            (SCHEMA_OUT, schema_text),
            (TYPED_DICTS_OUT, typed_dicts_text),
        ):
            if not path.exists() or path.read_text(encoding="utf-8") != expected:
                drifted.append(path)
        if drifted:
            for p in drifted:
                sys.stderr.write(
                    f"DRIFT: {p.relative_to(REPO_ROOT)} is out of sync with "
                    "crates/hier_config_ir/src/*.rs\n",
                )
            sys.stderr.write(
                "Run: uv run --no-sync python scripts/generate_neutral_schema.py\n",
            )
            return 1
        return 0

    SCHEMA_OUT.parent.mkdir(parents=True, exist_ok=True)
    SCHEMA_OUT.write_text(schema_text, encoding="utf-8")
    TYPED_DICTS_OUT.write_text(typed_dicts_text, encoding="utf-8")
    return 0


def main() -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        description="Generate NeutralConfig JSON Schema and stdlib TypedDicts.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify checked-in artifacts match generated output without writing.",
    )
    args = parser.parse_args()
    return run(check=bool(args.check))


if __name__ == "__main__":
    raise SystemExit(main())
