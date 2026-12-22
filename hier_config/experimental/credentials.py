"""Local, offline credential hygiene APIs backed by ``hier_config_codecs``.

Provides vendor-aware raw-secret scanning, equality-preserving keyed
``$HC_HMAC$`` redaction, reversible ``$HC_ENC$`` ChaCha20-HMAC AEAD
encryption/decryption, and a fail-closed ``validate_deployable`` push guard.

All cryptographic operations execute strictly locally using
``LocalKeyedProvider`` with caller-supplied key material—no external KMS or
network communication is performed.
"""

from __future__ import annotations

import json
from typing import cast

from hier_config._hier_config_rust import (
    CredentialDeployError,
    credentials_decrypt_json,
    credentials_encrypt_json,
    credentials_redact_hmac_json,
    credentials_redact_plain_json,
    credentials_scan_json,
    credentials_validate_deployable,
)
from hier_config.models import BaseModel, Platform


class CredentialFinding(BaseModel):
    """Single unredacted secret finding emitted by :func:`scan_credentials`.

    Intentionally omits the raw secret value; ``masked_preview`` shows the
    containing line with every detected secret replaced by ``<REDACTED>``.
    """

    line: int
    start: int
    end: int
    kind: str
    vendor_syntax: str
    masked_preview: str


class CredentialPlaceholder(BaseModel):
    """Location and kind of a credential placeholder token in configuration text."""

    line: int
    start: int
    end: int
    kind: str


class CredentialScanReport(BaseModel):
    """Pre-commit / ingestion secret scan and deployability report."""

    clean: bool
    deployable: bool
    raw_secret_count: int
    placeholder_count: int
    findings: tuple[CredentialFinding, ...]
    placeholders: tuple[CredentialPlaceholder, ...]
    category_counts: tuple[tuple[str, int], ...]
    redaction_policy_version: str


class RedactionResult(BaseModel):
    """Result of :func:`redact_credentials` or :func:`redact_credentials_plain`."""

    redacted_text: str
    secrets_redacted: int
    category_counts: tuple[tuple[str, int], ...]
    redaction_policy_version: str
    key_version: int | None


class EncryptionResult(BaseModel):
    """Result of :func:`encrypt_credentials`."""

    encrypted_text: str
    secrets_encrypted: int
    category_counts: tuple[tuple[str, int], ...]
    redaction_policy_version: str
    key_version: int


class DecryptionResult(BaseModel):
    """Result of :func:`decrypt_credentials`.

    ``__repr__`` redacts ``decrypted_text`` so hydrated configurations do not
    leak into logs or tracebacks.
    """

    decrypted_text: str
    secrets_decrypted: int

    def __repr__(self) -> str:
        """Return a non-disclosing representation of the decryption result."""
        return (
            "DecryptionResult(decrypted_text='<REDACTED>', "
            f"secrets_decrypted={self.secrets_decrypted})"
        )


def _platform_name(platform: Platform | str) -> str:
    if isinstance(platform, Platform):
        return platform.name
    return platform


def _parse_category_counts(raw: object) -> tuple[tuple[str, int], ...]:
    if not isinstance(raw, dict):
        msg = "expected category_counts object in native credential payload"
        raise TypeError(msg)
    mapping = cast("dict[object, object]", raw)
    items: list[tuple[str, int]] = []
    for key, value in mapping.items():
        if (
            not isinstance(key, str)
            or isinstance(value, bool)
            or not isinstance(value, int)
        ):
            msg = "expected str -> int entries in category_counts"
            raise TypeError(msg)
        items.append((key, value))
    return tuple(items)


def _expect_dict(raw: object) -> dict[str, object]:
    if not isinstance(raw, dict):
        msg = "expected JSON object from native credential binding"
        raise TypeError(msg)
    mapping = cast("dict[object, object]", raw)
    return {str(k): v for k, v in mapping.items()}


def _expect_list_of_dicts(raw: object) -> list[dict[str, object]]:
    if not isinstance(raw, list):
        msg = "expected JSON list from native credential binding"
        raise TypeError(msg)
    items = cast("list[object]", raw)
    return [_expect_dict(item) for item in items]


def _expect_str(raw: object) -> str:
    if not isinstance(raw, str):
        msg = "expected string field in native credential payload"
        raise TypeError(msg)
    return raw


def _expect_int(raw: object) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        msg = "expected integer field in native credential payload"
        raise TypeError(msg)
    return raw


def _expect_bool(raw: object) -> bool:
    if not isinstance(raw, bool):
        msg = "expected boolean field in native credential payload"
        raise TypeError(msg)
    return raw


def scan_credentials(text: str, platform: Platform | str) -> CredentialScanReport:
    """Scan configuration text for unredacted secrets and placeholder tokens.

    Parameters
    ----------
    text:
        Raw or redacted device configuration text.
    platform:
        Target platform (e.g. ``Platform.CISCO_IOS`` or ``"cisco_ios"``).

    Returns
    -------
    CredentialScanReport
        Structured findings (line, kind, vendor syntax, masked preview) and
        placeholder locations without exposing raw secret values.

    """
    payload = _expect_dict(
        json.loads(credentials_scan_json(text, _platform_name(platform)))
    )
    findings = tuple(
        CredentialFinding(
            line=_expect_int(item["line"]),
            start=_expect_int(item["start"]),
            end=_expect_int(item["end"]),
            kind=_expect_str(item["kind"]),
            vendor_syntax=_expect_str(item["vendor_syntax"]),
            masked_preview=_expect_str(item["masked_preview"]),
        )
        for item in _expect_list_of_dicts(payload["findings"])
    )
    placeholders = tuple(
        CredentialPlaceholder(
            line=_expect_int(item["line"]),
            start=_expect_int(item["start"]),
            end=_expect_int(item["end"]),
            kind=_expect_str(item["kind"]),
        )
        for item in _expect_list_of_dicts(payload["placeholders"])
    )
    return CredentialScanReport(
        clean=_expect_bool(payload["clean"]),
        deployable=_expect_bool(payload["deployable"]),
        raw_secret_count=_expect_int(payload["raw_secret_count"]),
        placeholder_count=_expect_int(payload["placeholder_count"]),
        findings=findings,
        placeholders=placeholders,
        category_counts=_parse_category_counts(payload["category_counts"]),
        redaction_policy_version=_expect_str(payload["redaction_policy_version"]),
    )


def redact_credentials(
    text: str,
    platform: Platform | str,
    key: str | bytes,
    key_id: int | str = 1,
) -> RedactionResult:
    """Redact detected secrets using equality-preserving keyed ``$HC_HMAC$`` tokens.

    Reversible vendor obfuscations (Cisco Type-7, Junos ``$9$``) are normalized
    to canonical cleartext prior to keyed HMAC-SHA256 so identical passwords
    across devices and backups yield identical ``$HC_HMAC$`` tokens.
    """
    payload = _expect_dict(
        json.loads(
            credentials_redact_hmac_json(
                text,
                _platform_name(platform),
                key,
                key_id,
            )
        )
    )
    raw_version = payload["key_version"]
    key_version = None if raw_version is None else _expect_int(raw_version)
    return RedactionResult(
        redacted_text=_expect_str(payload["redacted_text"]),
        secrets_redacted=_expect_int(payload["secrets_redacted"]),
        category_counts=_parse_category_counts(payload["category_counts"]),
        redaction_policy_version=_expect_str(payload["redaction_policy_version"]),
        key_version=key_version,
    )


def redact_credentials_plain(text: str, platform: Platform | str) -> RedactionResult:
    """Redact detected secrets using static ``<REDACTED>`` markers (no key needed)."""
    payload = _expect_dict(
        json.loads(credentials_redact_plain_json(text, _platform_name(platform)))
    )
    return RedactionResult(
        redacted_text=_expect_str(payload["redacted_text"]),
        secrets_redacted=_expect_int(payload["secrets_redacted"]),
        category_counts=_parse_category_counts(payload["category_counts"]),
        redaction_policy_version=_expect_str(payload["redaction_policy_version"]),
        key_version=None,
    )


def encrypt_credentials(
    text: str,
    platform: Platform | str,
    key: str | bytes,
    key_id: int | str = 1,
) -> EncryptionResult:
    """Encrypt detected secrets into reversible ``$HC_ENC$`` ChaCha20-HMAC AEAD tokens."""
    payload = _expect_dict(
        json.loads(
            credentials_encrypt_json(
                text,
                _platform_name(platform),
                key,
                key_id,
            )
        )
    )
    return EncryptionResult(
        encrypted_text=_expect_str(payload["encrypted_text"]),
        secrets_encrypted=_expect_int(payload["secrets_encrypted"]),
        category_counts=_parse_category_counts(payload["category_counts"]),
        redaction_policy_version=_expect_str(payload["redaction_policy_version"]),
        key_version=_expect_int(payload["key_version"]),
    )


def decrypt_credentials(
    text: str,
    key: str | bytes,
    key_id: int | str = 1,
) -> DecryptionResult:
    """Decrypt ``$HC_ENC$`` AEAD tokens back to plaintext using the local key."""
    payload = _expect_dict(json.loads(credentials_decrypt_json(text, key, key_id)))
    return DecryptionResult(
        decrypted_text=_expect_str(payload["decrypted_text"]),
        secrets_decrypted=_expect_int(payload["secrets_decrypted"]),
    )


def validate_deployable(text: str) -> None:
    """Fail closed with ``CredentialDeployError`` if placeholder tokens remain."""
    credentials_validate_deployable(text)


__all__ = (
    "CredentialDeployError",
    "CredentialFinding",
    "CredentialPlaceholder",
    "CredentialScanReport",
    "DecryptionResult",
    "EncryptionResult",
    "RedactionResult",
    "decrypt_credentials",
    "encrypt_credentials",
    "redact_credentials",
    "redact_credentials_plain",
    "scan_credentials",
    "validate_deployable",
)
