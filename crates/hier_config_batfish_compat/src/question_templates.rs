//! Batfish Question Template Registry, Schema Validator, and `commands` Runner.
//!
//! Parses and validates all upstream Batfish question templates in
//! `questions/stable/*.json` (27 templates) and `questions/experimental/*.json`
//! (48 templates) — 75 templates in total — alongside the corresponding
//! `tests/questions/{stable,experimental}/commands` `validate-template` suites.
//!
//! Also maintains an exhaustive static catalog mapping every Batfish question
//! template to its canonical `hier_config_questions` equivalent (or parity
//! classification).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

/// Stability tier of an upstream Batfish question template.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TemplateTier {
    /// `questions/stable/*.json`
    Stable,
    /// `questions/experimental/*.json`
    Experimental,
}

impl TemplateTier {
    /// Canonical lowercase directory name (`"stable"` or `"experimental"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Experimental => "experimental",
        }
    }
}

/// Implementation status of a Batfish question in `hier_config_questions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuestionMappingStatus {
    /// Directly implemented in `hier_config_questions` (or `hier_config_batfish_compat`).
    Implemented,
    /// Tracked in the parallel parity workstreams (`hier_config_questions` Phases 1–4).
    Planned,
    /// Batfish-internal diagnostic/debugging question without a 1:1 user-facing equivalent.
    BatfishInternal,
}

/// Static catalog entry mapping an upstream Batfish question template to its
/// canonical `hier_config_questions` counterpart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuestionCatalogEntry {
    /// Canonical template name (matches `<name>.json` stem and `instanceName`).
    pub name: &'static str,
    /// Upstream stability tier (`Stable` or `Experimental`).
    pub tier: TemplateTier,
    /// Canonical `hier_config_questions` struct/function name, if applicable.
    pub hier_config_equivalent: &'static str,
    /// Implementation/parity status.
    pub status: QuestionMappingStatus,
}

/// All 40 known Batfish question template parameter types documented in
/// `questions/Parameters.md` and used across `questions/{stable,experimental}/*.json`.
pub const KNOWN_BATFISH_PARAM_TYPES: &[&str] = &[
    "bgpPeerPropertySpec",
    "bgpProcessPropertySpec",
    "bgpRouteConstraints",
    "bgpRouteStatusSpec",
    "bgpRoutes",
    "bgpSessionCompatStatusSpec",
    "bgpSessionProperties",
    "bgpSessionStatusSpec",
    "bgpSessionTypeSpec",
    "boolean",
    "comparator",
    "dispositionSpec",
    "filterSpec",
    "headerConstraint",
    "integer",
    "integerSpace",
    "interfacePropertySpec",
    "interfacesSpec",
    "ip",
    "ipSpaceSpec",
    "ipsecSessionStatusSpec",
    "javaRegex",
    "locationSpec",
    "long",
    "mlagIdSpec",
    "namedStructureSpec",
    "nodePropertySpec",
    "nodeSpec",
    "ospfInterfacePropertySpec",
    "ospfProcessPropertySpec",
    "ospfSessionStatusSpec",
    "pathConstraint",
    "prefix",
    "question",
    "routingPolicySpec",
    "routingProtocolSpec",
    "string",
    "structureName",
    "vrf",
    "vxlanVniPropertySpec",
];

const fn s_entry(
    name: &'static str,
    hier_config_equivalent: &'static str,
    status: QuestionMappingStatus,
) -> QuestionCatalogEntry {
    QuestionCatalogEntry {
        name,
        tier: TemplateTier::Stable,
        hier_config_equivalent,
        status,
    }
}

const fn e_entry(
    name: &'static str,
    hier_config_equivalent: &'static str,
    status: QuestionMappingStatus,
) -> QuestionCatalogEntry {
    QuestionCatalogEntry {
        name,
        tier: TemplateTier::Experimental,
        hier_config_equivalent,
        status,
    }
}

/// Exhaustive static catalog of all 75 upstream Batfish question templates
/// (`27` stable + `48` experimental).
pub const BATFISH_QUESTION_CATALOG: &[QuestionCatalogEntry] = {
    use QuestionMappingStatus::{BatfishInternal as B, Implemented as I, Planned as P};
    use {e_entry as e, s_entry as s};
    &[
        // ── Stable (27) ──────────────────────────────────────────────────────
        s(
            "aaaAuthenticationLogin",
            "AaaAuthenticationLoginQuestion",
            P,
        ),
        s("bgpEdges", "EdgesQuestion(EdgeType::Bgp)", I),
        s("bgpRib", "BgpRibQuestion", I),
        s("definedStructures", "DefinedStructuresQuestion", P),
        s("edges", "EdgesQuestion", I),
        s("eigrpEdges", "EigrpEdgesQuestion", P),
        s("evpnRib", "EvpnRibQuestion", I),
        s("fileParseStatus", "FileParseStatusQuestion", P),
        s("initIssues", "InitIssuesQuestion", P),
        s("ipOwners", "IpOwnersQuestion", I),
        s("ipsecEdges", "IpsecEdgesQuestion", I),
        s("ipsecSessionStatus", "IpsecSessionStatusQuestion", P),
        s("isisEdges", "IsisEdgesQuestion", I),
        s("layer1Edges", "EdgesQuestion(EdgeType::Layer1)", I),
        s("layer3Edges", "EdgesQuestion(EdgeType::Layer3)", I),
        s("lpmRoutes", "LpmRoutesQuestion", I),
        s("ospfEdges", "EdgesQuestion(EdgeType::Ospf)", I),
        s("parseWarning", "ParseWarningQuestion", P),
        s("referencedStructures", "ReferencedStructuresQuestion", P),
        s("routes", "RoutesQuestion", I),
        s("testFilters", "TestFiltersQuestion", I),
        s("undefinedReferences", "UndefinedReferencesQuestion", I),
        s("unusedStructures", "UnusedStructuresQuestion", I),
        s(
            "userProvidedLayer1Edges",
            "UserProvidedLayer1EdgesQuestion",
            P,
        ),
        s("viConversionStatus", "ViConversionStatusQuestion", P),
        s("viConversionWarning", "ViConversionWarningQuestion", P),
        s("vxlanEdges", "VxlanEdgesQuestion", I),
        // ── Experimental (48) ────────────────────────────────────────────────
        e("a10VirtualServerConfiguration", "VirtualServersQuestion", I),
        e("bgpPeerConfiguration", "BgpPeerConfigurationQuestion", P),
        e(
            "bgpProcessConfiguration",
            "BgpProcessConfigurationQuestion",
            P,
        ),
        e(
            "bgpSessionCompatibility",
            "BgpSessionCompatibilityQuestion",
            I,
        ),
        e("bgpSessionStatus", "BgpSessionStatusQuestion", P),
        e(
            "bidirectionalReachability",
            "BidirectionalReachabilityQuestion",
            P,
        ),
        e(
            "bidirectionalTraceroute",
            "BidirectionalTracerouteQuestion",
            I,
        ),
        e("compareFilters", "CompareFiltersQuestion", P),
        e(
            "comparePeerGroupPolicies",
            "ComparePeerGroupPoliciesQuestion",
            P,
        ),
        e("compareRoutePolicies", "CompareRoutePoliciesQuestion", P),
        e("detectLoops", "DetectLoopsQuestion", P),
        e(
            "differentialReachability",
            "DifferentialReachabilityQuestion",
            I,
        ),
        e("evpnL3VniProperties", "VxlanVniPropertiesQuestion", I),
        e("f5BigipVipConfiguration", "VirtualServersQuestion", I),
        e(
            "filterLineReachability",
            "FilterLineReachabilityQuestion",
            I,
        ),
        e("filterTable", "FilterTableQuestion", P),
        e(
            "findMatchingFilterLines",
            "FindMatchingFilterLinesQuestion",
            P,
        ),
        e("hsrpProperties", "VrrpHsrpPropertiesQuestion", I),
        e("interfaceMtu", "InterfaceMtuQuestion", P),
        e("interfaceProperties", "InterfacePropertiesQuestion", I),
        e(
            "loopbackMultipathConsistency",
            "LoopbackMultipathConsistencyQuestion",
            P,
        ),
        e("mlagProperties", "MlagPropertiesQuestion", I),
        e("multipathConsistency", "MultipathConsistencyQuestion", P),
        e("namedStructures", "NamedStructuresQuestion", P),
        e("nodeProperties", "NodePropertiesQuestion", P),
        e("ospfAreaConfiguration", "OspfAreaConfigurationQuestion", P),
        e(
            "ospfInterfaceConfiguration",
            "OspfInterfaceConfigurationQuestion",
            P,
        ),
        e(
            "ospfProcessConfiguration",
            "OspfProcessConfigurationQuestion",
            P,
        ),
        e(
            "ospfSessionCompatibility",
            "OspfSessionCompatibilityQuestion",
            I,
        ),
        e("prefixTracer", "PrefixTracerQuestion", P),
        e("reachability", "ReachabilityQuestion", I),
        e(
            "resolveFilterSpecifier",
            "ResolveFilterSpecifierQuestion",
            P,
        ),
        e(
            "resolveInterfaceSpecifier",
            "ResolveInterfaceSpecifierQuestion",
            P,
        ),
        e("resolveIpSpecifier", "ResolveIpSpecifierQuestion", P),
        e(
            "resolveIpsOfLocationSpecifier",
            "ResolveIpsOfLocationSpecifierQuestion",
            P,
        ),
        e(
            "resolveLocationSpecifier",
            "ResolveLocationSpecifierQuestion",
            P,
        ),
        e("resolveNodeSpecifier", "ResolveNodeSpecifierQuestion", P),
        e("searchFilters", "SearchFiltersQuestion", I),
        e("searchRoutePolicies", "SearchRoutePoliciesQuestion", P),
        e("snmpCommunityClients", "SnmpCommunityClientsQuestion", P),
        e(
            "subnetMultipathConsistency",
            "SubnetMultipathConsistencyQuestion",
            P,
        ),
        e(
            "switchedVlanProperties",
            "SwitchedVlanPropertiesQuestion",
            P,
        ),
        e("testRoutePolicies", "TestRoutePoliciesQuestion", I),
        e("traceroute", "TracerouteQuestion", I),
        e(
            "transferBDDValidation",
            "BatfishInternal(MinesweeperBDD)",
            B,
        ),
        e("viModel", "NeutralDeviceConfig", B),
        e("vrrpProperties", "VrrpHsrpPropertiesQuestion", I),
        e("vxlanVniProperties", "VxlanVniPropertiesQuestion", I),
    ]
};

/// Returns the exhaustive static catalog of all upstream Batfish question templates.
pub const fn question_catalog() -> &'static [QuestionCatalogEntry] {
    BATFISH_QUESTION_CATALOG
}

/// Case-insensitive lookup in [`BATFISH_QUESTION_CATALOG`].
pub fn lookup_catalog_entry(name: &str) -> Option<&'static QuestionCatalogEntry> {
    BATFISH_QUESTION_CATALOG
        .iter()
        .find(|entry| entry.name.eq_ignore_ascii_case(name))
}

/// Returns `true` if `param_type` is one of the 40 known Batfish template parameter types.
pub fn is_known_param_type(param_type: &str) -> bool {
    KNOWN_BATFISH_PARAM_TYPES.contains(&param_type)
}

/// Allowed-value enumeration entry on a Batfish template variable.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AllowedValueSpec {
    /// Allowed enum string value.
    pub name: String,
    /// Optional human-readable description.
    #[serde(default)]
    pub description: Option<String>,
}

/// Variable declaration inside a Batfish question template's `instance.variables`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TemplateVariable {
    /// Batfish parameter type (e.g. `"nodeSpec"`, `"prefix"`, `"boolean"`).
    #[serde(rename = "type")]
    pub var_type: String,
    /// Human-readable description of the variable.
    #[serde(default)]
    pub description: String,
    /// Optional UI display name.
    #[serde(rename = "displayName", default)]
    pub display_name: Option<String>,
    /// Whether the variable is optional when instantiating the template.
    #[serde(default)]
    pub optional: bool,
    /// Optional default value.
    #[serde(default)]
    pub value: Option<Value>,
    /// Optional list of allowed enum values.
    #[serde(default)]
    pub values: Option<Vec<AllowedValueSpec>>,
    /// Optional minimum string length constraint.
    #[serde(rename = "minLength", default)]
    pub min_length: Option<usize>,
    /// Optional minimum collection element count constraint.
    #[serde(rename = "minElements", default)]
    pub min_elements: Option<usize>,
    /// Optional nested composite field definitions (e.g. `headerConstraint`).
    #[serde(default)]
    pub fields: BTreeMap<String, Value>,
}

/// `instance` metadata block inside a Batfish question template JSON file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TemplateInstance {
    /// Canonical instance name (matches the filename stem).
    #[serde(rename = "instanceName")]
    pub instance_name: String,
    /// Short summary description.
    #[serde(default)]
    pub description: String,
    /// Optional long description.
    #[serde(rename = "longDescription", default)]
    pub long_description: Option<String>,
    /// Optional ordered list of variable names for UI rendering.
    #[serde(rename = "orderedVariableNames", default)]
    pub ordered_variable_names: Vec<String>,
    /// Categorization tags (e.g. `["dataplane", "routing"]`).
    #[serde(default)]
    pub tags: Vec<String>,
    /// Declared template variables keyed by variable name.
    #[serde(default)]
    pub variables: BTreeMap<String, TemplateVariable>,
}

/// Parsed Batfish question template loaded from `questions/{stable,experimental}/*.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestionTemplate {
    /// File stem (canonical template name).
    pub file_stem: String,
    /// Stability tier (`Stable` or `Experimental`).
    pub tier: TemplateTier,
    /// Java question class (`"class"` field).
    pub class: String,
    /// Whether the template is differential by default.
    pub differential: bool,
    /// `instance` metadata and variable declarations.
    pub instance: TemplateInstance,
    /// Remaining top-level JSON fields containing `${var}` substitutions and constants.
    pub body_fields: BTreeMap<String, Value>,
}

/// Errors encountered while loading or parsing question templates or commands files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateError {
    /// Filesystem I/O failure.
    Io {
        /// Path accessed.
        path: PathBuf,
        /// Error detail.
        message: String,
    },
    /// Invalid JSON or missing required top-level fields.
    Parse {
        /// Path to the malformed file.
        path: PathBuf,
        /// Error detail.
        message: String,
    },
    /// Malformed line in a `tests/questions/*/commands` file.
    CommandsSyntax {
        /// Path to the commands file.
        path: PathBuf,
        /// 1-based line number.
        line: usize,
        /// Error detail.
        message: String,
    },
}

impl fmt::Display for TemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, message } => {
                write!(f, "I/O error reading '{}': {message}", path.display())
            }
            Self::Parse { path, message } => {
                write!(
                    f,
                    "failed to parse template '{}': {message}",
                    path.display()
                )
            }
            Self::CommandsSyntax {
                path,
                line,
                message,
            } => {
                write!(
                    f,
                    "malformed commands line {} in '{}': {message}",
                    line,
                    path.display()
                )
            }
        }
    }
}

impl Error for TemplateError {}

impl TemplateError {
    fn io(path: &Path, err: impl fmt::Display) -> Self {
        Self::Io {
            path: path.to_path_buf(),
            message: err.to_string(),
        }
    }

    fn parse(path: &Path, message: impl Into<String>) -> Self {
        Self::Parse {
            path: path.to_path_buf(),
            message: message.into(),
        }
    }

    fn syntax(path: &Path, line: usize, message: impl Into<String>) -> Self {
        Self::CommandsSyntax {
            path: path.to_path_buf(),
            line,
            message: message.into(),
        }
    }
}

/// Single `validate-template` invocation parsed from
/// `tests/questions/{stable,experimental}/commands`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateValidationCommand {
    /// Relative path to the `.ref` expected output file.
    pub ref_path: PathBuf,
    /// Whether the command expects validation to produce an error (`-error`).
    pub expect_error: bool,
    /// Template name passed to `validate-template` (matched case-insensitively).
    pub template_name: String,
    /// Parsed `key=value` parameter names supplied on the command line.
    pub supplied_params: BTreeMap<String, String>,
    /// 1-based line number in the `commands` file.
    pub line_number: usize,
}

/// Validation result for a single Batfish question template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateValidationResult {
    /// Canonical template name.
    pub name: String,
    /// Stability tier.
    pub tier: TemplateTier,
    /// Java question class.
    pub class: String,
    /// Number of declared template variables.
    pub variable_count: usize,
    /// Canonical `hier_config_questions` mapping, if present in catalog.
    pub catalog_entry: Option<QuestionCatalogEntry>,
    /// Non-empty list of schema or catalog validation issues (empty = valid).
    pub issues: Vec<String>,
}

impl TemplateValidationResult {
    /// Returns `true` when zero validation issues were found.
    pub const fn is_valid(&self) -> bool {
        self.issues.is_empty()
    }
}

/// Aggregate report returned by [`TemplateRegistry::validate_all`] and
/// [`TemplateRegistry::validate_commands_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateSuiteReport {
    /// Total templates validated.
    pub total_templates: usize,
    /// Stable templates validated.
    pub stable_templates: usize,
    /// Experimental templates validated.
    pub experimental_templates: usize,
    /// Templates that passed all schema and catalog checks.
    pub valid_templates: usize,
    /// Templates that failed one or more checks.
    pub invalid_templates: usize,
    /// Number of `validate-template` commands checked.
    pub commands_checked: usize,
    /// Number of `validate-template` commands that matched expectations.
    pub commands_passed: usize,
    /// Number of `validate-template` commands that failed validation.
    pub commands_failed: usize,
    /// Per-template validation details.
    pub template_results: Vec<TemplateValidationResult>,
    /// Any command-level failures (empty when all commands pass).
    pub command_failures: Vec<String>,
}

/// Registry of parsed Batfish question templates loaded from a corpus directory
/// or inserted programmatically for offline unit testing.
#[derive(Debug, Clone, Default)]
pub struct TemplateRegistry {
    templates: BTreeMap<String, QuestionTemplate>,
}

impl TemplateRegistry {
    /// Creates an empty [`TemplateRegistry`].
    pub const fn new() -> Self {
        Self {
            templates: BTreeMap::new(),
        }
    }

    /// Loads all `questions/stable/*.json` and `questions/experimental/*.json`
    /// templates from a Batfish corpus root directory.
    ///
    /// # Errors
    ///
    /// Returns [`TemplateError`] if either directory cannot be read or any JSON
    /// file fails to parse.
    pub fn load_from_corpus(corpus_root: &Path) -> Result<Self, TemplateError> {
        let mut registry = Self::new();
        registry.load_tier_dir(&corpus_root.join("questions/stable"), TemplateTier::Stable)?;
        registry.load_tier_dir(
            &corpus_root.join("questions/experimental"),
            TemplateTier::Experimental,
        )?;
        Ok(registry)
    }

    /// Loads all `*.json` question templates from a single tier directory.
    ///
    /// # Errors
    ///
    /// Returns [`TemplateError`] on I/O or JSON parse failure.
    pub fn load_tier_dir(
        &mut self,
        dir: &Path,
        tier: TemplateTier,
    ) -> Result<usize, TemplateError> {
        let mut paths = Vec::new();
        for entry in fs::read_dir(dir).map_err(|err| TemplateError::io(dir, err))? {
            let path = entry.map_err(|err| TemplateError::io(dir, err))?.path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
                paths.push(path);
            }
        }
        paths.sort();

        let mut loaded = 0usize;
        for path in paths {
            let content = fs::read_to_string(&path).map_err(|err| TemplateError::io(&path, err))?;
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_owned();
            let template = parse_template_json(&stem, tier, &content, &path)?;
            self.insert(template);
            loaded += 1;
        }
        Ok(loaded)
    }

    /// Inserts a parsed [`QuestionTemplate`] into the registry (keyed case-insensitively).
    pub fn insert(&mut self, template: QuestionTemplate) {
        self.templates
            .insert(template.file_stem.to_ascii_lowercase(), template);
    }

    /// Case-insensitive lookup of a loaded [`QuestionTemplate`].
    pub fn get(&self, name: &str) -> Option<&QuestionTemplate> {
        self.templates.get(&name.to_ascii_lowercase())
    }

    /// Total number of loaded templates.
    pub fn len(&self) -> usize {
        self.templates.len()
    }

    /// Returns `true` if the registry contains no templates.
    pub fn is_empty(&self) -> bool {
        self.templates.is_empty()
    }

    /// Iterates over all loaded templates in deterministic lowercase-name order.
    pub fn iter(&self) -> impl Iterator<Item = &QuestionTemplate> {
        self.templates.values()
    }

    /// Validates all loaded templates against schema rules, parameter type rules,
    /// default value rules, placeholder references, and [`BATFISH_QUESTION_CATALOG`].
    pub fn validate_all(&self) -> TemplateSuiteReport {
        let mut results = Vec::with_capacity(self.templates.len());
        let mut stable = 0usize;
        let mut experimental = 0usize;
        let mut valid = 0usize;
        let mut invalid = 0usize;

        for template in self.templates.values() {
            match template.tier {
                TemplateTier::Stable => stable += 1,
                TemplateTier::Experimental => experimental += 1,
            }
            let res = validate_template_schema(template);
            if res.is_valid() {
                valid += 1;
            } else {
                invalid += 1;
            }
            results.push(res);
        }

        TemplateSuiteReport {
            total_templates: self.templates.len(),
            stable_templates: stable,
            experimental_templates: experimental,
            valid_templates: valid,
            invalid_templates: invalid,
            commands_checked: 0,
            commands_passed: 0,
            commands_failed: 0,
            template_results: results,
            command_failures: Vec::new(),
        }
    }

    /// Validates all `validate-template` commands in a Batfish `commands` file
    /// against this registry and the corresponding `.ref` files under `corpus_root`,
    /// accumulating counts into `report`.
    ///
    /// # Errors
    ///
    /// Returns [`TemplateError`] if the commands file cannot be read or parsed.
    pub fn validate_commands_file(
        &self,
        commands_path: &Path,
        corpus_root: &Path,
        report: &mut TemplateSuiteReport,
    ) -> Result<(), TemplateError> {
        let content = fs::read_to_string(commands_path)
            .map_err(|err| TemplateError::io(commands_path, err))?;
        let commands = parse_validate_template_commands(&content, commands_path)?;

        for cmd in commands {
            report.commands_checked += 1;
            let outcome = self.validate_single_command(&cmd, corpus_root);
            match outcome {
                Ok(()) => report.commands_passed += 1,
                Err(msg) => {
                    report.commands_failed += 1;
                    report.command_failures.push(msg);
                }
            }
        }
        Ok(())
    }

    fn validate_single_command(
        &self,
        cmd: &TemplateValidationCommand,
        corpus_root: &Path,
    ) -> Result<(), String> {
        let Some(template) = self.get(&cmd.template_name) else {
            return Err(format!(
                "line {}: unknown template '{}'",
                cmd.line_number, cmd.template_name
            ));
        };

        // Check every supplied parameter exists in template.instance.variables.
        for param_name in cmd.supplied_params.keys() {
            if !template.instance.variables.contains_key(param_name) {
                return Err(format!(
                    "line {}: template '{}' has no declared variable '{}'",
                    cmd.line_number, template.file_stem, param_name
                ));
            }
        }

        // Check required (non-optional, no default) variables are supplied (unless -error).
        if !cmd.expect_error {
            for (var_name, var_def) in &template.instance.variables {
                if !var_def.optional
                    && var_def.value.is_none()
                    && !cmd.supplied_params.contains_key(var_name)
                {
                    return Err(format!(
                        "line {}: template '{}' missing required variable '{}'",
                        cmd.line_number, template.file_stem, var_name
                    ));
                }
            }
        }

        // Verify the referenced .ref file exists and (for non-error tests) is valid JSON
        // matching the template's Java class name.
        let ref_abs = corpus_root.join(&cmd.ref_path);
        let ref_text = fs::read_to_string(&ref_abs).map_err(|err| {
            format!(
                "line {}: missing .ref file '{}': {err}",
                cmd.line_number,
                cmd.ref_path.display()
            )
        })?;

        if cmd.expect_error {
            if ref_text.trim().is_empty() {
                return Err(format!(
                    "line {}: error .ref file '{}' is empty",
                    cmd.line_number,
                    cmd.ref_path.display()
                ));
            }
            return Ok(());
        }

        let ref_json: Value = serde_json::from_str(&ref_text).map_err(|err| {
            format!(
                "line {}: invalid JSON in '{}': {err}",
                cmd.line_number,
                cmd.ref_path.display()
            )
        })?;

        if let Some(ref_class) = ref_json.get("class").and_then(Value::as_str)
            && ref_class != template.class
        {
            return Err(format!(
                "line {}: class mismatch for '{}': template has '{}', ref has '{}'",
                cmd.line_number, template.file_stem, template.class, ref_class
            ));
        }

        Ok(())
    }
}

/// Parses a single Batfish question template JSON document into [`QuestionTemplate`].
///
/// # Errors
///
/// Returns [`TemplateError::Parse`] if the JSON is malformed or missing `class` or `instance`.
pub fn parse_template_json(
    file_stem: &str,
    tier: TemplateTier,
    json_text: &str,
    source_path: &Path,
) -> Result<QuestionTemplate, TemplateError> {
    let raw: Value = serde_json::from_str(json_text)
        .map_err(|err| TemplateError::parse(source_path, err.to_string()))?;
    let Some(obj) = raw.as_object() else {
        return Err(TemplateError::parse(
            source_path,
            "template root must be a JSON object",
        ));
    };

    let class = obj
        .get("class")
        .and_then(Value::as_str)
        .ok_or_else(|| TemplateError::parse(source_path, "missing string field 'class'"))?
        .to_owned();

    let differential = obj
        .get("differential")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let instance_val = obj
        .get("instance")
        .ok_or_else(|| TemplateError::parse(source_path, "missing object field 'instance'"))?;
    let instance: TemplateInstance =
        serde_json::from_value(instance_val.clone()).map_err(|err| {
            TemplateError::parse(source_path, format!("invalid 'instance' block: {err}"))
        })?;

    let mut body_fields = BTreeMap::new();
    for (k, v) in obj {
        if k != "class" && k != "differential" && k != "instance" {
            body_fields.insert(k.clone(), v.clone());
        }
    }

    Ok(QuestionTemplate {
        file_stem: file_stem.to_owned(),
        tier,
        class,
        differential,
        instance,
        body_fields,
    })
}

/// Validates a single [`QuestionTemplate`]'s schema, parameter types, default values,
/// placeholder references, and catalog coverage.
pub fn validate_template_schema(template: &QuestionTemplate) -> TemplateValidationResult {
    let mut issues = Vec::new();

    if !template.class.starts_with("org.batfish.") {
        issues.push(format!(
            "unexpected question class '{}' (expected org.batfish.*)",
            template.class
        ));
    }
    if !template
        .instance
        .instance_name
        .eq_ignore_ascii_case(&template.file_stem)
    {
        issues.push(format!(
            "instanceName '{}' does not match filename stem '{}'",
            template.instance.instance_name, template.file_stem
        ));
    }
    if template.instance.description.trim().is_empty() {
        issues.push("instance.description must not be empty".to_owned());
    }

    // Validate orderedVariableNames references declared variables.
    for ordered_var in &template.instance.ordered_variable_names {
        if !template.instance.variables.contains_key(ordered_var) {
            issues.push(format!(
                "orderedVariableNames references undeclared variable '{ordered_var}'"
            ));
        }
    }

    // Validate each variable's type, default value, and allowed-values constraint.
    for (var_name, var_def) in &template.instance.variables {
        if !is_known_param_type(&var_def.var_type) {
            issues.push(format!(
                "variable '{var_name}' has unknown parameter type '{}'",
                var_def.var_type
            ));
        }
        if let Some(default_val) = &var_def.value {
            validate_default_value(var_name, var_def, default_val, &mut issues);
        }
    }

    // Verify all `${var}` placeholders in body_fields refer to declared variables.
    let mut referenced = BTreeSet::new();
    for (key, val) in &template.body_fields {
        if key == "displayHints" {
            continue;
        }
        collect_placeholders(val, &mut referenced);
    }
    for placeholder in referenced {
        if !template.instance.variables.contains_key(&placeholder) {
            issues.push(format!(
                "body references undeclared placeholder '${{{placeholder}}}'"
            ));
        }
    }

    // Verify catalog coverage and tier consistency.
    let catalog_entry = lookup_catalog_entry(&template.file_stem).copied();
    match catalog_entry {
        None => issues.push(format!(
            "template '{}' missing from BATFISH_QUESTION_CATALOG",
            template.file_stem
        )),
        Some(entry) if entry.tier != template.tier => issues.push(format!(
            "catalog tier mismatch for '{}': catalog={:?}, template={:?}",
            template.file_stem, entry.tier, template.tier
        )),
        Some(_) => {}
    }

    TemplateValidationResult {
        name: template.file_stem.clone(),
        tier: template.tier,
        class: template.class.clone(),
        variable_count: template.instance.variables.len(),
        catalog_entry,
        issues,
    }
}

fn validate_default_value(
    var_name: &str,
    var_def: &TemplateVariable,
    default_val: &Value,
    issues: &mut Vec<String>,
) {
    match var_def.var_type.as_str() {
        "boolean" if !default_val.is_boolean() => {
            issues.push(format!(
                "boolean variable '{var_name}' has non-boolean default {default_val}"
            ));
        }
        "integer" | "long" if !default_val.is_i64() && !default_val.is_u64() => {
            issues.push(format!(
                "integer variable '{var_name}' has non-integer default {default_val}"
            ));
        }
        _ => {}
    }

    if let Some(allowed) = &var_def.values
        && let Some(default_str) = default_val.as_str()
        && !allowed
            .iter()
            .any(|spec| spec.name.eq_ignore_ascii_case(default_str))
    {
        issues.push(format!(
            "variable '{var_name}' default '{default_str}' is not in allowed values"
        ));
    }
}

fn collect_placeholders(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::String(s) => {
            let mut rest = s.as_str();
            while let Some(start) = rest.find("${") {
                let after = &rest[start + 2..];
                if let Some(end) = after.find('}') {
                    let var_name = &after[..end];
                    if !var_name.is_empty() {
                        out.insert(var_name.to_owned());
                    }
                    rest = &after[end + 1..];
                } else {
                    break;
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_placeholders(item, out);
            }
        }
        Value::Object(map) => {
            for (key, val) in map {
                if key == "displayHints" {
                    continue;
                }
                collect_placeholders(val, out);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// Parses `test [-raw] <ref_path> [-error] validate-template <name> [k=v, ...]`
/// directives from a Batfish `tests/questions/{stable,experimental}/commands` file.
///
/// # Errors
///
/// Returns [`TemplateError::CommandsSyntax`] if a `validate-template` line is
/// malformed.
pub fn parse_validate_template_commands(
    content: &str,
    source_path: &Path,
) -> Result<Vec<TemplateValidationCommand>, TemplateError> {
    let mut commands = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_number = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("load-questions") {
            continue;
        }
        let Some(after_test) = line.strip_prefix("test") else {
            continue;
        };
        if !after_test.starts_with(char::is_whitespace) {
            continue;
        }
        let Some((prefix, rest)) = after_test.split_once("validate-template") else {
            continue;
        };

        let mut ref_path: Option<PathBuf> = None;
        let mut expect_error = false;
        for token in prefix.split_whitespace() {
            match token {
                "-raw" => {}
                "-error" => expect_error = true,
                other => {
                    if ref_path.is_none() {
                        ref_path = Some(PathBuf::from(other));
                    }
                }
            }
        }

        let Some(ref_path) = ref_path else {
            return Err(TemplateError::syntax(
                source_path,
                line_number,
                "missing .ref path before validate-template",
            ));
        };

        let rest_trimmed = rest.trim();
        let (template_name, params_str) = match rest_trimmed.find(char::is_whitespace) {
            Some(pos) => (&rest_trimmed[..pos], rest_trimmed[pos..].trim()),
            None => (rest_trimmed, ""),
        };

        if template_name.is_empty() {
            return Err(TemplateError::syntax(
                source_path,
                line_number,
                "missing template name after validate-template",
            ));
        }

        let supplied_params = parse_template_kv_args(params_str);
        commands.push(TemplateValidationCommand {
            ref_path,
            expect_error,
            template_name: template_name.to_owned(),
            supplied_params,
            line_number,
        });
    }

    Ok(commands)
}

/// Parses comma-separated `key=value` arguments from a `validate-template` line,
/// respecting nested `{...}`, `[...]`, `"..."`, and `'...'` delimiters.
pub fn parse_template_kv_args(input: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut depth_brace = 0usize;
    let mut depth_bracket = 0usize;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    let mut start = 0usize;

    let push_segment = |seg: &str, map: &mut BTreeMap<String, String>| {
        let trimmed = seg.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                map.insert(key.to_owned(), v.trim().to_owned());
            }
        }
    };

    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(q) = in_quote {
            if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => in_quote = Some(ch),
            '{' => depth_brace += 1,
            '}' => depth_brace = depth_brace.saturating_sub(1),
            '[' => depth_bracket += 1,
            ']' => depth_bracket = depth_bracket.saturating_sub(1),
            ',' if depth_brace == 0 && depth_bracket == 0 => {
                push_segment(&input[start..idx], &mut out);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < input.len() {
        push_segment(&input[start..], &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_has_all_75_unique_templates_and_tier_counts() {
        let catalog = question_catalog();
        assert_eq!(catalog.len(), 75);
        let stable = catalog
            .iter()
            .filter(|e| e.tier == TemplateTier::Stable)
            .count();
        let experimental = catalog
            .iter()
            .filter(|e| e.tier == TemplateTier::Experimental)
            .count();
        assert_eq!(stable, 27);
        assert_eq!(experimental, 48);

        let mut seen = BTreeSet::new();
        for entry in catalog {
            assert!(
                seen.insert(entry.name.to_ascii_lowercase()),
                "duplicate catalog entry '{}'",
                entry.name
            );
            assert_ne!(entry.hier_config_equivalent, "");
        }
        assert_eq!(TemplateTier::Stable.as_str(), "stable");
        assert_eq!(TemplateTier::Experimental.as_str(), "experimental");
        assert!(lookup_catalog_entry("BGPRIB").is_some());
        assert!(lookup_catalog_entry("nonexistentQuestion").is_none());
    }

    #[test]
    fn parse_and_validate_template_schema_valid_and_invalid_cases() {
        let valid_json = r#"{
            "class": "org.batfish.question.routes.RoutesQuestion",
            "differential": false,
            "instance": {
                "description": "Returns BGP routes.",
                "instanceName": "bgpRib",
                "orderedVariableNames": ["nodes", "prefixMatchType"],
                "tags": ["dataplane"],
                "variables": {
                    "nodes": {
                        "description": "Nodes",
                        "type": "nodeSpec",
                        "optional": true
                    },
                    "prefixMatchType": {
                        "description": "Match type",
                        "type": "string",
                        "optional": true,
                        "value": "EXACT",
                        "values": [{"name": "EXACT"}, {"name": "LONGEST_PREFIX_MATCH"}]
                    }
                }
            },
            "nodes": "${nodes}",
            "prefixMatchType": "${prefixMatchType}",
            "nested": [{"x": "${nodes}"}]
        }"#;

        let tmpl = parse_template_json(
            "bgpRib",
            TemplateTier::Stable,
            valid_json,
            Path::new("bgpRib.json"),
        )
        .expect("valid template");
        let res = validate_template_schema(&tmpl);
        assert!(res.is_valid(), "unexpected issues: {:?}", res.issues);
        assert_eq!(res.variable_count, 2);

        let mut reg = TemplateRegistry::new();
        assert!(reg.is_empty());
        reg.insert(tmpl);
        assert_eq!(reg.len(), 1);
        assert!(reg.get("BGPRIB").is_some());
        assert_eq!(reg.iter().count(), 1);
        let report = reg.validate_all();
        assert_eq!(report.total_templates, 1);
        assert_eq!(report.stable_templates, 1);
        assert_eq!(report.valid_templates, 1);
        assert_eq!(report.invalid_templates, 0);

        // Invalid template exercising all schema validation branches.
        let invalid_json = r#"{
            "class": "com.example.WrongClass",
            "instance": {
                "description": "   ",
                "instanceName": "wrongName",
                "orderedVariableNames": ["missingVar"],
                "variables": {
                    "badType": {"type": "bogusType", "description": "x"},
                    "badBool": {"type": "boolean", "value": "not-a-bool"},
                    "badInt": {"type": "integer", "value": "not-an-int"},
                    "badEnum": {
                        "type": "string",
                        "value": "NOPE",
                        "values": [{"name": "YES"}]
                    }
                }
            },
            "ref": "${undeclaredVar}",
            "unclosed": "${broken"
        }"#;
        let bad = parse_template_json(
            "bgpRib",
            TemplateTier::Experimental,
            invalid_json,
            Path::new("bad.json"),
        )
        .expect("parses structurally");
        let bad_res = validate_template_schema(&bad);
        assert!(!bad_res.is_valid());
        assert!(bad_res.issues.len() >= 8, "issues: {:?}", bad_res.issues);
    }

    #[test]
    fn parse_template_json_error_branches_and_display() {
        let p = Path::new("broken.json");
        for (input, expected_substr) in [
            ("{not json", "failed to parse template"),
            ("[]", "JSON object"),
            ("{}", "class"),
            (r#"{"class":"org.batfish.X"}"#, "instance"),
            (r#"{"class":"org.batfish.X","instance":123}"#, "instance"),
        ] {
            let err = parse_template_json("x", TemplateTier::Stable, input, p).unwrap_err();
            assert!(err.to_string().contains(expected_substr), "{input}: {err}");
        }
        assert!(
            TemplateError::io(p, "boom")
                .to_string()
                .contains("I/O error")
        );
    }

    #[test]
    fn parse_validate_template_commands_and_kv_args() {
        let cmds = r#"
load-questions questions/experimental
# comment
other-command foo
testify not-a-test
test -raw tests/a.ref something-else
test -raw tests/q1.ref validate-template bgpRib nodes="n1", prefixMatchType="EXACT"
test -raw tests/q2.ref validate-template reachability headers={srcIps: "192.0.2.1", dstIps="198.51.100.1"}, pathConstraints={startLocation: "a,b"}, list=[1, 2], quoted='a\'b'
test tests/q3.ref -error validate-template searchRoutePolicies perPath=true
"#;
        let parsed = parse_validate_template_commands(cmds, Path::new("commands")).expect("parse");
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].template_name, "bgpRib");
        assert!(!parsed[0].expect_error);
        assert_eq!(parsed[0].supplied_params.len(), 2);
        assert_eq!(parsed[1].supplied_params.len(), 4);
        assert!(parsed[2].expect_error);

        // Missing ref path error
        let err1 = parse_validate_template_commands(
            "test -raw validate-template bgpRib",
            Path::new("commands"),
        )
        .unwrap_err();
        assert!(err1.to_string().contains("malformed commands line 1"));

        // Missing template name error
        let err2 = parse_validate_template_commands(
            "test -raw tests/a.ref validate-template   ",
            Path::new("commands"),
        )
        .unwrap_err();
        assert!(err2.to_string().contains("missing template name"));
    }

    #[test]
    fn load_from_corpus_and_validate_commands_file_offline() {
        let tmp =
            std::env::temp_dir().join(format!("hier_config_qtmpl_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("questions/stable")).expect("mkdir stable");
        fs::create_dir_all(tmp.join("questions/experimental")).expect("mkdir exp");
        fs::create_dir_all(tmp.join("tests/questions/stable")).expect("mkdir refs");

        let routes_tmpl = r#"{
            "class": "org.batfish.question.routes.RoutesQuestion",
            "differential": false,
            "instance": {
                "description": "Returns routes.",
                "instanceName": "routes",
                "variables": {
                    "nodes": { "type": "nodeSpec", "description": "Nodes", "optional": false },
                    "vrfs": { "type": "vrf", "description": "VRFs", "optional": true }
                }
            },
            "nodes": "${nodes}",
            "vrfs": "${vrfs}",
            "displayHints": { "textDesc": "${ignoredHint}" }
        }"#;
        fs::write(tmp.join("questions/stable/routes.json"), routes_tmpl).expect("write routes");
        fs::write(tmp.join("questions/stable/README.txt"), "ignored").expect("write txt");

        let exp_tmpl = r#"{
            "class": "org.batfish.question.loop.DetectLoopsQuestion",
            "instance": {
                "description": "Detects loops.",
                "instanceName": "detectLoops",
                "variables": {}
            }
        }"#;
        fs::write(
            tmp.join("questions/experimental/detectLoops.json"),
            exp_tmpl,
        )
        .expect("write detectLoops");

        let reg = TemplateRegistry::load_from_corpus(&tmp).expect("load_from_corpus");
        assert_eq!(reg.len(), 2);
        let mut report = reg.validate_all();
        assert_eq!(report.stable_templates, 1);
        assert_eq!(report.experimental_templates, 1);
        assert_eq!(report.valid_templates, 2);
        assert_eq!(report.invalid_templates, 0);

        // Write .ref files for success, error, empty-error, bad-json, class-mismatch.
        fs::write(
            tmp.join("tests/questions/stable/routes.ref"),
            r#"{"class":"org.batfish.question.routes.RoutesQuestion"}"#,
        )
        .expect("write routes.ref");
        fs::write(
            tmp.join("tests/questions/stable/err_ok.ref"),
            "Validation error message\n",
        )
        .expect("write err_ok.ref");
        fs::write(tmp.join("tests/questions/stable/err_empty.ref"), "   \n")
            .expect("write err_empty.ref");
        fs::write(tmp.join("tests/questions/stable/bad_json.ref"), "{broken")
            .expect("write bad_json.ref");
        fs::write(
            tmp.join("tests/questions/stable/wrong_class.ref"),
            r#"{"class":"org.batfish.OtherQuestion"}"#,
        )
        .expect("write wrong_class.ref");

        let cmds = "\
test -raw tests/questions/stable/routes.ref validate-template routes nodes=\"n1\"
test tests/questions/stable/err_ok.ref -error validate-template routes
test -raw tests/questions/stable/routes.ref validate-template unknownTmpl
test -raw tests/questions/stable/routes.ref validate-template routes bogusParam=\"x\"
test -raw tests/questions/stable/routes.ref validate-template routes
test -raw tests/questions/stable/missing.ref validate-template routes nodes=\"n1\"
test tests/questions/stable/err_empty.ref -error validate-template routes nodes=\"n1\"
test -raw tests/questions/stable/bad_json.ref validate-template routes nodes=\"n1\"
test -raw tests/questions/stable/wrong_class.ref validate-template routes nodes=\"n1\"
";
        let cmds_path = tmp.join("tests/questions/stable/commands");
        fs::write(&cmds_path, cmds).expect("write commands");
        reg.validate_commands_file(&cmds_path, &tmp, &mut report)
            .expect("validate_commands_file");
        assert_eq!(report.commands_checked, 9);
        assert_eq!(report.commands_passed, 2);
        assert_eq!(report.commands_failed, 7);

        // Error branches for nonexistent corpus/commands dirs
        assert!(TemplateRegistry::load_from_corpus(&tmp.join("does_not_exist")).is_err());
        assert!(
            reg.validate_commands_file(&tmp.join("no_cmds"), &tmp, &mut report)
                .is_err()
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
