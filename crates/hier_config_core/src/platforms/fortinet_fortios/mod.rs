use crate::parser::splitlines;
use crate::platforms::PlatformOps;
use hier_config_simd::text::{quote_parity_is_odd_simd, toggle_double_quote_state_simd};
use std::borrow::Cow;

pub const RULES_JSON: &str = include_str!("rules.json");

#[derive(Debug, Clone, Copy)]
pub struct FortinetFortios;

impl PlatformOps for FortinetFortios {
    fn rules_json(&self) -> &'static str {
        RULES_JSON
    }

    fn try_swap_negation(
        &self,
        negation_prefix: &str,
        declaration_prefix: &str,
        text: &str,
    ) -> Result<String, String> {
        try_swap_negation(negation_prefix, declaration_prefix, text)
    }

    fn config_preprocessor<'a>(&self, text: &'a str) -> Cow<'a, str> {
        fold_multiline_quoted_values(text)
    }

    fn allows_duplicate_child(&self, parent_text: Option<&str>) -> bool {
        parent_text.is_none_or(|text| text.starts_with("config") || text.starts_with("edit"))
    }
}

pub static OPS: FortinetFortios = FortinetFortios;

/// Returns `true` if `text` contains at least one double-quoted value spanning multiple lines.
fn has_multiline_quoted_value(text: &str) -> bool {
    if !text.contains('"') {
        return false;
    }
    for line in splitlines(text) {
        if line.trim_start().starts_with('#') {
            continue;
        }
        if quote_parity_is_odd_simd(line.as_bytes()) {
            return true;
        }
    }
    false
}

/// Folds multi-line double-quoted values in `FortiOS` configurations onto a single line.
///
/// `FortiOS` `show full-configuration` emits multi-line double-quoted strings (such as
/// PEM certificates, HTML replacement messages, and multi-line comments) with continuation
/// lines starting at column 0. Folding them with literal `\n` separators keeps the entire
/// command indented under its enclosing `edit` / `config` parent so continuation lines
/// are never misread as root-level commands.
#[must_use]
pub fn fold_multiline_quoted_values(text: &str) -> Cow<'_, str> {
    if !has_multiline_quoted_value(text) {
        return Cow::Borrowed(text);
    }

    let mut out = String::with_capacity(text.len());
    let mut in_quote = false;
    let mut first_output_line = true;

    for line in splitlines(text) {
        if in_quote {
            out.push_str("\\n");
            out.push_str(line);
            in_quote = toggle_double_quote_state_simd(line.as_bytes(), true);
            continue;
        }

        if !first_output_line {
            out.push('\n');
        }
        first_output_line = false;
        out.push_str(line);

        if !line.trim_start().starts_with('#') {
            in_quote = quote_parity_is_odd_simd(line.as_bytes());
        }
    }

    Cow::Owned(out)
}

/// Attempts to swap negation on Fortinet command syntax (`set` <-> `unset`).
///
/// # Errors
///
/// Never returns an error in the current implementation, but returns `Result` for uniform signature.
pub fn try_swap_negation(
    negation_prefix: &str,
    declaration_prefix: &str,
    text: &str,
) -> Result<String, String> {
    if let Some(stripped) = text.strip_prefix(negation_prefix) {
        Ok(format!("{declaration_prefix}{stripped}"))
    } else if let Some(stripped) = text.strip_prefix(declaration_prefix)
        && let Some(first_word) = stripped.split_whitespace().next()
    {
        Ok(format!("{negation_prefix}{first_word}"))
    } else {
        Ok(text.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fold_borrows_when_no_multiline_quotes_exist() {
        let plain = "config system dns\n    set primary 192.0.2.1\nend\n";
        assert!(matches!(
            fold_multiline_quoted_values(plain),
            Cow::Borrowed(_)
        ));

        let single_line_quoted = "config system global\n    set hostname \"lab-fgt-01\"\nend\n";
        assert!(matches!(
            fold_multiline_quoted_values(single_line_quoted),
            Cow::Borrowed(_)
        ));

        let escaped_backslash = "    set comment \"path C:\\\\\"\n";
        assert!(matches!(
            fold_multiline_quoted_values(escaped_backslash),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn fold_handles_escaped_quotes_and_unterminated_eof() {
        let input = "    set buffer \"<div class=\\\"a\\\">\n</div>\"\n";
        let folded = fold_multiline_quoted_values(input);
        assert_eq!(
            folded.as_ref(),
            "    set buffer \"<div class=\\\"a\\\">\\n</div>\""
        );

        let unterminated = "    set comment \"line1\nline2";
        let folded_eof = fold_multiline_quoted_values(unterminated);
        assert_eq!(folded_eof.as_ref(), "    set comment \"line1\\nline2");
    }
}
