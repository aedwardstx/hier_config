//! Compile-time XSS-safe HTML5 builder (`SafeHtml`) for zero-Leptos SSR.
//!
//! Plain `&str` text and attribute values are always escaped via [`escape_html`].
//! Pre-rendered HTML or SVG fragments must opt in explicitly via [`SafeHtml::trusted_raw`].

use std::fmt::Write as _;

/// Escapes HTML special characters (`&`, `<`, `>`, `"`, `'`) into character entities.
#[must_use]
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    push_escaped_html(&mut out, raw);
    out
}

/// Appends HTML-escaped text directly into `out` without an intermediate allocation.
pub fn push_escaped_html(out: &mut String, raw: &str) {
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
}

/// Escapes raw JSON for safe embedding inside `<script type="application/json">`.
#[must_use]
pub fn escape_script_raw(raw: &str) -> String {
    raw.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

/// Serializes `val` as JSON safe for embedding inside a `<script>` element.
#[must_use]
pub fn safe_script_json<T: serde::Serialize>(val: &T) -> String {
    let raw = serde_json::to_string(val).unwrap_or_else(|_| "null".to_string());
    escape_script_raw(&raw)
}

/// Type-safe HTML buffer whose default write methods always escape untrusted text.
#[must_use]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SafeHtml(String);

impl SafeHtml {
    /// Creates an empty [`SafeHtml`] buffer.
    pub const fn new() -> Self {
        Self(String::new())
    }

    /// Creates an empty [`SafeHtml`] buffer with pre-allocated byte capacity.
    pub fn with_capacity(cap: usize) -> Self {
        Self(String::with_capacity(cap))
    }

    /// Wraps a pre-escaped or trusted HTML/SVG fragment verbatim.
    pub fn trusted_raw(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    /// Creates a [`SafeHtml`] value containing HTML-escaped text.
    pub fn text(raw: &str) -> Self {
        Self(escape_html(raw))
    }

    /// Returns the underlying HTML string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` when the buffer is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Consumes the wrapper and returns the inner `String`.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }

    /// Appends another [`SafeHtml`] fragment.
    pub fn push(&mut self, fragment: &Self) {
        self.0.push_str(&fragment.0);
    }

    /// Appends a trusted raw HTML string slice verbatim.
    pub fn push_raw(&mut self, raw: &str) {
        self.0.push_str(raw);
    }

    /// Appends HTML-escaped text.
    pub fn push_text(&mut self, raw: &str) {
        push_escaped_html(&mut self.0, raw);
    }

    /// Appends an HTML attribute (` name="escaped_val"`).
    pub fn attr(&mut self, name: &str, val: &str) {
        self.0.push(' ');
        self.0.push_str(name);
        self.0.push_str("=\"");
        push_escaped_html(&mut self.0, val);
        self.0.push('"');
    }

    /// Appends an optional HTML attribute when `val` is `Some`.
    pub fn opt_attr(&mut self, name: &str, val: Option<&str>) {
        if let Some(v) = val {
            self.attr(name, v);
        }
    }

    /// Appends a boolean HTML5/XML-compatible attribute (` name="name"`) when `cond` is `true`.
    pub fn bool_attr(&mut self, name: &str, cond: bool) {
        if cond {
            self.attr(name, name);
        }
    }

    /// Opens an element with escaped `(name, value)` attributes: `<tag a="b">`.
    pub fn open(&mut self, tag: &str, attrs: &[(&str, &str)]) {
        self.0.push('<');
        self.0.push_str(tag);
        for &(k, v) in attrs {
            self.attr(k, v);
        }
        self.0.push('>');
    }

    /// Opens an element with optional/boolean attributes via callback, then writes `>`.
    pub fn open_with(&mut self, tag: &str, f: impl FnOnce(&mut Self)) {
        self.0.push('<');
        self.0.push_str(tag);
        f(self);
        self.0.push('>');
    }

    /// Closes an element: `</tag>`.
    pub fn close(&mut self, tag: &str) {
        let _ = write!(self.0, "</{tag}>");
    }

    /// Appends a void HTML5 element (e.g., `<input .../>`, `<meta .../>`).
    pub fn void_elem(&mut self, tag: &str, attrs: &[(&str, &str)]) {
        self.0.push('<');
        self.0.push_str(tag);
        for &(k, v) in attrs {
            self.attr(k, v);
        }
        self.0.push_str("/>");
    }

    /// Appends a void HTML5 element with custom attributes via callback.
    pub fn void_with(&mut self, tag: &str, f: impl FnOnce(&mut Self)) {
        self.0.push('<');
        self.0.push_str(tag);
        f(self);
        self.0.push_str("/>");
    }

    /// Appends `<tag attrs...>escaped_text</tag>`.
    pub fn text_elem(&mut self, tag: &str, attrs: &[(&str, &str)], body: &str) {
        self.open(tag, attrs);
        self.push_text(body);
        self.close(tag);
    }

    /// Appends `<tag attrs...>...children...</tag>`.
    pub fn elem(&mut self, tag: &str, attrs: &[(&str, &str)], body: impl FnOnce(&mut Self)) {
        self.open(tag, attrs);
        body(self);
        self.close(tag);
    }

    /// Appends `<input type="hidden" name="..." value="..."/>`.
    pub fn hidden_input(&mut self, name: &str, value: &str) {
        self.void_elem(
            "input",
            &[("type", "hidden"), ("name", name), ("value", value)],
        );
    }

    /// Appends `<option value="..." [selected="selected"]>label</option>`.
    pub fn option_selected(&mut self, value: &str, selected: bool, label: &str) {
        self.open_with("option", |o| {
            o.attr("value", value);
            o.bool_attr("selected", selected);
        });
        self.push_text(label);
        self.close("option");
    }

    /// Appends `<script type="application/json" id="...">json</script>`.
    pub fn script_json_raw(&mut self, id: &str, safe_json: &str) {
        self.open("script", &[("type", "application/json"), ("id", id)]);
        self.0.push_str(safe_json);
        self.close("script");
    }
}
