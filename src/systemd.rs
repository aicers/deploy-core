//! The one systemd serialization and rejection rule this crate holds.
//!
//! A [`crate::module_spec::UnitTemplate`] is a closed structured record rather
//! than templated text, which removes placeholder substitution but not
//! systemd's own parsing of a unit file. So the escaping rule lives here, once,
//! with two entry points:
//!
//! - [`is_representable`] is the **rejection** half. It answers the narrow
//!   question *can this byte sequence appear in a unit file at all?* and is
//!   what the spec validator applies to package-declared strings. It is not a
//!   command-safety check and says nothing about what a string means to a
//!   program that later receives it — a value that becomes an argument of a
//!   root-run command carries its own domain grammar instead (see
//!   [`crate::module_spec::ReloadSpec`]).
//! - [`render`] is the **serialization** half. It turns an already
//!   host-resolved value into the directive text a unit file carries. Its only
//!   production caller is [`crate::render`].
//!
//! A path-taking directive such as `PathChanged=` holds its value unquoted, so
//! it has its own crate-internal pair: `is_path_representable` refuses what
//! that unquoted value cannot carry unchanged, and `render_path` serializes
//! the rest.
//!
//! Exactly one copy of these rules exists, because two repositories render
//! bytes from the same record and any second copy is a silent divergence.

/// A resolved value about to become unit-file directive text.
///
/// Every variant carries a value that has already been resolved host-side: this
/// type knows nothing about [`crate::module_spec::RenderVar`] and resolves
/// nothing. [`UnitValue::MainPid`] is the one exception and exists because
/// `$MAINPID` is systemd's own expansion rather than a value anybody resolves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitValue<'a> {
    /// One element of `ExecStart=`, `ExecReload=` or `WorkingDirectory=`.
    Argument(&'a str),
    /// The literal `$MAINPID`, which systemd expands itself.
    MainPid,
    /// One `Environment=` entry, rendered as the quoted `KEY=VALUE` body.
    Environment {
        /// Variable name, already validated against the key grammar.
        key: &'a str,
        /// Variable value.
        value: &'a str,
    },
    /// The whole-line body of `Description=`.
    Description(&'a str),
}

/// The text systemd expands to the main process id.
const MAIN_PID: &str = "$MAINPID";

/// Reports whether `value` can be represented in a unit file at all: it is
/// non-empty and carries no control character (which covers NUL, `\n` and
/// `\r`).
///
/// This is the rejection half of the rule [`render`] serializes. Nothing else
/// is claimed: a representable string can still be a nonsensical argument to
/// whatever eventually receives it, which is why the strings that become
/// arguments of a root-run command are validated against their own grammars.
#[must_use]
pub fn is_representable(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(char::is_control)
}

/// Renders one resolved `value` as the directive text it contributes,
/// without its directive name.
///
/// An [`UnitValue::Argument`] is emitted bare when its raw text is bare-safe —
/// every byte in `0x21..=0x7E` and none of `"`, `'` or `\` — and wrapped in
/// double quotes otherwise; either way `%` is doubled to `%%` and `$` to `$$`.
/// The bare-safe test reads the **raw** value while the emitted text is the
/// doubled one, so a value carrying `%` or `$` stays bare and is still doubled.
/// An [`UnitValue::Environment`] entry is always quoted and doubles `%` but
/// **not** `$`, because systemd performs no variable expansion there. An
/// [`UnitValue::Description`] is a whole line, unquoted, with `%` doubled.
///
/// The caller joins argument elements with a single space and prefixes the
/// directive name; the canonical section layout and directive order live with
/// the record this renders from.
#[must_use]
pub fn render(value: UnitValue<'_>) -> String {
    match value {
        UnitValue::Argument(raw) => {
            let doubled = double(raw, true);
            if is_bare_safe(raw) {
                doubled
            } else {
                quote(&doubled)
            }
        }
        UnitValue::MainPid => MAIN_PID.to_string(),
        UnitValue::Environment { key, value } => quote(&double(&format!("{key}={value}"), false)),
        UnitValue::Description(raw) => double(raw, false),
    }
}

/// Reports whether `raw` survives systemd's parsing unchanged as the whole
/// value of a path-taking directive, such as a `.path` unit's
/// `PathChanged=`, once [`render_path`] has serialized it.
///
/// That value is neither quoted nor unescaped, so beyond [`is_representable`]
/// three more things change what systemd reads, and each is refused:
///
/// - a line ending in a backslash continues onto the next line, so the
///   backslash turns into a space and the following directive is joined onto
///   the path. Every trailing backslash is refused, although an even run
///   would survive, so the rule needs no counting;
/// - leading and trailing whitespace is stripped from the value. A trailing
///   space is refused; a leading one is covered by the next rule;
/// - a value that is not absolute is ignored with a warning, which leaves the
///   path unwatched, so the value must start with `/`.
///
/// systemd also simplifies the path — collapsing `//`, dropping `/./` and a
/// trailing `/` — which names the same file, so that is not refused.
#[must_use]
pub(crate) fn is_path_representable(raw: &str) -> bool {
    is_representable(raw) && raw.starts_with('/') && !raw.ends_with(['\\', ' '])
}

/// Renders one resolved path as the whole value of a path-taking directive,
/// such as a `.path` unit's `PathChanged=`, without its directive name.
///
/// systemd takes that value as it stands — no quoting and no unquoting — and
/// expands specifiers in it but not variables, so the path is emitted
/// unquoted with `%` doubled and `$` left alone, exactly as a
/// [`UnitValue::Description`] line is. A path is held to
/// [`is_path_representable`] before it reaches here, since nothing in this
/// serialization can carry what that rule refuses.
pub(crate) fn render_path(raw: &str) -> String {
    double(raw, false)
}

/// Doubles `%` to `%%`, and `$` to `$$` when `dollars` is set.
fn double(value: &str, dollars: bool) -> String {
    let percent_doubled = value.replace('%', "%%");
    if dollars {
        percent_doubled.replace('$', "$$")
    } else {
        percent_doubled
    }
}

/// Reports whether `raw` may be emitted without surrounding quotes.
///
/// The empty string is not bare-safe: emitting it bare would contribute no
/// bytes at all rather than an empty argument. It cannot reach here from a
/// validated template — [`is_representable`] rejects it — and this keeps the
/// serializer total anyway.
fn is_bare_safe(raw: &str) -> bool {
    !raw.is_empty()
        && raw
            .bytes()
            .all(|byte| matches!(byte, 0x21..=0x7E) && !matches!(byte, b'"' | b'\'' | b'\\'))
}

/// Wraps `value` in double quotes, escaping `\` to `\\` and `"` to `\"`.
fn quote(value: &str) -> String {
    let escaped = value.replace('\\', r"\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests {
    use super::{UnitValue, is_path_representable, is_representable, render, render_path};

    #[test]
    fn a_path_value_is_unquoted_with_only_percent_doubled() {
        assert_eq!(
            render_path("/var/lib/clumit-security/agent/siro/cert.pem"),
            "/var/lib/clumit-security/agent/siro/cert.pem"
        );
        assert_eq!(render_path("/a b/50%/$x"), "/a b/50%%/$x");
    }

    /// Reads the value systemd takes for `key` from unit-file `text`, modeling
    /// the parts of its parser a `PathChanged=` value meets: a line ending in
    /// an odd run of backslashes continues onto the next, with that backslash
    /// turned into a space; the value is stripped of surrounding whitespace; a
    /// value that is not absolute is ignored; and `%%` expands to `%`. The
    /// path simplification systemd also applies is left out, since it names
    /// the same file. Returns `None` when systemd would watch no path.
    fn systemd_reads_path(text: &str, key: &str) -> Option<String> {
        let mut logical = Vec::new();
        let mut pending: Option<String> = None;
        for line in text.lines() {
            let mut joined = pending.take().unwrap_or_default();
            joined.push_str(line);
            let trailing = line.chars().rev().take_while(|&c| c == '\\').count();
            if trailing % 2 == 1 {
                joined.pop();
                joined.push(' ');
                pending = Some(joined);
            } else {
                logical.push(joined);
            }
        }
        logical.extend(pending);
        let value = logical
            .iter()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))?
            .trim_matches([' ', '\t']);
        value.starts_with('/').then(|| value.replace("%%", "%"))
    }

    /// Renders `raw` the way the restart watch unit carries it, with another
    /// directive on the following line for a continuation to swallow.
    fn path_unit_text(raw: &str) -> String {
        format!("[Path]\nPathChanged={}\nUnit=x.service\n", render_path(raw))
    }

    #[test]
    fn an_accepted_path_survives_systemd_parsing_unchanged() {
        for raw in [
            "/var/lib/clumit-security/agent/siro/cert.pem",
            "/a b/c",
            "/50%/x",
            "/%%/x",
            "/$HOME/x",
            "/a\\b",
            "/a\\\\b",
            "/a\\ /b",
            "/\"q\"/'s'",
            "/#;=/x",
            "/",
        ] {
            assert!(is_path_representable(raw), "{raw:?} must be accepted");
            assert_eq!(
                systemd_reads_path(&path_unit_text(raw), "PathChanged").as_deref(),
                Some(raw),
                "{raw:?} does not survive"
            );
            // The following directive is still read on its own.
            assert_eq!(
                systemd_reads_path(&path_unit_text(raw), "Unit").as_deref(),
                None,
                "{raw:?} disturbed the next line"
            );
        }
    }

    #[test]
    fn a_path_systemd_would_read_differently_is_refused() {
        for (raw, why) in [
            (
                "/a\\",
                "a continuation joins the next directive onto the path",
            ),
            ("/a\\\\\\", "an odd run of backslashes continues the line"),
            (
                "/a\\\\",
                "an even run survives, but every trailing backslash is refused",
            ),
            ("/a ", "trailing whitespace is stripped"),
            (" /a", "leading whitespace is stripped"),
            ("a/b", "a relative path is ignored"),
            ("./a", "a relative path is ignored"),
            ("", "not representable at all"),
            ("/a\nb", "not representable at all"),
            ("/a\tb", "not representable at all"),
        ] {
            assert!(
                !is_path_representable(raw),
                "{raw:?} must be refused: {why}"
            );
        }
        // The model agrees that the refused continuation case was broken.
        assert_eq!(
            systemd_reads_path(&path_unit_text("/a\\"), "PathChanged").as_deref(),
            Some("/a Unit=x.service")
        );
    }

    #[test]
    fn the_rejection_half_refuses_the_unrepresentable_classes() {
        for bad in [
            "\0",
            "a\0b",
            "line\nbreak",
            "carriage\rreturn",
            "bell\x07",
            "",
        ] {
            assert!(!is_representable(bad), "{bad:?} must be rejected");
        }
        for good in ["/opt/bin/roxyd", "-c", "a b", "%", "$", "\"", "'", "\\"] {
            assert!(is_representable(good), "{good:?} must be accepted");
        }
    }

    #[test]
    fn a_bare_safe_argument_is_emitted_unquoted() {
        assert_eq!(
            render(UnitValue::Argument("/opt/clumit-security/bin/roxyd")),
            "/opt/clumit-security/bin/roxyd"
        );
        assert_eq!(render(UnitValue::Argument("--ca-certs")), "--ca-certs");
    }

    #[test]
    fn an_argument_doubles_both_percent_and_dollar() {
        assert_eq!(render(UnitValue::Argument("100%done")), "100%%done");
        assert_eq!(render(UnitValue::Argument("$HOME")), "$$HOME");
    }

    #[test]
    fn the_bare_safe_test_reads_the_raw_value_while_the_output_is_the_doubled_one() {
        // `%` and `$` are both inside the bare-safe set, so a value carrying
        // them stays unquoted — and is still doubled. Pinning this keeps an
        // implementation from testing the doubled text and quoting instead.
        for (raw, expected) in [("a%b", "a%%b"), ("a$b", "a$$b"), ("%$", "%%$$")] {
            let rendered = render(UnitValue::Argument(raw));
            assert_eq!(rendered, expected);
            assert!(!rendered.starts_with('"'), "{raw:?} got: {rendered}");
        }
    }

    #[test]
    fn an_argument_leaving_the_bare_safe_set_is_quoted_and_escaped() {
        assert_eq!(render(UnitValue::Argument("a b")), "\"a b\"");
        assert_eq!(render(UnitValue::Argument("it's")), "\"it's\"");
        assert_eq!(render(UnitValue::Argument("say \"hi\"")), r#""say \"hi\"""#);
        assert_eq!(render(UnitValue::Argument(r"a\b")), r#""a\\b""#);
        // Leaving the set does not switch the doubling off.
        assert_eq!(render(UnitValue::Argument("a %$ b")), "\"a %%$$ b\"");
    }

    #[test]
    fn main_pid_renders_bare_and_undoubled() {
        assert_eq!(render(UnitValue::MainPid), "$MAINPID");
    }

    #[test]
    fn an_environment_entry_is_always_quoted_and_leaves_dollar_alone() {
        // systemd performs no variable expansion in `Environment=`, so `$` is
        // not doubled there while `%` still is. The asymmetry is the point.
        assert_eq!(
            render(UnitValue::Environment {
                key: "RUST_LOG",
                value: "info",
            }),
            r#""RUST_LOG=info""#
        );
        assert_eq!(
            render(UnitValue::Environment {
                key: "PROMPT",
                value: "$USER 50%",
            }),
            r#""PROMPT=$USER 50%%""#
        );
        assert_eq!(
            render(UnitValue::Environment {
                key: "Q",
                value: r#"a"b\c"#,
            }),
            r#""Q=a\"b\\c""#
        );
    }

    #[test]
    fn a_description_is_a_whole_unquoted_line_with_percent_doubled() {
        assert_eq!(
            render(UnitValue::Description("Clumit Security review")),
            "Clumit Security review"
        );
        assert_eq!(render(UnitValue::Description("50% done")), "50%% done");
        // `$` is not doubled on a `Description=` line either.
        assert_eq!(render(UnitValue::Description("a $ b")), "a $ b");
    }
}
