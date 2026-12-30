//! Text from elsewhere (peers' certificates, the node, an enrollment
//! server) on a terminal: control characters could move the cursor,
//! rewrite earlier lines or set the window title, and bidirectional
//! overrides could make text read differently than it is.

use std::borrow::Cow;

pub use crate::weft_enroll::text::escaped;

/// A TOML error in `text` as "line L, column C: message", without the
/// excerpt of the file the error's own text shows: configuration files
/// may hold keys inline, and errors end up in logs.
pub fn toml_error(text: &str, error: &toml::de::Error) -> String {
    let message = without_value(error.message().trim_end());
    let Some(span) = error.span() else {
        return message.into_owned();
    };
    let before = text.get(..span.start).unwrap_or(text);
    let line = before.matches('\n').count() + 1;
    let column = before.len() - before.rfind('\n').map_or(0, |i| i + 1) + 1;
    format!("line {line}, column {column}: {message}")
}

/// A TOML error's message without the value it quotes: "invalid type:
/// string "...", expected a sequence" has the whole value, which is the
/// key itself where one is inline in a setting of another type.
fn without_value(message: &str) -> Cow<'_, str> {
    for start in ["invalid type: ", "invalid value: "] {
        let Some(rest) = message.strip_prefix(start) else {
            continue;
        };
        // "string "..."", "integer `1`": the kind is the first word, and
        // what was expected follows the value (the last ", expected", as
        // the value can contain one)
        let kind = rest.split([' ', ',']).next().unwrap_or_default();
        let expected = rest.rfind(", expected ").map_or("", |i| &rest[i..]);
        return Cow::Owned(format!("{start}{kind}{expected}"));
    }
    // whatever else quotes a value: no message is worth a key in the logs
    if message.contains("-----BEGIN") {
        return Cow::Borrowed("invalid value");
    }
    Cow::Borrowed(message)
}

/// `text` with those characters written as `\uXXXX` (a surrogate pair
/// beyond the BMP, as JSON has it): visible, and still valid inside JSON
/// strings.
pub fn for_terminal(text: &str) -> Cow<'_, str> {
    let escaped = |c: char| escaped(c) && c != '\n' && c != '\t';
    if !text.chars().any(escaped) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        match c {
            c if !escaped(c) => out.push(c),
            c => {
                let mut units = [0; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    Cow::Owned(out)
}

/// `println!`, through `for_terminal`.
// for the command line, which the apps' library doesn't have
#[cfg(not(any(target_os = "android", target_os = "ios")))]
macro_rules! safe_println {
    ($($arg:tt)*) => {
        println!("{}", $crate::util::text::for_terminal(&format!($($arg)*)))
    };
}

/// `print!`, through `for_terminal`.
// for the command line, which the apps' library doesn't have
#[cfg(not(any(target_os = "android", target_os = "ios")))]
macro_rules! safe_print {
    ($($arg:tt)*) => {
        print!("{}", $crate::util::text::for_terminal(&format!($($arg)*)))
    };
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) use {safe_print, safe_println};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_errors_dont_quote_the_file() {
        #[derive(serde::Deserialize, Debug)]
        #[allow(dead_code)]
        struct C {
            key: String,
            port: u16,
        }
        let text = "port = 1\nkey = [\"-----BEGIN SECRET-----abc\"]\n";
        let e = toml::from_str::<C>(text).unwrap_err();
        assert!(e.to_string().contains("SECRET"), "the excerpt we avoid");
        let ours = toml_error(text, &e);
        assert!(!ours.contains("SECRET"), "{ours}");
        assert!(ours.starts_with("line 2, column 7: "), "{ours}");
    }

    #[test]
    fn toml_errors_dont_quote_a_value_of_the_wrong_type() {
        #[derive(serde::Deserialize, Debug)]
        #[allow(dead_code)]
        struct C {
            keys: Vec<String>,
        }
        let text = "keys = \"-----BEGIN SECRET-----abc, expected x\"\n";
        let e = toml::from_str::<C>(text).unwrap_err();
        assert!(e.message().contains("SECRET"), "what we avoid: {e}");
        let ours = toml_error(text, &e);
        assert!(!ours.contains("SECRET") && !ours.contains("abc"), "{ours}");
        assert_eq!(
            ours,
            "line 1, column 8: invalid type: string, expected a sequence"
        );
        assert_eq!(without_value("unknown field `x`"), "unknown field `x`");
        assert_eq!(
            without_value("unknown variant `-----BEGIN K-----a`, expected `b`"),
            "invalid value"
        );
    }

    #[test]
    fn escapes_what_a_terminal_would_act_on() {
        assert!(matches!(for_terminal("peer a\n\tok"), Cow::Borrowed(_)));
        assert_eq!(
            for_terminal("a\x1b]0;title\x07b"),
            "a\\u001b]0;title\\u0007b"
        );
        assert_eq!(for_terminal("x\r\u{9b}2J"), "x\\u000d\\u009b2J");
        assert_eq!(for_terminal("evil\u{202e}gpj.exe"), "evil\\u202egpj.exe");
        assert_eq!(for_terminal("tag\u{e0041}"), "tag\\udb40\\udc41");
        let json = for_terminal("\"\u{e0041}\"");
        assert_eq!(serde_json::from_str::<String>(&json).unwrap(), "\u{e0041}");
        // inside a JSON string, the escapes are JSON's
        let json = for_terminal("\"\u{202e}\"");
        assert_eq!(serde_json::from_str::<String>(&json).unwrap(), "\u{202e}");
    }
}
