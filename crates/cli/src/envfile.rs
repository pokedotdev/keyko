//! `.env` files as people write them: quotes, `export`, comments, values over several lines. Tools
//! read some of these differently, so what is unclear is reported, never guessed. Errors name
//! lines, never their text: a line that does not parse may be part of a secret.

use std::collections::BTreeSet;

use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Quote {
    None,
    Single,
    Double,
    Backtick,
}

/// How to read a value that is unclear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    /// Only if it is clear.
    Plain,
    /// As it is written: `$`, `#` and backslashes are part of the value.
    Literal,
    /// As a shell does: resolves `$NAME`, `${NAME}`, `${NAME:-default}` and backslash escapes.
    Expand,
}

pub struct Var {
    pub name: String,
    pub line: usize,
    quote: Quote,
    text: Zeroizing<String>,
    /// The file sets it more than once, so a reference to it depends on where it is.
    repeated: bool,
}

/// Why a file cannot be read, and where.
#[derive(Debug, PartialEq, Eq)]
pub struct Unreadable {
    pub line: usize,
    pub why: &'static str,
}

/// The variables of a file, in order. A name set twice counts once, with its last value, as every
/// tool reads it.
pub fn parse(text: &str) -> Result<Vec<Var>, Unreadable> {
    let text = Zeroizing::new(
        text.strip_prefix('\u{feff}')
            .unwrap_or(text)
            .replace("\r\n", "\n"),
    );
    let mut vars: Vec<Var> = Vec::new();
    let mut rest: &str = &text;
    let mut line = 0;
    while !rest.is_empty() {
        line += 1;
        let (this, next) = rest.split_once('\n').unwrap_or((rest, ""));
        let trimmed = this.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            rest = next;
            continue;
        }
        let at = |why| Unreadable { line, why };
        let body = this.trim_start();
        let body = match body.strip_prefix("export") {
            Some(b) if b.starts_with([' ', '\t']) => b.trim_start(),
            _ => body,
        };
        let end = body
            .find(|c: char| !(c.is_ascii_alphanumeric() || "_.-".contains(c)))
            .unwrap_or(body.len());
        let (name, after) = body.split_at(end);
        let Some(raw) = after.trim_start().strip_prefix('=') else {
            return Err(at("is not NAME=value"));
        };
        if name.is_empty() {
            return Err(at("is not NAME=value"));
        }
        let value = raw.trim_start_matches([' ', '\t']);
        let quote = match value.chars().next() {
            Some('\'') => Quote::Single,
            Some('"') => Quote::Double,
            Some('`') => Quote::Backtick,
            _ => Quote::None,
        };
        let start = line;
        let value = if quote == Quote::None {
            rest = next;
            uncommented(value, raw.len() != value.len()).to_string()
        } else {
            // The value may go on over the next lines.
            let from = &rest[this.len() - value.len() + 1..];
            let close = closing(from, quote).ok_or(at("opens a quote that never closes"))?;
            let (inside, tail) = (&from[..close], &from[close + 1..]);
            let (tail, next) = tail.split_once('\n').unwrap_or((tail, ""));
            if !(tail.trim().is_empty() || tail.trim_start().starts_with('#')) {
                return Err(at("has text after its closing quote"));
            }
            line += inside.matches('\n').count();
            rest = next;
            inside.to_string()
        };
        let value = Zeroizing::new(value);
        if value.starts_with("encrypted:") || value.starts_with("ENC[") {
            return Err(Unreadable {
                line: start,
                why: "is already encrypted by another tool; decrypt it with that tool and pipe the result to keyko import -",
            });
        }
        if value
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err(Unreadable {
                line: start,
                why: "has control characters",
            });
        }
        let before = vars.len();
        vars.retain(|v| v.name != name);
        vars.push(Var {
            name: name.to_string(),
            line: start,
            quote,
            text: value,
            repeated: vars.len() < before,
        });
    }
    Ok(vars)
}

/// Where a quoted value ends, given the text after its opening quote.
fn closing(text: &str, quote: Quote) -> Option<usize> {
    let end = match quote {
        Quote::Single => '\'',
        Quote::Backtick => '`',
        _ => '"',
    };
    let mut escaped = false;
    for (i, c) in text.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' && quote == Quote::Double {
            escaped = true;
        } else if c == end {
            return Some(i);
        }
    }
    None
}

/// An unquoted value without its comment, which starts at a `#` after a space.
fn uncommented(value: &str, spaced: bool) -> &str {
    let mut space = spaced;
    for (i, c) in value.char_indices() {
        if c == '#' && space {
            return value[..i].trim_end();
        }
        space = c.is_whitespace();
    }
    value.trim_end()
}

/// Whether a `$` in the text may refer to another variable.
fn has_reference(text: &str) -> bool {
    text.match_indices('$').any(|(i, _)| {
        text[i + 1..]
            .starts_with(|c: char| c.is_ascii_alphabetic() || c == '_' || c == '{' || c == '(')
            || text[..i].ends_with('\\')
    })
}

impl Var {
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Why tools may read this value differently, if they may.
    pub fn unclear(&self) -> Option<&'static str> {
        if self.text.contains('\n') {
            Some("spans several lines")
        } else if self.quote != Quote::Single && has_reference(&self.text) {
            Some("has a $ that may refer to another variable")
        } else if self.quote == Quote::Double && self.text.contains('\\') {
            Some("has backslash escapes, such as \\n")
        } else if self.quote == Quote::Backtick {
            Some("is in backticks, which some tools read as quotes and a shell runs as a command")
        } else if self.quote != Quote::Single && self.text.contains('`') {
            Some("has a backtick, which a shell runs as a command")
        } else if self.quote == Quote::None && self.text.contains('#') {
            Some("has a # that may start a comment")
        } else if self.quote == Quote::None && self.text.contains(['"', '\'']) {
            Some("has quotes inside, which a shell removes")
        } else {
            None
        }
    }

    /// Whether it looks like a key of a real production account, going by known prefixes.
    pub fn looks_live(&self) -> bool {
        let start: String = self.text.chars().take(16).collect();
        start.contains("_live_") || start.starts_with("live_") || start.contains("_production_")
    }

    /// Whether two values are the same, for values long enough to mean something.
    pub fn same_secret(&self, other: &Var) -> bool {
        self.text.len() >= 8 && self.text == other.text
    }

    /// The value as keyko stores it, on one line: sops writes line breaks as `\n`.
    pub fn value(&self, how: Reading, vars: &[Var]) -> Result<Zeroizing<String>, String> {
        let value = match how {
            Reading::Plain => match self.unclear() {
                Some(why) => return Err(why.to_string()),
                None => self.text.clone(),
            },
            Reading::Literal => self.text.clone(),
            Reading::Expand => self.expand(vars, &mut BTreeSet::new())?,
        };
        if value.contains('\r') {
            return Err("has a carriage return, which keyko cannot store".into());
        }
        Ok(Zeroizing::new(value.replace('\n', "\\n")))
    }

    /// Whether its stored value has `\n` where the program may expect line breaks.
    pub fn breaks_lines(&self, how: Reading) -> bool {
        self.text.contains('\n')
            || (how == Reading::Expand && self.quote == Quote::Double && self.text.contains("\\n"))
    }

    fn expand(
        &self,
        vars: &[Var],
        visiting: &mut BTreeSet<String>,
    ) -> Result<Zeroizing<String>, String> {
        if self.quote == Quote::Single {
            return Ok(self.text.clone());
        }
        if self.quote == Quote::Backtick {
            return Err("runs a command, with backticks".into());
        }
        if !visiting.insert(self.name.clone()) {
            return Err(format!("refers to itself through {}", self.name));
        }
        let mut out = Zeroizing::new(String::with_capacity(self.text.len()));
        let mut rest: &str = &self.text;
        while let Some(c) = rest.chars().next() {
            let tail = &rest[c.len_utf8()..];
            let next = tail.chars().next();
            match (c, next) {
                ('\\', Some(n)) if n == '$' || (self.quote == Quote::Double) => {
                    match n {
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        '"' | '\\' | '$' | '`' => out.push(n),
                        _ => {
                            out.push('\\');
                            out.push(n);
                        }
                    }
                    rest = &tail[n.len_utf8()..];
                }
                ('`', _) => return Err("runs a command, with backticks".into()),
                ('"' | '\'', _) if self.quote == Quote::None => {
                    return Err("has quotes inside, which keyko does not resolve".into());
                }
                ('$', Some('(')) => return Err("runs a command, with $(...)".into()),
                ('$', Some('{')) => {
                    let end = tail.find('}').ok_or("has a ${ that never closes")?;
                    let inside = &tail[1..end];
                    let (name, default) = match inside.split_once(":-") {
                        Some((n, d)) => (n, Some(d)),
                        None => (inside, None),
                    };
                    if !crate::dotenv::valid_var(name) || default.is_some_and(|d| d.contains('$')) {
                        return Err("has a ${...} that keyko cannot resolve".into());
                    }
                    out.push_str(&resolve(name, default, vars, visiting)?);
                    rest = &tail[end + 1..];
                }
                ('$', Some(n)) if n.is_ascii_alphabetic() || n == '_' => {
                    let end = tail
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .unwrap_or(tail.len());
                    out.push_str(&resolve(&tail[..end], None, vars, visiting)?);
                    rest = &tail[end..];
                }
                _ => {
                    out.push(c);
                    rest = tail;
                }
            }
        }
        visiting.remove(&self.name);
        Ok(out)
    }
}

/// The value of another variable of the same file.
fn resolve(
    name: &str,
    default: Option<&str>,
    vars: &[Var],
    visiting: &mut BTreeSet<String>,
) -> Result<Zeroizing<String>, String> {
    match (vars.iter().find(|v| v.name == name), default) {
        (Some(v), _) if v.repeated => {
            Err("refers to a variable that the file sets more than once".into())
        }
        (Some(v), Some(d)) if v.is_empty() => Ok(Zeroizing::new(d.to_string())),
        (Some(v), _) => v.expand(vars, visiting),
        (None, Some(d)) => Ok(Zeroizing::new(d.to_string())),
        // The name may be part of a password with a `$`, so it is not shown.
        (None, None) => Err("refers to a variable that is not in the same file".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str, name: &str, how: Reading) -> Result<String, String> {
        let vars = parse(text).unwrap();
        let var = vars.iter().find(|v| v.name == name).unwrap();
        var.value(how, &vars).map(|v| v.to_string())
    }

    #[test]
    fn reads_what_every_tool_reads_alike() {
        let text = "\u{feff}# comment\r\nA=1\r\n\n  export B = two words  # note\nC='it is $5 # \\n'\nD=\"x y\" # note\nE=\nF= # note\nG=a=b==\nH='{\"a\": \"`\"}'\nA=last\nI=$5\nJ=C:\\new\n";
        for (name, value) in [
            ("A", "last"),
            ("B", "two words"),
            ("C", "it is $5 # \\n"),
            ("D", "x y"),
            ("E", ""),
            ("F", ""),
            ("G", "a=b=="),
            ("H", "{\"a\": \"`\"}"),
            ("I", "$5"),
            ("J", "C:\\new"),
        ] {
            assert_eq!(read(text, name, Reading::Plain).unwrap(), value, "{name}");
        }
        assert_eq!(parse(text).unwrap().len(), 10);
    }

    #[test]
    fn says_what_is_unclear_instead_of_guessing() {
        let text = "HOST=db\nURL=pg://$HOST/x\nPASS=\"a$b\"\nCOLOR=#fff\nTAG=a#b\nKEY=\"l1\\nl2\"\nPEM=\"-----BEGIN\nabc=\n-----END\"\nQ=\"say \\\"hi\\\"\"\nAFTER=1\n";
        let why = |name: &str| read(text, name, Reading::Plain).unwrap_err();
        assert!(why("URL").contains('$') && why("PASS").contains('$'));
        assert!(why("COLOR").contains('#') && why("TAG").contains('#'));
        assert!(why("KEY").contains("backslash") && why("Q").contains("backslash"));
        assert!(why("PEM").contains("several lines"));
        let vars = parse(text).unwrap();
        assert_eq!(vars.last().unwrap().line, 11);

        for (name, value) in [
            ("URL", "pg://$HOST/x"),
            ("PASS", "a$b"),
            ("COLOR", "#fff"),
            ("KEY", "l1\\nl2"),
            ("PEM", "-----BEGIN\\nabc=\\n-----END"),
            ("Q", "say \\\"hi\\\""),
        ] {
            assert_eq!(read(text, name, Reading::Literal).unwrap(), value, "{name}");
        }
        for (name, value) in [
            ("URL", "pg://db/x"),
            ("TAG", "a#b"),
            ("KEY", "l1\\nl2"),
            ("Q", "say \"hi\""),
        ] {
            assert_eq!(read(text, name, Reading::Expand).unwrap(), value, "{name}");
        }
        assert!(read(text, "PASS", Reading::Expand).is_err());

        // A shell would run, or take quotes away from, what other tools keep.
        let text = "RUN=`echo hi`\nMID=a`id`b\nIN=\"a`id`\"\nQUOTES=foo\"bar\"baz\nJSON={'a':1}\n";
        for (name, literal) in [
            ("RUN", "echo hi"),
            ("MID", "a`id`b"),
            ("IN", "a`id`"),
            ("QUOTES", "foo\"bar\"baz"),
            ("JSON", "{'a':1}"),
        ] {
            assert!(read(text, name, Reading::Plain).is_err(), "{name}");
            assert!(read(text, name, Reading::Expand).is_err(), "{name}");
            assert_eq!(read(text, name, Reading::Literal).unwrap(), literal);
        }
    }

    #[test]
    fn expands_like_a_shell() {
        let text =
            "A=1\nE=\nB=\"${A}-${E:-none}-${X:-y}-\\$A\"\nC=${D}\nD=$C\nR=$(id)\nS='$A'\nT=$S\n";
        assert_eq!(read(text, "B", Reading::Expand).unwrap(), "1-none-y-$A");
        assert_eq!(read(text, "T", Reading::Expand).unwrap(), "$A");
        // B depends on which A comes before it.
        let twice = read("A=one\nB=$A\nA=two\n", "B", Reading::Expand);
        assert!(twice.unwrap_err().contains("more than once"));
        assert!(
            read(text, "C", Reading::Expand)
                .unwrap_err()
                .contains("itself")
        );
        assert!(
            read(text, "R", Reading::Expand)
                .unwrap_err()
                .contains("command")
        );
    }

    #[test]
    fn errors_name_lines_and_never_their_text() {
        for (text, line) in [
            ("A=1\nKEY=-----BEGIN KEY-----\nMIIEsecret\nabc=\n", 3),
            ("CFG={\n  \"a\": \"b=c\"\n}\n", 2),
            ("A=\"never closed\nB=2\n", 1),
            ("A='x'y\n", 1),
            ("A=1\nB=encrypted:abc\n", 2),
            ("=x\n", 1),
        ] {
            let err = parse(text).err().unwrap();
            assert_eq!(err.line, line, "{text}");
            assert!(!err.why.contains("secret"));
        }
    }

    #[test]
    fn hints_without_values() {
        let vars = parse("A=sk_live_123456\nB=sk_test_123456\nC=sk_live_123456\nD=true\nE=true\n")
            .unwrap();
        assert!(vars[0].looks_live() && !vars[1].looks_live());
        assert!(vars[0].same_secret(&vars[2]) && !vars[0].same_secret(&vars[1]));
        assert!(!vars[3].same_secret(&vars[4]), "short values say nothing");
    }
}
