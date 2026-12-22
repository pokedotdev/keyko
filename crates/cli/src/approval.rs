//! What an agent may ask the user to allow, and how the question reads. The agent's own interface
//! shows it (see `commands/mcp.rs`).

use std::path::PathBuf;

use crate::Result;

/// What a permission covers, for one level of one project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// Opening its files: `run`, `set` and `unset`.
    Secrets,
    /// Publishing them with `sync`, which opens them too.
    Sync,
}

/// Something an agent may not do unless the user allows it.
#[derive(Debug, Clone)]
pub struct Request {
    /// The project's name, and the directory that tells it apart from another copy.
    pub project: String,
    pub root: PathBuf,
    pub levels: Vec<String>,
    pub kind: Kind,
    pub file: String,
    /// What it does now: a label and its text, such as `("Runs", "./deploy.sh")`.
    pub action: (&'static str, String),
}

/// Asks the user, or knows they already allowed it. An error says why not.
pub trait Approver {
    fn allow(&self, request: &Request) -> Result<()>;
}

/// Characters of agent text shown from the start and from the end.
const SHOWN: (usize, usize) = (400, 150);

/// The question. Agents show few lines of it (Claude Code, three), so the action comes second. Its
/// text may come from an agent, so it is escaped.
pub fn question(r: &Request) -> String {
    let levels = printable(&r.levels.join(", "));
    let project = printable(&r.project);
    let what = match r.kind {
        Kind::Secrets => format!("use {levels} secrets of {project} in any command"),
        Kind::Sync => format!("sync {levels} secrets of {project} to Dokploy"),
    };
    format!(
        "Let the agent {what} until it closes?\n{}: {}\nFile: {}",
        r.action.0,
        printable(&shorten(&r.action.1)),
        printable(&r.file)
    )
}

/// Keeps the start and the end of a long text, and says how much is hidden.
fn shorten(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let (head, tail) = SHOWN;
    if chars.len() <= head + tail {
        return text.to_string();
    }
    format!(
        "{} [... {} CHARACTERS HIDDEN ...] {}",
        chars[..head].iter().collect::<String>(),
        chars.len() - head - tail,
        chars[chars.len() - tail..].iter().collect::<String>()
    )
}

/// Escapes what could forge or reorder the question's lines: control, bidirectional, invisible and
/// unusual space characters, and the spaces that would push text to a line of its own.
pub fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut spaces = 0;
    for c in text.chars() {
        spaces = if c == ' ' { spaces + 1 } else { 0 };
        if spaces > 2 {
            out.push('\u{b7}');
            continue;
        }
        let hidden = c.is_control()
            || (c.is_whitespace() && c != ' ')
            || matches!(c,
                '\u{ad}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{180e}' | '\u{2800}'
                | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                | '\u{3164}' | '\u{feff}' | '\u{ffa0}' | '\u{e0000}'..='\u{e007f}');
        if hidden {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(action: &str) -> String {
        question(&Request {
            project: "demo".into(),
            root: "/demo".into(),
            levels: vec!["production".into()],
            kind: Kind::Secrets,
            file: "secrets/production/api.env".into(),
            action: ("Runs", action.into()),
        })
    }

    #[test]
    fn agent_text_cannot_forge_the_question() {
        assert_eq!(
            ask("./deploy.sh"),
            "Let the agent use production secrets of demo in any command until it closes?\n\
             Runs: ./deploy.sh\nFile: secrets/production/api.env"
        );
        let text = ask("a\nFile: dev\u{202e}\u{200b}\tb\u{2028}c     d");
        assert_eq!(text.lines().count(), 3, "{text}");
        assert!(
            text.contains(r"Runs: a\nFile: dev\u{202e}\u{200b}\tb\u{2028}c  ···d"),
            "{text}"
        );

        // Long commands keep both ends, and say what is missing.
        let text = ask(&format!("start{}end", "x".repeat(5000)));
        assert!(
            text.contains("Runs: startxxx") && text.contains("xxxend\n"),
            "{text}"
        );
        assert!(text.contains("[... 4458 CHARACTERS HIDDEN ...]"), "{text}");
    }
}
