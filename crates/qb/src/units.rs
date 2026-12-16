//! The systemd units this release ships, embedded in the binary, and the directive-level drift
//! of an installed copy from them (`qb units check`). Reads nothing but the text it is given.

use std::fmt;

/// The shipped units by file name.
const SHIPPED: [(&str, &str); 4] = [
    (
        "qbd.service",
        include_str!("../../../deploy/systemd/qbd.service"),
    ),
    (
        "qbd.socket",
        include_str!("../../../deploy/systemd/qbd.socket"),
    ),
    (
        "qb-agent.service",
        include_str!("../../../deploy/systemd/qb-agent.service"),
    ),
    (
        "qb-gateway.service",
        include_str!("../../../deploy/systemd/qb-gateway.service"),
    ),
];

/// The text of the shipped unit named `name`, `None` for a name this release does not ship.
#[must_use]
pub fn shipped(name: &str) -> Option<&'static str> {
    SHIPPED
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, text)| *text)
}

/// The file names of the shipped units.
pub fn names() -> impl Iterator<Item = &'static str> {
    SHIPPED.iter().map(|(n, _)| *n)
}

/// A line of a unit file that is neither a section header, a comment nor an assignment.
#[derive(Debug, PartialEq, Eq)]
pub struct Malformed {
    /// 1-based number of the line the bad entry starts on.
    pub line: usize,
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "line {}: neither a [section], a comment nor a `Key=value`",
            self.line
        )
    }
}

impl std::error::Error for Malformed {}

/// Directives that take one value, where systemd's last assignment wins: the ones of this kind
/// the shipped units set, and a few more an installed copy commonly adds. Any other directive is
/// compared as a list that each assignment extends, as `Environment` or `ExecStartPre` are.
const SINGLE_VALUED: &[&str] = &[
    "Accept",
    "CPUQuota",
    "CPUWeight",
    "Description",
    "DevicePolicy",
    "DirectoryMode",
    "DynamicUser",
    "Group",
    "KeyringMode",
    "KillMode",
    "KillSignal",
    "LimitNOFILE",
    "LockPersonality",
    "MemoryDenyWriteExecute",
    "MemoryHigh",
    "MemoryMax",
    "MemorySwapMax",
    "Nice",
    "NoNewPrivileges",
    "PrivateDevices",
    "PrivateNetwork",
    "PrivateTmp",
    "PrivateUsers",
    "ProcSubset",
    "ProtectClock",
    "ProtectControlGroups",
    "ProtectHome",
    "ProtectHostname",
    "ProtectKernelLogs",
    "ProtectKernelModules",
    "ProtectKernelTunables",
    "ProtectProc",
    "ProtectSystem",
    "RemoveIPC",
    "RemoveOnStop",
    "Restart",
    "RestartSec",
    "RestrictRealtime",
    "RestrictSUIDSGID",
    "RuntimeDirectoryMode",
    "RuntimeDirectoryPreserve",
    "SocketGroup",
    "SocketMode",
    "SocketUser",
    "StateDirectoryMode",
    "SystemCallErrorNumber",
    "TasksMax",
    "TimeoutStartSec",
    "TimeoutStopSec",
    "Type",
    "UMask",
    "User",
    "WorkingDirectory",
];

/// One directive's effective values in assignment order: an empty assignment clears the list,
/// and an assignment of a [`SINGLE_VALUED`] directive replaces its value.
struct Directive {
    section: String,
    key: String,
    values: Vec<String>,
}

/// The directives of `text` in order of first assignment, with systemd's rules: `#` and `;`
/// lines are comments, a trailing `\` continues the line, whitespace around `=` and between the
/// words of a value collapses, the last assignment of a [`SINGLE_VALUED`] directive wins. Text in
/// quotes keeps its whitespace. A directive whose effective list is empty counts as unset.
fn directives(text: &str) -> Result<Vec<Directive>, Malformed> {
    let mut out: Vec<Directive> = Vec::new();
    let mut section = String::new();
    let mut lines = text.lines().enumerate();
    while let Some((i, raw)) = lines.next() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            line.clone_into(&mut section);
            continue;
        }
        let mut entry = line.to_owned();
        while let Some(head) = entry.strip_suffix('\\') {
            entry = head.to_owned();
            // A comment line inside a continuation is skipped, as systemd does.
            match lines
                .by_ref()
                .map(|(_, l)| l.trim())
                .find(|l| !l.starts_with(['#', ';']))
            {
                Some(next) => {
                    entry.push(' ');
                    entry.push_str(next);
                }
                None => break,
            }
        }
        let Some((key, value)) = entry.split_once('=') else {
            return Err(Malformed { line: i + 1 });
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(Malformed { line: i + 1 });
        }
        let value = collapsed(value);
        let at = out
            .iter()
            .position(|d| d.section == section && d.key == key);
        let directive = if let Some(at) = at {
            &mut out[at]
        } else {
            out.push(Directive {
                section: section.clone(),
                key: key.to_owned(),
                values: Vec::new(),
            });
            out.last_mut().expect("a directive was just pushed")
        };
        if value.is_empty() || SINGLE_VALUED.contains(&key) {
            directive.values.clear();
        }
        if !value.is_empty() {
            directive.values.push(value);
        }
    }
    out.retain(|d| !d.values.is_empty());
    Ok(out)
}

/// `value` with each run of whitespace outside quotes made one space and none at either end; a
/// part in single or double quotes that start a word, a backslash escape inside it included,
/// stays as written, as systemd reads quotes only at the start of a word.
fn collapsed(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut quote = None;
    let mut blank = false;
    let mut chars = value.trim().chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                out.push(c);
                if c == '\\' {
                    out.extend(chars.next());
                } else if c == q {
                    quote = None;
                }
            }
            None if c.is_whitespace() => blank = true,
            None => {
                let word_start = out.is_empty() || blank;
                if blank {
                    out.push(' ');
                    blank = false;
                }
                if word_start && (c == '"' || c == '\'') {
                    quote = Some(c);
                }
                out.push(c);
            }
        }
    }
    out
}

/// The values `list` gives the directive of `d`'s section and key, `None` if it sets none.
fn find<'a>(list: &'a [Directive], d: &Directive) -> Option<&'a [String]> {
    list.iter()
        .find(|o| o.section == d.section && o.key == d.key)
        .map(|o| o.values.as_slice())
}

/// `unset` for no values, else the values joined by ` | `.
fn shown(values: Option<&[String]>) -> String {
    match values {
        None => "unset".to_owned(),
        Some(values) => values.join(" | "),
    }
}

/// One line per directive of `shipped` and `installed` (the texts of the unit file `name`)
/// whose effective values differ: `<name>: [Section] Key: shipped <v>, installed <v>`, the
/// shipped unit's directives first, then the ones only `installed` sets. Empty without drift.
///
/// # Errors
/// A malformed line of `installed` or of `shipped`.
pub fn drift(name: &str, shipped: &str, installed: &str) -> Result<Vec<String>, Malformed> {
    let shipped = directives(shipped)?;
    let installed = directives(installed)?;
    let line = |d: &Directive, ours: Option<&[String]>, theirs: Option<&[String]>| {
        format!(
            "{name}: {} {}: shipped {}, installed {}",
            d.section,
            d.key,
            shown(ours),
            shown(theirs)
        )
    };
    let mut lines = Vec::new();
    for d in &shipped {
        let theirs = find(&installed, d);
        if theirs != Some(d.values.as_slice()) {
            lines.push(line(d, Some(&d.values), theirs));
        }
    }
    for d in &installed {
        if find(&shipped, d).is_none() {
            lines.push(line(d, None, Some(&d.values)));
        }
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_shipped_unit_parses_and_matches_itself() {
        for name in names() {
            let text = shipped(name).expect("a shipped unit");
            assert_eq!(drift(name, text, text), Ok(Vec::new()), "{name}");
        }
    }

    #[test]
    fn a_continued_line_equals_the_joined_one() {
        let one = "[Service]\nExecStart=/bin/qb gateway --config /etc/qb/gw.toml\n";
        let continued =
            "[Service]\nExecStart=/bin/qb gateway \\\n# a comment\n  --config /etc/qb/gw.toml\n";
        assert_eq!(drift("u.service", one, continued), Ok(Vec::new()));
    }

    #[test]
    fn a_reset_with_nothing_after_it_is_unset() {
        let lines = drift(
            "u.service",
            "[Service]\nUMask=0077\n",
            "[Service]\nUMask=0077\nUMask=\n",
        );
        assert_eq!(
            lines,
            Ok(vec![
                "u.service: [Service] UMask: shipped 0077, installed unset".to_owned()
            ])
        );
    }

    #[test]
    fn the_last_assignment_of_a_single_valued_directive_wins() {
        let shipped = "[Service]\nRuntimeDirectoryPreserve=yes\nEnvironment=A=1\n";
        let installed = "[Service]\nRuntimeDirectoryPreserve=no\nRuntimeDirectoryPreserve=yes\n\
                         Environment=A=1\n";
        assert_eq!(drift("u.service", shipped, installed), Ok(Vec::new()));
        let back = "[Service]\nRuntimeDirectoryPreserve=yes\nRuntimeDirectoryPreserve=no\n\
                    Environment=A=1\n";
        assert_eq!(
            drift("u.service", shipped, back),
            Ok(vec![
                "u.service: [Service] RuntimeDirectoryPreserve: shipped yes, installed no"
                    .to_owned()
            ])
        );
        let twice = "[Service]\nRuntimeDirectoryPreserve=yes\nEnvironment=B=0\nEnvironment=A=1\n";
        assert_eq!(
            drift("u.service", shipped, twice),
            Ok(vec![
                "u.service: [Service] Environment: shipped A=1, installed B=0 | A=1".to_owned()
            ])
        );
    }

    #[test]
    fn whitespace_in_quotes_counts_and_outside_them_collapses() {
        let shipped = "[Service]\nEnvironment=\"A=b c\" B=1\n";
        let spaced = "[Service]\nEnvironment=  \"A=b c\"   B=1 \n";
        assert_eq!(drift("u.service", shipped, spaced), Ok(Vec::new()));
        let quoted = "[Service]\nEnvironment=\"A=b  c\" B=1\n";
        assert_eq!(
            drift("u.service", shipped, quoted),
            Ok(vec![
                "u.service: [Service] Environment: shipped \"A=b c\" B=1, installed \"A=b  c\" B=1"
                    .to_owned()
            ])
        );
        assert_eq!(collapsed(r#" 'x  \'  y'   z "#), r#"'x  \'  y' z"#);
        assert_eq!(collapsed("qbd's  daemon   'a  b'"), "qbd's daemon 'a  b'");
    }

    #[test]
    fn a_line_without_an_assignment_is_malformed() {
        assert_eq!(
            drift("u.service", "[Service]\n", "[Service]\nUMask 0077\n"),
            Err(Malformed { line: 2 })
        );
    }
}
