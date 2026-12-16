//! The config file edits of `PUT /v1/model/config/routes`: routes rendered as `[[routes]]` tables
//! and spliced over the file's `[[routes]]` items, and `spend_cap` values of `[[logins]]` set,
//! added or removed in place; and of `PATCH /v1/model/config/routes/{alias}`: one route's values
//! set, added or removed in place. Every other byte is kept.
//!
//! An item spans from its `[[routes]]` header to the end of the line of its last value, so
//! comments and blank lines after that line stay, and comments inside an item go with it.
//! Lines an edit adds end in `\r\n` when the file's first line does, else in `\n`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::ops::Range;
use std::path::Path;

use qb_proto::sort::sort_by;
use qb_proto::{ConfigRoute, ConfigRoutePatch, ConfigStep};
use toml::Spanned;
use toml::de::{DeTable, DeValue};

use super::config::{CredentialKind, GatewayLogin, Route};
use crate::config::{Error, toml_error};
use crate::rewrite::{basic, float};

/// `routes` key for key, as `/v1/model/config/routes` carries them.
pub fn routes_of(routes: &[Route]) -> Vec<ConfigRoute> {
    routes
        .iter()
        .map(|r| ConfigRoute {
            alias: r.alias.clone(),
            role: r.role.clone(),
            difficulty: r.difficulty.map(i64::from),
            vendor: r.vendor.clone(),
            model: r.model.clone(),
            effort: r.effort.clone(),
            chain: (!r.chain.is_empty()).then(|| {
                r.chain
                    .iter()
                    .map(|s| ConfigStep {
                        vendor: s.vendor.clone(),
                        model: s.model.clone(),
                        effort: s.effort.clone(),
                    })
                    .collect()
            }),
            expected_minutes: r.expected_minutes.map(i64::from),
            client_effort: r.client_effort.map(|c| c.as_str().to_owned()),
            logins: r.logins.clone(),
        })
        .collect()
}

/// `routes` as `[[routes]]` tables separated by a blank line, the last one ending in a newline.
pub fn render(routes: &[ConfigRoute]) -> String {
    let mut out = String::new();
    for (i, r) in routes.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str("[[routes]]\n");
        key(&mut out, "alias", &r.alias);
        key(&mut out, "role", &r.role);
        if let Some(d) = r.difficulty {
            let _ = writeln!(out, "difficulty = {d}");
        }
        for (name, value) in [
            ("vendor", &r.vendor),
            ("model", &r.model),
            ("effort", &r.effort),
        ] {
            if let Some(v) = value {
                key(&mut out, name, v);
            }
        }
        if let Some(chain) = &r.chain {
            out.push_str("chain = [\n");
            for s in chain {
                let _ = writeln!(out, "  {},", inline_step(s));
            }
            out.push_str("]\n");
        }
        if let Some(m) = r.expected_minutes {
            let _ = writeln!(out, "expected_minutes = {m}");
        }
        if let Some(c) = &r.client_effort {
            key(&mut out, "client_effort", c);
        }
        if let Some(logins) = &r.logins {
            let names: Vec<String> = logins.iter().map(|l| basic(l)).collect();
            let _ = writeln!(out, "logins = [{}]", names.join(", "));
        }
    }
    out
}

/// Appends the line `name = "<value>"`.
fn key(out: &mut String, name: &str, value: &str) {
    let _ = writeln!(out, "{name} = {}", basic(value));
}

/// `step` as a TOML inline table.
fn inline_step(step: &ConfigStep) -> String {
    let mut out = format!(
        "{{ vendor = {}, model = {}",
        basic(&step.vendor),
        basic(&step.model)
    );
    if let Some(effort) = &step.effort {
        let _ = write!(out, ", effort = {}", basic(effort));
    }
    out.push_str(" }");
    out
}

/// `step` as a `[[routes.chain]]` table.
fn table_step(step: &ConfigStep) -> String {
    let mut out = "[[routes.chain]]\n".to_owned();
    key(&mut out, "vendor", &step.vendor);
    key(&mut out, "model", &step.model);
    if let Some(effort) = &step.effort {
        key(&mut out, "effort", effort);
    }
    out
}

/// `text`, the config file `file`, with its `[[routes]]` items replaced by `items` at the place
/// of the first one; without any, `items` go at the end.
///
/// # Errors
/// `text` is not TOML, or its `routes` are not `[[routes]]` tables.
pub fn splice(file: &Path, text: &str, items: &str) -> Result<String, Error> {
    let ranges = item_ranges(file, text)?;
    let crlf = uses_crlf(text);
    let mut out = String::with_capacity(text.len() + items.len());
    let Some(first) = ranges.first() else {
        out.push_str(text);
        if !text.is_empty() && !text.ends_with('\n') {
            push_lines(&mut out, "\n", crlf);
        }
        push_lines(&mut out, items, crlf);
        return Ok(out);
    };
    out.push_str(&text[..first.start]);
    push_lines(&mut out, items, crlf);
    let mut at = first.end;
    for r in &ranges[1..] {
        out.push_str(&text[at..r.start]);
        at = r.end;
    }
    out.push_str(&text[at..]);
    Ok(out)
}

/// Whether the first line of `text` ends in `\r\n`.
fn uses_crlf(text: &str) -> bool {
    text.find('\n').is_some_and(|n| text[..n].ends_with('\r'))
}

/// Appends `added`, whose lines end in `\n`, to `out`, each `\n` as `\r\n` when `crlf`.
fn push_lines(out: &mut String, added: &str, crlf: bool) {
    if crlf {
        out.push_str(&added.replace('\n', "\r\n"));
    } else {
        out.push_str(added);
    }
}

/// The byte ranges of the `[[routes]]` items of `text`, in file order.
///
/// # Errors
/// `text` is not TOML, its `routes` are not `[[routes]]` tables, or a key outside `routes` lies
/// within an item, as a table placed between an item and its sub-tables does.
fn item_ranges(file: &Path, text: &str) -> Result<Vec<Range<usize>>, Error> {
    ranges_of(file, text, &parse(file, text)?)
}

/// [`item_ranges`] of `doc`, the parse of `text`.
fn ranges_of(
    file: &Path,
    text: &str,
    doc: &Spanned<DeTable<'_>>,
) -> Result<Vec<Range<usize>>, Error> {
    let Some(routes) = doc.get_ref().get("routes") else {
        return Ok(Vec::new());
    };
    let refused = |reason: &str| Error {
        file: file.to_owned(),
        field: "routes".into(),
        reason: reason.into(),
    };
    let not_tables = || refused("only `[[routes]]` tables can be replaced");
    let items = routes.get_ref().as_array().ok_or_else(not_tables)?;
    let mut ranges = Vec::with_capacity(items.len());
    for item in items {
        let start = item.span().start;
        if item.get_ref().as_table().is_none() || !text[start..].starts_with("[[") {
            return Err(not_tables());
        }
        ranges.push(start..line_end(text, last_end(item)));
    }
    let mut others = Vec::new();
    for (k, v) in doc
        .get_ref()
        .iter()
        .filter(|(k, _)| k.get_ref() != "routes")
    {
        others.push(k.span().start);
        starts(v, &mut others);
    }
    if others
        .iter()
        .any(|at| ranges.iter().any(|r| r.contains(at)))
    {
        return Err(refused(
            "a table outside `routes` lies between a `[[routes]]` item and its sub-tables",
        ));
    }
    Ok(ranges)
}

fn parse<'t>(file: &Path, text: &'t str) -> Result<Spanned<DeTable<'t>>, Error> {
    DeTable::parse(text).map_err(|e| toml_error(file, text, String::new(), &e))
}

/// The start of the line of `text` that holds byte `at`.
fn line_start(text: &str, at: usize) -> usize {
    text[..at].rfind('\n').map_or(0, |n| n + 1)
}

/// The end of the line of `text` that holds byte `at`, past its newline.
fn line_end(text: &str, at: usize) -> usize {
    text[at..].find('\n').map_or(text.len(), |n| at + n + 1)
}

/// Pushes onto `out` the start of every key and non-empty value beneath `v`.
fn starts(v: &Spanned<DeValue<'_>>, out: &mut Vec<usize>) {
    if !v.span().is_empty() {
        out.push(v.span().start);
    }
    match v.get_ref() {
        DeValue::Table(t) => {
            for (k, v) in t {
                out.push(k.span().start);
                starts(v, out);
            }
        }
        DeValue::Array(a) => a.iter().for_each(|v| starts(v, out)),
        _ => {}
    }
}

/// The end of the last byte of `v` and of everything beneath it.
fn last_end(v: &Spanned<DeValue<'_>>) -> usize {
    let own = v.span().end;
    match v.get_ref() {
        DeValue::Table(t) => t
            .iter()
            .map(|(k, v)| k.span().end.max(last_end(v)))
            .fold(own, usize::max),
        DeValue::Array(a) => a.iter().map(last_end).fold(own, usize::max),
        _ => own,
    }
}

/// `spend_cap` of each `api_key` login of `logins` by name.
pub fn spend_caps_of(logins: &[GatewayLogin]) -> BTreeMap<String, Option<f64>> {
    logins
        .iter()
        .filter(|l| l.kind == CredentialKind::ApiKey)
        .map(|l| (l.name.clone(), l.spend_cap))
        .collect()
}

/// `text`, the config file `file`, with the `spend_cap` of each login named in `caps` set to its
/// value in place, added as a line at the end of the login's table, or its line removed for
/// `None`.
///
/// # Errors
/// `text` is not TOML, a named login is not a `[[logins]]` table of the file, or its `kind` is
/// not `api_key`.
pub fn set_spend_caps(
    file: &Path,
    text: &str,
    caps: &BTreeMap<String, Option<f64>>,
) -> Result<String, Error> {
    let doc = parse(file, text)?;
    let refused = |reason: String| Error {
        file: file.to_owned(),
        field: "logins".into(),
        reason,
    };
    let logins: Vec<_> = match doc.get_ref().get("logins") {
        Some(l) => l.get_ref().as_array(),
        None => None,
    }
    .into_iter()
    .flatten()
    .filter_map(|l| Some((l, l.get_ref().as_table()?)))
    .collect();
    let mut edits: Vec<Edit> = Vec::new();
    for (name, cap) in caps {
        let named = |(_, t): &&(_, &DeTable<'_>)| {
            t.get("name").and_then(|n| n.get_ref().as_str()) == Some(name.as_str())
        };
        let Some(&(login, table)) = logins.iter().find(named) else {
            return Err(refused(format!("no login `{name}`")));
        };
        let kind = table.get("kind").and_then(|k| k.get_ref().as_str());
        if kind != Some(CredentialKind::ApiKey.as_str()) {
            return Err(refused(format!("login `{name}` is not an `api_key` login")));
        }
        if !text[login.span().start..].starts_with("[[") {
            return Err(refused(format!(
                "login `{name}` is not a `[[logins]]` table"
            )));
        }
        let key = table.iter().find(|(k, _)| k.get_ref() == "spend_cap");
        match (key, cap) {
            (Some((_, v)), Some(cap)) => edits.push((v.span(), float(*cap))),
            (Some((k, v)), None) => {
                let start = line_start(text, k.span().start);
                edits.push((start..line_end(text, v.span().end), String::new()));
            }
            (None, Some(cap)) => {
                let at = line_end(text, last_end(login));
                let newline = if text[..at].ends_with('\n') { "" } else { "\n" };
                edits.push((at..at, format!("{newline}spend_cap = {}\n", float(*cap))));
            }
            (None, None) => {}
        }
    }
    Ok(apply(text, edits))
}

/// `text` with each range of `edits` replaced by its text, whose line breaks follow `text`'s;
/// the ranges do not overlap, and insertions at one place keep the order of `edits`.
fn apply(text: &str, mut edits: Vec<Edit>) -> String {
    sort_by(&mut edits, |(a, _), (b, _)| a.start.cmp(&b.start));
    let crlf = uses_crlf(text);
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (range, with) in edits {
        out.push_str(&text[at..range.start]);
        push_lines(&mut out, &with, crlf);
        at = range.end;
    }
    out.push_str(&text[at..]);
    out
}

/// What the keys of a `[[routes]]` item make it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteKind {
    /// `difficulty`: a ladder step of a role.
    Ladder,
    /// `vendor` and `model`.
    Pin,
    /// `chain`.
    Chain,
}

impl RouteKind {
    /// The kind's name in a message.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ladder => "ladder",
            Self::Pin => "pin",
            Self::Chain => "chain",
        }
    }
}

/// Why [`patch_route`] made no candidate.
#[derive(Debug)]
pub enum Unpatched {
    /// No `[[routes]]` item has the alias.
    NoRoute,
    /// The patch's `field` does not fit the route of kind `kind`.
    Misfit {
        /// `effort` or `chain`.
        field: &'static str,
        /// The route's kind.
        kind: RouteKind,
    },
    /// The file or the patch cannot be edited this way.
    Refused(Error),
}

/// Whether a `chain` holds inline tables or `[[routes.chain]]` tables.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Inline,
    Tables,
}

/// An edit: the range of the text it replaces and the text that replaces it.
type Edit = (Range<usize>, String);

/// `text`, the config file `file`, with the `[[routes]]` item `alias` edited as `patch` asks:
/// a pin's `effort` value set, or added as a line after the item's last value line; a chain's
/// kept steps edited value by value, surplus steps removed and new ones appended in the chain's
/// own form. A value equal to the file's changes no byte.
///
/// # Errors
/// [`Unpatched::NoRoute`] an unknown alias, [`Unpatched::Misfit`] a field of another route kind,
/// [`Unpatched::Refused`] a `chain` without steps or a file [`splice`] refuses.
pub fn patch_route(
    file: &Path,
    text: &str,
    alias: &str,
    patch: &ConfigRoutePatch,
) -> Result<String, Unpatched> {
    let doc = parse(file, text).map_err(Unpatched::Refused)?;
    ranges_of(file, text, &doc).map_err(Unpatched::Refused)?;
    let (at, item, table) = doc
        .get_ref()
        .get("routes")
        .and_then(|r| r.get_ref().as_array())
        .into_iter()
        .flatten()
        .enumerate()
        .filter_map(|(i, item)| Some((i, item, item.get_ref().as_table()?)))
        .find(|(_, _, t)| t.get("alias").and_then(|a| a.get_ref().as_str()) == Some(alias))
        .ok_or(Unpatched::NoRoute)?;
    let chain = table.get("chain");
    let kind = match (chain, table.get("difficulty")) {
        (Some(_), _) => RouteKind::Chain,
        (None, Some(_)) => RouteKind::Ladder,
        (None, None) => RouteKind::Pin,
    };
    let mut edits = Vec::new();
    if let Some(effort) = &patch.effort {
        if kind != RouteKind::Pin {
            return Err(Unpatched::Misfit {
                field: "effort",
                kind,
            });
        }
        set_key(
            text,
            (item, table),
            "effort",
            Some(effort),
            Form::Tables,
            &mut edits,
        );
    }
    if let Some(steps) = &patch.chain {
        let Some(chain) = chain else {
            return Err(Unpatched::Misfit {
                field: "chain",
                kind,
            });
        };
        let refused = |reason: &str| {
            Unpatched::Refused(Error {
                file: file.to_owned(),
                field: format!("routes[{at}].chain"),
                reason: reason.into(),
            })
        };
        if steps.is_empty() {
            return Err(refused("needs at least one step"));
        }
        let old = chain
            .get_ref()
            .as_array()
            .ok_or_else(|| refused("only an array of steps can be edited"))?;
        let old: Vec<_> = old
            .iter()
            .map(|s| Some((s, s.get_ref().as_table()?)))
            .collect::<Option<_>>()
            .ok_or_else(|| refused("only steps that are tables can be edited"))?;
        set_steps(text, chain, &old, steps, &mut edits);
    }
    Ok(apply(text, edits))
}

/// Pushes onto `edits` the edits that make the chain `chain`, of steps `old`, the steps `new`.
fn set_steps(
    text: &str,
    chain: &Spanned<DeValue<'_>>,
    old: &[(&Spanned<DeValue<'_>>, &DeTable<'_>)],
    new: &[ConfigStep],
    edits: &mut Vec<Edit>,
) {
    let form = match old.first() {
        Some((s, _)) if text[s.span().start..].starts_with("[[") => Form::Tables,
        _ => Form::Inline,
    };
    for (&step, s) in old.iter().zip(new) {
        set_key(text, step, "vendor", Some(&s.vendor), form, edits);
        set_key(text, step, "model", Some(&s.model), form, edits);
        set_key(text, step, "effort", s.effort.as_deref(), form, edits);
    }
    let Some(&(last, _)) = old.last() else {
        let steps: Vec<_> = new.iter().map(inline_step).collect();
        let at = chain.span().start + 1;
        edits.push((at..at, steps.join(", ")));
        return;
    };
    let last = last.span();
    if let Some(&(first, _)) = old.get(new.len()) {
        let first = first.span();
        let range = match form {
            Form::Tables => {
                line_start(text, first.start)..line_end(text, last_end(old[old.len() - 1].0))
            }
            Form::Inline if alone(text, &first) && alone(text, &last) => {
                line_start(text, first.start)..line_end(text, last.end)
            }
            Form::Inline => old[new.len() - 1].0.span().end..last.end,
        };
        edits.push((range, String::new()));
        return;
    }
    let added = &new[old.len()..];
    if added.is_empty() {
        return;
    }
    match form {
        Form::Tables => {
            let at = line_end(text, last_end(old[old.len() - 1].0));
            let newline = if text[..at].ends_with('\n') { "" } else { "\n" };
            let steps: String = added.iter().map(table_step).collect();
            edits.push((at..at, format!("{newline}{steps}")));
        }
        Form::Inline if alone(text, &last) => {
            if !text[last.end..]
                .trim_start_matches([' ', '\t'])
                .starts_with(',')
            {
                edits.push((last.end..last.end, ",".into()));
            }
            let indent = &text[line_start(text, last.start)..last.start];
            let at = line_end(text, last.end);
            let mut steps = String::new();
            for s in added {
                let _ = writeln!(steps, "{indent}{},", inline_step(s));
            }
            edits.push((at..at, steps));
        }
        Form::Inline => {
            let mut steps = String::new();
            for s in added {
                let _ = write!(steps, ", {}", inline_step(s));
            }
            edits.push((last.end..last.end, steps));
        }
    }
}

/// Whether the array element at `span` of `text` has its lines to itself: only blanks before it,
/// only its comma, blanks and a comment after it.
fn alone(text: &str, span: &Range<usize>) -> bool {
    let before = &text[line_start(text, span.start)..span.start];
    let after = text[span.end..line_end(text, span.end)].trim_start();
    let after = after.strip_prefix(',').unwrap_or(after).trim_start();
    before.trim().is_empty() && (after.is_empty() || after.starts_with('#'))
}

/// Pushes onto `edits` the edit that gives the key `name` of the table `owner` of form `form`
/// the string `value`, or removes it for `None`; none when it already has it.
fn set_key(
    text: &str,
    (owner, table): (&Spanned<DeValue<'_>>, &DeTable<'_>),
    name: &str,
    value: Option<&str>,
    form: Form,
    edits: &mut Vec<Edit>,
) {
    let mut keys: Vec<_> = table.iter().collect();
    sort_by(&mut keys, |(a, _), (b, _)| {
        a.span().start.cmp(&b.span().start)
    });
    let at = keys.iter().position(|(k, _)| &**k.get_ref() == name);
    let edit = match (at, value) {
        (Some(i), Some(value)) if keys[i].1.get_ref().as_str() == Some(value) => return,
        (Some(i), Some(value)) => (keys[i].1.span(), basic(value)),
        (Some(i), None) => {
            let (k, v) = keys[i];
            let range = match (form, keys.get(i + 1), i.checked_sub(1)) {
                (Form::Tables, ..) => {
                    line_start(text, k.span().start)..line_end(text, v.span().end)
                }
                (Form::Inline, Some((next, _)), _) => k.span().start..next.span().start,
                (Form::Inline, None, Some(prev)) => last_end(keys[prev].1)..v.span().end,
                (Form::Inline, None, None) => k.span().start..v.span().end,
            };
            (range, String::new())
        }
        (None, Some(value)) => {
            let line = format!("{name} = {}", basic(value));
            match (form, keys.last()) {
                (Form::Tables, _) => {
                    let at = line_end(text, last_end(owner));
                    let newline = if text[..at].ends_with('\n') { "" } else { "\n" };
                    (at..at, format!("{newline}{line}\n"))
                }
                (Form::Inline, Some((_, v))) => {
                    let at = last_end(v);
                    (at..at, format!(", {line}"))
                }
                (Form::Inline, None) => {
                    let at = owner.span().start + 1;
                    (at..at, format!(" {line},"))
                }
            }
        }
        (None, None) => return,
    };
    edits.push(edit);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(alias: &str) -> ConfigRoute {
        ConfigRoute {
            alias: alias.into(),
            role: "gateway".into(),
            difficulty: Some(1),
            vendor: None,
            model: None,
            effort: None,
            chain: None,
            expected_minutes: None,
            client_effort: None,
            logins: None,
        }
    }

    fn spliced(text: &str, routes: &[ConfigRoute]) -> String {
        splice(Path::new("gw.toml"), text, &render(routes)).unwrap()
    }

    #[test]
    fn items_are_replaced_at_the_first_one_and_every_other_byte_stays() {
        let text = "socket = \"/s\" # top\n\n# routes follow\n[[routes]]\nalias = \"a\"\n\
                    # inside a\nrole = \"r\" # trailing\ndifficulty = 1\n\n# between\n\
                    [fronts]\nlisten = \"x\"\n[[routes]]\nalias = \"b\"\nrole = \"r\"\n\
                    chain = [\n  { vendor = \"v\", model = \"m\" },\n]\n# after b\n";
        let mut new = route("c");
        new.chain = Some(vec![ConfigStep {
            vendor: "v".into(),
            model: "m".into(),
            effort: Some("high".into()),
        }]);
        new.difficulty = None;
        new.expected_minutes = Some(5);
        let got = spliced(text, &[route("a"), new]);
        let want = "socket = \"/s\" # top\n\n# routes follow\n[[routes]]\nalias = \"a\"\n\
                    role = \"gateway\"\ndifficulty = 1\n\n[[routes]]\nalias = \"c\"\n\
                    role = \"gateway\"\nchain = [\n  { vendor = \"v\", model = \"m\", \
                    effort = \"high\" },\n]\nexpected_minutes = 5\n\n# between\n\
                    [fronts]\nlisten = \"x\"\n# after b\n";
        assert_eq!(got, want);
    }

    #[test]
    fn sub_tables_of_an_item_and_a_last_line_without_newline_go_with_it() {
        let text = "[[routes]]\nalias = \"a\"\nrole = \"r\"\n[[routes.chain]]\nvendor = \"v\"\n\
                    model = \"m\"\n[usage]\nfile = \"/u\"\n[[routes]]\nalias = \"b\"\nrole = \"r\"";
        let got = spliced(text, &[route("z")]);
        assert_eq!(
            got,
            "[[routes]]\nalias = \"z\"\nrole = \"gateway\"\ndifficulty = 1\n[usage]\nfile = \"/u\"\n"
        );
    }

    #[test]
    fn strings_are_escaped_so_toml_reads_them_back() {
        let odd = "q\"b\\s\n\t\r\u{1}\u{7f}é";
        let mut r = route("a");
        r.role = odd.into();
        let text = render(&[r]);
        let doc = DeTable::parse(&text).unwrap();
        let items = doc
            .get_ref()
            .get("routes")
            .unwrap()
            .get_ref()
            .as_array()
            .unwrap();
        let role = items[0].get_ref().as_table().unwrap().get("role").unwrap();
        assert_eq!(role.get_ref().as_str(), Some(odd));
    }

    #[test]
    fn an_inline_routes_array_or_a_file_that_is_not_toml_is_refused() {
        let file = Path::new("gw.toml");
        let inline = "routes = [{ alias = \"a\", role = \"r\", difficulty = 1 }]\n";
        let e = splice(file, inline, "").unwrap_err().to_string();
        assert_eq!(
            e,
            "gw.toml: routes: only `[[routes]]` tables can be replaced"
        );
        let e = splice(file, "[[routes]\n", "").unwrap_err().to_string();
        assert!(e.starts_with("gw.toml: "), "{e}");
    }

    #[test]
    fn a_table_between_an_item_and_its_sub_tables_is_refused() {
        let text = "[[routes]]\nalias = \"a\"\nrole = \"r\"\n[usage]\nfile = \"/u\"\n\
                    [[routes.chain]]\nvendor = \"v\"\nmodel = \"m\"\n";
        let e = splice(Path::new("gw.toml"), text, "")
            .unwrap_err()
            .to_string();
        assert_eq!(
            e,
            "gw.toml: routes: a table outside `routes` lies between a `[[routes]]` item and its \
             sub-tables"
        );
    }

    const LOGINS: &str = "spend_file = \"/s.json\"\n[[logins]]\nname = \"key-1\" # one\n\
                          kind = \"api_key\"\nspend_cap = 25 # monthly\ncredentials = \"/c1\"\n\n\
                          # between\n[[logins]]\nname = \"key-2\"\nkind = \"api_key\"\n\
                          credentials = \"/c2\" # two\n# after key-2\n[[logins]]\n\
                          name = \"oauth-1\"\nkind = \"oauth_anthropic\"\ncredentials = \"/c3\"";

    fn capped(text: &str, caps: &[(&str, Option<f64>)]) -> Result<String, String> {
        let caps = caps.iter().map(|(n, c)| ((*n).to_owned(), *c)).collect();
        set_spend_caps(Path::new("gw.toml"), text, &caps).map_err(|e| e.to_string())
    }

    #[test]
    fn caps_are_set_in_place_added_after_the_login_s_last_line_or_removed_with_their_line() {
        let got = capped(LOGINS, &[("key-1", Some(0.1)), ("key-2", Some(1e21))]).unwrap();
        let want = LOGINS
            .replace("spend_cap = 25 #", "spend_cap = 0.1 #")
            .replace(
                "credentials = \"/c2\" # two\n",
                "credentials = \"/c2\" # two\nspend_cap = 1e21\n",
            );
        assert_eq!(got, want);
        let got = capped(&got, &[("key-1", None), ("key-2", None)]).unwrap();
        assert_eq!(got, LOGINS.replace("spend_cap = 25 # monthly\n", ""));
        assert_eq!(capped(LOGINS, &[("key-2", None)]).unwrap(), LOGINS);
    }

    #[test]
    fn a_cap_added_to_a_last_line_without_newline_gets_its_own_line() {
        let text = "[[logins]]\nname = \"key-1\"\nkind = \"api_key\"";
        assert_eq!(
            capped(text, &[("key-1", Some(3.5))]).unwrap(),
            format!("{text}\nspend_cap = 3.5\n")
        );
    }

    #[test]
    fn an_unknown_inline_or_other_kind_login_is_refused_by_name() {
        let refused = |caps: &[(&str, Option<f64>)]| capped(LOGINS, caps).unwrap_err();
        assert_eq!(
            refused(&[("key-9", Some(1.0))]),
            "gw.toml: logins: no login `key-9`"
        );
        assert_eq!(
            refused(&[("oauth-1", None)]),
            "gw.toml: logins: login `oauth-1` is not an `api_key` login"
        );
        let inline = "logins = [{ name = \"key-1\", kind = \"api_key\", credentials = \"/c\" }]\n";
        assert_eq!(
            capped(inline, &[("key-1", Some(1.0))]).unwrap_err(),
            "gw.toml: logins: login `key-1` is not a `[[logins]]` table"
        );
    }

    fn patched(text: &str, alias: &str, patch: &ConfigRoutePatch) -> Result<String, Unpatched> {
        patch_route(Path::new("gw.toml"), text, alias, patch)
    }

    fn steps(steps: &[(&str, &str, Option<&str>)]) -> ConfigRoutePatch {
        let chain = steps
            .iter()
            .map(|(v, m, e)| ConfigStep {
                vendor: (*v).into(),
                model: (*m).into(),
                effort: e.map(str::to_owned),
            })
            .collect();
        ConfigRoutePatch {
            effort: None,
            chain: Some(chain),
        }
    }

    fn effort(effort: &str) -> ConfigRoutePatch {
        ConfigRoutePatch {
            effort: Some(effort.into()),
            chain: None,
        }
    }

    const ROUTES: &str = "socket = \"/s\"\n\n# pin next\n[[routes]]\nalias = \"pin\" # the pin\n\
                          role = \"r\"\n# inside pin\nvendor = \"v1\"\nmodel = 'm1'\n\
                          effort = \"low\" # pin effort\n\n# between\n[[routes]]\n\
                          alias = \"tables\"\nrole = \"r\"\n# before steps\n[[routes.chain]]\n\
                          vendor = \"v1\" # first\nmodel = \"m1\"\n\n# step two\n\
                          [[routes.chain]]\n# inside step two\nvendor = \"v2\"\n\
                          model = \"m2\" # second model\neffort = \"high\"\n# after tables\n\
                          [[routes]]\nalias = \"inline\"\nrole = \"r\"\nchain = [\n\
                          \x20 { vendor = \"v1\", model = \"m1\" }, # one\n\
                          \x20 { vendor = \"v2\", model = \"m2\", effort = \"low\" },\n]\n\
                          # tail\n[[routes]]\nalias = \"bare\"\nrole = \"r\"\nvendor = \"v1\"\n\
                          model = \"m1\"";

    #[test]
    fn values_are_replaced_in_place_and_equal_ones_change_no_byte() {
        let got = patched(ROUTES, "pin", &effort("medium")).unwrap();
        assert_eq!(
            got,
            ROUTES.replace("effort = \"low\" # pin", "effort = \"medium\" # pin")
        );
        let patch = steps(&[("v1", "m1", None), ("v2", "m9", Some("high"))]);
        let got = patched(ROUTES, "tables", &patch).unwrap();
        assert_eq!(
            got,
            ROUTES.replace("model = \"m2\" # second", "model = \"m9\" # second")
        );
        let patch = steps(&[("v1", "m1", None), ("v3", "m2", Some("low"))]);
        let got = patched(ROUTES, "inline", &patch).unwrap();
        assert_eq!(
            got,
            ROUTES.replace(
                "{ vendor = \"v2\", model = \"m2\", effort = \"low\" }",
                "{ vendor = \"v3\", model = \"m2\", effort = \"low\" }"
            )
        );
        let same = steps(&[("v1", "m1", None), ("v2", "m2", Some("high"))]);
        assert_eq!(patched(ROUTES, "tables", &same).unwrap(), ROUTES);
        assert_eq!(patched(ROUTES, "pin", &effort("low")).unwrap(), ROUTES);
    }

    #[test]
    fn a_missing_effort_is_added_as_a_line_or_an_inline_key_and_a_dropped_one_removed() {
        let got = patched(ROUTES, "bare", &effort("high")).unwrap();
        assert_eq!(got, format!("{ROUTES}\neffort = \"high\"\n"));
        let patch = steps(&[("v1", "m1", Some("low")), ("v2", "m2", None)]);
        let got = patched(ROUTES, "tables", &patch).unwrap();
        let want = ROUTES
            .replace(
                "model = \"m1\"\n\n# step two",
                "model = \"m1\"\neffort = \"low\"\n\n# step two",
            )
            .replace("effort = \"high\"\n# after", "# after");
        assert_eq!(got, want);
        let got = patched(ROUTES, "inline", &patch).unwrap();
        let want = ROUTES
            .replace(
                "{ vendor = \"v1\", model = \"m1\" }",
                "{ vendor = \"v1\", model = \"m1\", effort = \"low\" }",
            )
            .replace("model = \"m2\", effort = \"low\" }", "model = \"m2\" }");
        assert_eq!(got, want);
    }

    #[test]
    fn surplus_steps_go_with_their_lines_and_new_ones_follow_the_last_in_its_form() {
        let one = steps(&[("v1", "m1", None)]);
        let three = steps(&[
            ("v1", "m1", None),
            ("v2", "m2", Some("high")),
            ("v3", "m3", None),
        ]);
        let got = patched(ROUTES, "tables", &one).unwrap();
        let want = ROUTES.replace(
            "[[routes.chain]]\n# inside step two\nvendor = \"v2\"\nmodel = \"m2\" # second \
             model\neffort = \"high\"\n",
            "",
        );
        assert_eq!(got, want);
        let got = patched(ROUTES, "tables", &three).unwrap();
        let want = ROUTES.replace(
            "effort = \"high\"\n# after",
            "effort = \"high\"\n[[routes.chain]]\nvendor = \"v3\"\nmodel = \"m3\"\n# after",
        );
        assert_eq!(got, want);

        let three = steps(&[
            ("v1", "m1", None),
            ("v2", "m2", Some("low")),
            ("v3", "m3", None),
        ]);
        let got = patched(ROUTES, "inline", &one).unwrap();
        let want = ROUTES.replace(
            "  { vendor = \"v2\", model = \"m2\", effort = \"low\" },\n",
            "",
        );
        assert_eq!(got, want);
        let got = patched(ROUTES, "inline", &three).unwrap();
        let want = ROUTES.replace(
            "effort = \"low\" },\n]",
            "effort = \"low\" },\n  { vendor = \"v3\", model = \"m3\" },\n]",
        );
        assert_eq!(got, want);
    }

    #[test]
    fn a_chain_on_one_line_or_a_last_step_without_comma_keeps_its_layout() {
        let text = "[[routes]]\nalias = \"a\"\nrole = \"r\"\n\
                    chain = [{ vendor = \"v1\", model = \"m1\" }, { vendor = \"v2\", model = \"m2\" }]\n";
        let one = steps(&[("v1", "m1", None)]);
        let three = steps(&[("v1", "m1", None), ("v2", "m2", None), ("v3", "m3", None)]);
        assert_eq!(
            patched(text, "a", &one).unwrap(),
            text.replace(", { vendor = \"v2\", model = \"m2\" }", "")
        );
        assert_eq!(
            patched(text, "a", &three).unwrap(),
            text.replace(
                "\"m2\" }]",
                "\"m2\" }, { vendor = \"v3\", model = \"m3\" }]"
            )
        );
        let text = "[[routes]]\nalias = \"a\"\nrole = \"r\"\nchain = [\n\
                    \x20 { vendor = \"v1\", model = \"m1\" } # one\n]\n";
        let two = steps(&[("v1", "m1", None), ("v2", "m2", None)]);
        assert_eq!(
            patched(text, "a", &two).unwrap(),
            text.replace(
                "\"m1\" } # one\n",
                "\"m1\" }, # one\n  { vendor = \"v2\", model = \"m2\" },\n"
            )
        );
    }

    #[test]
    fn an_unknown_alias_a_misfit_field_or_an_empty_chain_is_refused() {
        let refused = |alias: &str, patch: &ConfigRoutePatch| {
            let e = patched(ROUTES, alias, patch).unwrap_err();
            match e {
                Unpatched::Misfit { field, kind } => format!("{field} {}", kind.as_str()),
                Unpatched::NoRoute => "no route".into(),
                Unpatched::Refused(e) => e.to_string(),
            }
        };
        assert_eq!(refused("nine", &effort("low")), "no route");
        assert_eq!(refused("tables", &effort("low")), "effort chain");
        assert_eq!(refused("pin", &steps(&[("v", "m", None)])), "chain pin");
        assert_eq!(
            refused("inline", &steps(&[])),
            "gw.toml: routes[2].chain: needs at least one step"
        );
        let ladder = "[[routes]]\nalias = \"l\"\nrole = \"r\"\ndifficulty = 1\n";
        let e = patched(ladder, "l", &effort("low")).unwrap_err();
        assert!(
            matches!(
                e,
                Unpatched::Misfit {
                    field: "effort",
                    kind: RouteKind::Ladder
                }
            ),
            "{e:?}"
        );
        let inline = "routes = [{ alias = \"a\", role = \"r\", vendor = \"v\", model = \"m\" }]\n";
        let e = patched(inline, "a", &effort("low")).unwrap_err();
        assert!(matches!(e, Unpatched::Refused(_)), "{e:?}");
    }

    #[test]
    fn without_routes_the_items_are_appended() {
        assert_eq!(
            spliced("socket = \"/s\"", &[route("a")]),
            "socket = \"/s\"\n[[routes]]\nalias = \"a\"\nrole = \"gateway\"\ndifficulty = 1\n"
        );
    }

    #[test]
    fn lines_added_to_a_crlf_file_end_in_crlf() {
        let crlf = |text: &str| text.replace('\n', "\r\n");
        let routes = crlf(ROUTES);
        for (alias, patch) in [
            ("bare", effort("high")),
            (
                "tables",
                steps(&[("v1", "m1", Some("low")), ("v2", "m2", None)]),
            ),
            (
                "tables",
                steps(&[("v1", "m1", None), ("v2", "m2", None), ("v3", "m3", None)]),
            ),
            ("tables", steps(&[("v1", "m1", None)])),
            (
                "inline",
                steps(&[("v1", "m1", None), ("v2", "m2", None), ("v3", "m3", None)]),
            ),
            ("inline", steps(&[("v1", "m1", None)])),
        ] {
            let want = crlf(&patched(ROUTES, alias, &patch).unwrap());
            assert_eq!(patched(&routes, alias, &patch).unwrap(), want, "{alias}");
        }
        let caps = [("key-1", None), ("key-2", Some(1.5))];
        let want = crlf(&capped(LOGINS, &caps).unwrap());
        assert_eq!(capped(&crlf(LOGINS), &caps).unwrap(), want);
        let text = "socket = \"/s\"\n[[routes]]\nalias = \"a\"\nrole = \"r\"\ndifficulty = 1\n";
        let want = crlf(&spliced(text, &[route("b"), route("c")]));
        assert_eq!(spliced(&crlf(text), &[route("b"), route("c")]), want);
        assert_eq!(
            spliced("socket = \"/s\"\r\nlisten = \"x\"", &[route("a")]),
            "socket = \"/s\"\r\nlisten = \"x\"\r\n[[routes]]\r\nalias = \"a\"\r\n\
             role = \"gateway\"\r\ndifficulty = 1\r\n"
        );
    }
}
