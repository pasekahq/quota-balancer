//! `qb units check` through the binary: drift lines, exit codes and refusals against the units
//! the binary ships.

#![allow(clippy::unwrap_used)]

mod common;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::temp_dir;

const GATEWAY: &str = "qb-gateway.service";

/// Writes `text` as the installed unit `name` in a fresh directory and returns its path.
fn installed(name: &str, text: &str) -> PathBuf {
    let path = temp_dir("units").join(name);
    std::fs::write(&path, text).unwrap();
    path
}

/// Runs `qb units check files...`: its exit code, stdout and stderr.
fn check(files: &[&Path]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_qb"))
        .args(["units", "check"])
        .args(files)
        .env_remove("JOURNAL_STREAM")
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn shipped(name: &str) -> &'static str {
    qb::units::shipped(name).unwrap()
}

#[test]
fn a_gateway_unit_without_runtime_directory_preserve_drifts() {
    let text = shipped(GATEWAY).replace("RuntimeDirectoryPreserve=yes\n", "");
    let path = installed(GATEWAY, &text);
    let (code, out, _) = check(&[&path]);
    assert_eq!(code, 1, "{out}");
    assert_eq!(
        out,
        "qb-gateway.service: [Service] RuntimeDirectoryPreserve: shipped yes, installed unset\n"
    );
}

#[test]
fn comments_blank_lines_and_spacing_are_no_drift() {
    let mut text = String::from("# a local note\n\n; another\n");
    for line in shipped(GATEWAY).lines() {
        if line.starts_with('#') {
            continue;
        }
        match line.split_once('=') {
            Some((key, value)) => writeln!(text, "  {key}   =  {value}  \n").unwrap(),
            None => writeln!(text, "{line}\n# between").unwrap(),
        }
    }
    let path = installed(GATEWAY, &text);
    let (code, out, _) = check(&[&path]);
    assert_eq!((code, out.as_str()), (0, "qb-gateway.service: no drift\n"));
}

#[test]
fn a_changed_value_and_an_extra_directive_name_both_values() {
    let text = shipped(GATEWAY).replace("TasksMax=32\n", "TasksMax=16\nNice=5\n");
    let path = installed(GATEWAY, &text);
    let (code, out, _) = check(&[&path]);
    assert_eq!(code, 1);
    assert_eq!(
        out,
        "qb-gateway.service: [Service] TasksMax: shipped 32, installed 16\n\
         qb-gateway.service: [Service] Nice: shipped unset, installed 5\n"
    );
}

#[test]
fn an_empty_assignment_resets_the_list_before_comparing() {
    let filter =
        "SystemCallFilter=landlock_create_ruleset landlock_add_rule landlock_restrict_self\n";
    let reset = shipped(GATEWAY).replace(
        filter,
        &format!("{filter}SystemCallFilter=\nSystemCallFilter=@system-service\n{filter}"),
    );
    let (code, out, _) = check(&[&installed(GATEWAY, &reset)]);
    assert_eq!((code, out.as_str()), (0, "qb-gateway.service: no drift\n"));

    let dropped = shipped(GATEWAY).replace(filter, &format!("{filter}SystemCallFilter=\n{filter}"));
    let (code, out, _) = check(&[&installed(GATEWAY, &dropped)]);
    assert_eq!(code, 1);
    assert_eq!(
        out,
        "qb-gateway.service: [Service] SystemCallFilter: shipped @system-service | \
         landlock_create_ruleset landlock_add_rule landlock_restrict_self, installed \
         landlock_create_ruleset landlock_add_rule landlock_restrict_self\n"
    );
}

#[test]
fn every_named_unit_gets_its_own_report() {
    let socket = installed("qbd.socket", shipped("qbd.socket"));
    let gateway = installed(
        GATEWAY,
        &shipped(GATEWAY).replace("TasksMax=32", "TasksMax=9"),
    );
    let (code, out, _) = check(&[&socket, &gateway]);
    assert_eq!(code, 1);
    assert_eq!(
        out,
        "qbd.socket: no drift\n\
         qb-gateway.service: [Service] TasksMax: shipped 32, installed 9\n"
    );
}

#[test]
fn an_unknown_unit_name_is_refused() {
    let path = installed("other.service", "[Service]\nType=simple\n");
    let (code, out, err) = check(&[&path]);
    assert_eq!((code, out.as_str()), (2, ""));
    assert!(err.contains(&path.display().to_string()), "{err}");
    assert!(err.contains("not a unit this release ships"), "{err}");
}

#[test]
fn a_missing_file_is_refused() {
    let path = temp_dir("units").join(GATEWAY);
    let (code, out, err) = check(&[&path]);
    assert_eq!((code, out.as_str()), (2, ""));
    assert!(err.contains(&path.display().to_string()), "{err}");
}

#[test]
fn a_check_writes_nothing() {
    let text = shipped(GATEWAY).replace("TasksMax=32", "TasksMax=9");
    let path = installed(GATEWAY, &text);
    let dir = path.parent().unwrap();
    check(&[&path]);
    assert_eq!(std::fs::read(&path).unwrap(), text.as_bytes());
    let entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(entries, [GATEWAY]);
}
