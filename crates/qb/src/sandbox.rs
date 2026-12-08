//! Self-restriction of `qb agent`, `qb gateway`, `qb login import` and `qb login` before they
//! touch a secret: the process becomes non-dumpable, and landlock limits it to the credential
//! directories (read-only for the agent; for the others also writing, creating and removing
//! regular files, as a credential file is written by rename, and the same in the directories of
//! the gateway's config, spend, audit, usage, batch store, client token and grace files). The
//! agent, the gateway and `qb login` may also read the resolver files and connect over TCP to port
//! 443; the import has no network. `qb login` may read the files of its config's directory, and the import
//! those of its config's and its source's directories. The only TCP bind allowed is the gateway's
//! on the port of its loopback Messages listener.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use landlock::{
    ABI, Access, AccessFs, AccessNet, LandlockStatus, NetPort, PathBeneath, PathFd, Ruleset,
    RulesetAttr, RulesetCreatedAttr, RulesetStatus,
};
use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
use rustix::process::{DumpableBehavior, set_dumpable_behavior};

use crate::config::AgentConfig;
use crate::gateway::config::{ClientToken, GatewayConfig};

/// Files the musl resolver reads for each lookup.
pub const RESOLVER_FILES: [&str; 2] = ["/etc/resolv.conf", "/etc/hosts"];

/// The only TCP port the agent may connect to.
pub const HTTPS_PORT: u16 = 443;

/// The landlock ABI whose rights the ruleset handles; 4 is the first with TCP port rules.
const TARGET_ABI: ABI = ABI::V4;

/// What [`confine`] applied.
#[derive(Debug)]
pub struct Confined {
    /// What differs from the ruleset described; empty when it is enforced as described.
    pub gaps: Vec<String>,
    /// One line on what is enforced, for the startup log.
    pub summary: String,
    /// The directories of the owned files that the process may use: those landlock opened, or
    /// all of them when landlock restricts nothing.
    pub opened: Vec<PathBuf>,
    /// The resolver files landlock bound, to tell when one is replaced; empty when landlock
    /// restricts nothing or the process has no network.
    pub resolver: ResolverFiles,
}

/// The files of [`RESOLVER_FILES`] as landlock bound them. A landlock rule on a file holds its
/// inode, not its path: when a network agent or a hypervisor's guest tools replace
/// `/etc/resolv.conf` by rename after the sandbox started, as some do at every boot, the process
/// can no longer read it and every name lookup fails until the process starts again.
#[derive(Debug, Default)]
pub struct ResolverFiles {
    bound: Vec<(PathBuf, FileId)>,
    /// Readable when a file was created in or moved into the directory of a bound file or of
    /// the file it links to, which a replacement does; none when inotify could not be set up.
    events: Option<OwnedFd>,
}

/// The device and inode of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileId {
    dev: u64,
    ino: u64,
}

impl FileId {
    fn of(meta: &std::fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }

    /// The file an `O_PATH` descriptor of landlock refers to.
    fn of_fd(fd: &PathFd) -> std::io::Result<Self> {
        let file = std::fs::File::from(fd.as_fd().try_clone_to_owned()?);
        file.metadata().map(|m| Self::of(&m))
    }
}

impl ResolverFiles {
    /// The files at `paths` as they are now, watched; for tests of the replacement check.
    #[cfg(test)]
    fn bound_now(paths: &[&Path]) -> Self {
        let events = watch_dirs(paths, &mut Vec::new());
        let bound = paths
            .iter()
            .filter_map(|p| Some((p.to_path_buf(), FileId::of(&std::fs::metadata(p).ok()?))))
            .collect();
        Self { bound, events }
    }

    /// The descriptor to poll for a possible replacement: it is readable when a file was
    /// created in or moved into one of the watched directories. Read it empty with
    /// [`ResolverFiles::drain`], then check [`ResolverFiles::replaced`].
    #[must_use]
    pub fn events(&self) -> Option<BorrowedFd<'_>> {
        self.events.as_ref().map(AsFd::as_fd)
    }

    /// Reads the pending events, so the descriptor of [`ResolverFiles::events`] sleeps again.
    pub fn drain(&self) {
        let Some(fd) = &self.events else {
            return;
        };
        let mut buf = [0u8; 4096];
        while matches!(rustix::io::read(fd, &mut buf), Ok(n) if n > 0) {}
    }

    /// Whether no resolver file is bound.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bound.is_empty()
    }

    /// The first bound file whose path now names another file, which the sandbox cannot read.
    /// A path that cannot be looked up now does not count: a restart would not bind it either.
    #[must_use]
    pub fn replaced(&self) -> Option<&Path> {
        self.bound
            .iter()
            .find(|(path, id)| std::fs::metadata(path).is_ok_and(|m| FileId::of(&m) != *id))
            .map(|(path, _)| path.as_path())
    }
}

/// Makes the process non-dumpable, then restricts the calling thread and the threads it starts
/// with landlock: read-only beneath each login's credential directory and
/// [`RESOLVER_FILES`], and TCP connect to [`HTTPS_PORT`] only.
/// Returns what differs from that ruleset, empty when it is enforced as described.
///
/// # Errors
/// The dumpable flag cannot be cleared.
pub fn harden(config: &AgentConfig) -> Result<Vec<String>, String> {
    let files: Vec<&Path> = config
        .logins
        .iter()
        .map(|l| l.credentials.as_path())
        .collect();
    confine(&files, false, &[], None, true).map(|c| c.gaps)
}

/// [`harden`] for `qb gateway`: beneath the directory of each of [`gateway_files`] also write
/// and truncate files, create regular files and remove files, so a refreshed or rotated token or
/// an edited config can be written back by a rename inside the directory, a reload sees the
/// config an editor replaced, and the usage ledger rotates by rename and prunes; no `REFER`, so
/// nothing moves across directories. TCP bind only on the port of `fronts.listen`, whose
/// listener must exist before. Call it before starting any thread.
///
/// # Errors
/// The dumpable flag cannot be cleared.
pub fn harden_gateway(config: &GatewayConfig) -> Result<Confined, String> {
    let files: Vec<&Path> = gateway_files(config).collect();
    let bind = config
        .fronts
        .as_ref()
        .and_then(|f| f.listen)
        .map(|a| a.port());
    confine(&files, true, &[], bind, true)
}

/// The files `qb gateway` owns and writes: its config file and the config's backups, each
/// login's credential file, `spend_file`, `audit_file`, `usage.file`, `batches.file`, each named
/// client's `token_file` and `fronts.grace_file`.
pub fn gateway_files(config: &GatewayConfig) -> impl Iterator<Item = &Path> {
    let fronts = config.fronts.as_ref();
    let token_files = fronts
        .into_iter()
        .flat_map(|f| &f.clients)
        .filter_map(|c| match &c.token {
            ClientToken::File(file) => Some(file.as_path()),
            ClientToken::Sha256(_) => None,
        });
    std::iter::once(config.file.as_path())
        .chain(config.logins.iter().map(|l| l.credentials.as_path()))
        .chain(config.spend_file.as_deref())
        .chain(config.audit_file.as_deref())
        .chain(config.usage.as_ref().map(|u| u.file.as_path()))
        .chain(config.batches.as_ref().map(|b| b.file.as_path()))
        .chain(token_files)
        .chain(fronts.and_then(|f| f.grace_file.as_deref()))
}

/// [`harden`] for `qb login import`: read files beneath the directories of `config_file` and
/// `source`; beneath the directory of `target`, the login's credential file, also write and
/// truncate files, create regular files and remove files, so the file is written by rename. No
/// resolver files and no TCP at all. Call it before the source is opened.
///
/// # Errors
/// The dumpable flag cannot be cleared.
pub fn harden_import(
    config_file: &Path,
    source: &Path,
    target: &Path,
) -> Result<Vec<String>, String> {
    confine(&[target], true, &[config_file, source], None, false).map(|c| c.gaps)
}

/// [`harden`] for `qb login`: read files beneath the directory of `config_file`; beneath the
/// directory of `target`, the login's credential file, also write and truncate files, create
/// regular files and remove files, so the file is written by rename; the resolver files and TCP
/// connect to [`HTTPS_PORT`] for the token endpoint. Call it before reading the pasted code.
///
/// # Errors
/// The dumpable flag cannot be cleared.
pub fn harden_login(config_file: &Path, target: &Path) -> Result<Vec<String>, String> {
    confine(&[target], true, &[config_file], None, true).map(|c| c.gaps)
}

/// Makes the process non-dumpable: no core dump, no same-uid ptrace or `/proc/<pid>/mem` read.
///
/// # Errors
/// The flag cannot be cleared.
pub fn non_dumpable() -> Result<(), String> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(|e| format!("PR_SET_DUMPABLE: {e}"))
}

/// [`non_dumpable`], then landlock: `owned_files`' directories readable (and writable when
/// `writable`), the files of `read_files`' directories readable, TCP bind on `bind`, and with
/// `https` the resolver files and TCP connect to [`HTTPS_PORT`].
fn confine(
    owned_files: &[&Path],
    writable: bool,
    read_files: &[&Path],
    bind: Option<u16>,
    https: bool,
) -> Result<Confined, String> {
    non_dumpable()?;
    let mut gaps = Vec::new();
    let dirs = dirs_of(owned_files, &mut gaps);
    let read_dir = AccessFs::from_read(TARGET_ABI);
    let read_file = read_dir & AccessFs::from_file(TARGET_ABI);
    let credential_access = if writable {
        read_dir
            | AccessFs::WriteFile
            | AccessFs::Truncate
            | AccessFs::MakeReg
            | AccessFs::RemoveFile
    } else {
        read_dir
    };
    let read_dirs = dirs_of(read_files, &mut gaps);
    let resolver: &[&str] = if https { &RESOLVER_FILES } else { &[] };
    let readable = dirs
        .iter()
        .map(|d| (d.as_path(), credential_access))
        .chain(read_dirs.iter().map(|d| (d.as_path(), read_file)));
    let mut rules = Vec::new();
    let mut opened = Vec::new();
    for (path, access) in readable {
        match PathFd::new(path) {
            Ok(fd) => {
                if dirs.iter().any(|d| d == path) {
                    opened.push(path.to_path_buf());
                }
                rules.push(PathBeneath::new(fd, access));
            }
            Err(e) => gaps.push(format!("{} stays unreadable: {e}", path.display())),
        }
    }
    let resolver: Vec<&Path> = resolver.iter().map(Path::new).collect();
    // Before the files are bound, so a replacement after the binding always shows.
    let events = if resolver.is_empty() {
        None
    } else {
        watch_dirs(&resolver, &mut gaps)
    };
    let mut bound = Vec::new();
    for path in resolver {
        match PathFd::new(path) {
            Ok(fd) => {
                match FileId::of_fd(&fd) {
                    Ok(id) => bound.push((path.to_path_buf(), id)),
                    Err(e) => gaps.push(format!(
                        "{}: cannot tell its replacement: {e}",
                        path.display()
                    )),
                }
                rules.push(PathBeneath::new(fd, read_file));
            }
            Err(e) => gaps.push(format!("{} stays unreadable: {e}", path.display())),
        }
    }
    let mut resolver = ResolverFiles { bound, events };
    let summary = summary(rules.len(), bind, https);
    match restrict(rules, bind, https) {
        Ok((RulesetStatus::FullyEnforced, _)) => {}
        Ok((RulesetStatus::PartiallyEnforced, LandlockStatus::Available { effective_abi, .. })) => {
            gaps.push(format!(
                "landlock {effective_abi:?} on this kernel: rights of later ABIs, \
                 including the TCP port rule of V4, are not enforced"
            ));
        }
        Ok((_, status)) => {
            gaps.push(format!(
                "landlock {status:?}: file and network access are not restricted"
            ));
            opened.clone_from(&dirs);
            resolver = ResolverFiles::default();
        }
        Err(e) => {
            gaps.push(format!(
                "landlock failed ({e}): file and network access are not restricted"
            ));
            opened.clone_from(&dirs);
            resolver = ResolverFiles::default();
        }
    }
    Ok(Confined {
        gaps,
        summary,
        opened,
        resolver,
    })
}

/// An inotify descriptor watching, for files created or moved in, the directories of `files`
/// and of the files they link to; none when inotify cannot be set up, which goes to `gaps`, as
/// does a directory that cannot be watched. Set up before landlock restricts the process.
fn watch_dirs(files: &[&Path], gaps: &mut Vec<String>) -> Option<OwnedFd> {
    let fd = match inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK) {
        Ok(fd) => fd,
        Err(e) => {
            gaps.push(format!(
                "inotify: {e}; a replaced resolver file goes unnoticed"
            ));
            return None;
        }
    };
    let mut dirs: Vec<PathBuf> = Vec::new();
    for file in files {
        let target = std::fs::canonicalize(file).ok();
        let parents = [file.parent(), target.as_deref().and_then(Path::parent)];
        for dir in parents.into_iter().flatten() {
            if !dirs.iter().any(|d| d == dir) {
                dirs.push(dir.to_path_buf());
            }
        }
    }
    for dir in &dirs {
        if let Err(e) = inotify::add_watch(&fd, dir, WatchFlags::CREATE | WatchFlags::MOVED_TO) {
            gaps.push(format!(
                "{}: inotify: {e}; a resolver file replaced there goes unnoticed",
                dir.display()
            ));
        }
    }
    Some(fd)
}

/// The directory of the config file `file` when the sandbox opening it would open much more:
/// the root, or `home` or a directory above it.
pub fn broad_config_dir(file: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let dir = file_dir(file).ok()?;
    let broad = dir.parent().is_none() || home.is_some_and(|h| h.starts_with(&dir));
    broad.then_some(dir)
}

/// The startup line of a ruleset of `paths` path rules, TCP bind on `bind` and with `https` TCP
/// connect to [`HTTPS_PORT`].
fn summary(paths: usize, bind: Option<u16>, https: bool) -> String {
    let mut net = Vec::new();
    if https {
        net.push(format!("connect {HTTPS_PORT}"));
    }
    if let Some(port) = bind {
        net.push(format!("bind {port}"));
    }
    let net = if net.is_empty() {
        "none".to_owned()
    } else {
        net.join(", ")
    };
    format!(
        "non-dumpable; landlock {TARGET_ABI:?}: files beneath {paths} paths only, TCP {net} only"
    )
}

/// The distinct directories of `files`; a file without one is added to `gaps`.
fn dirs_of(files: &[&Path], gaps: &mut Vec<String>) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for file in files {
        match file_dir(file) {
            Ok(dir) if !dirs.contains(&dir) => dirs.push(dir),
            Ok(_) => {}
            Err(e) => gaps.push(format!("{} stays unreadable: {e}", file.display())),
        }
    }
    dirs
}

/// The absolute directory of the credential or config file `file`, resolved against the working
/// directory; the sandbox opens that directory to the file.
///
/// The directory, not the file, is readable because vendor CLIs and editors replace a file by
/// rename, and a rule on the file would keep pointing at the old inode.
///
/// # Errors
/// The working directory is unknown, or `file` has no parent.
pub fn file_dir(file: &Path) -> std::io::Result<PathBuf> {
    let file = std::path::absolute(file)?;
    file.parent().map(Path::to_path_buf).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "has no parent directory")
    })
}

fn restrict(
    rules: Vec<PathBeneath<PathFd>>,
    bind: Option<u16>,
    https: bool,
) -> Result<(RulesetStatus, LandlockStatus), landlock::RulesetError> {
    let ports = bind
        .map(|port| NetPort::new(port, AccessNet::BindTcp))
        .into_iter()
        .chain(https.then(|| NetPort::new(HTTPS_PORT, AccessNet::ConnectTcp)))
        .map(Ok::<_, landlock::RulesetError>);
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(TARGET_ABI))?
        .handle_access(AccessNet::from_all(TARGET_ABI))?
        .create()?
        .add_rules(rules.into_iter().map(Ok::<_, landlock::RulesetError>))?
        .add_rules(ports)?
        .restrict_self()?;
    Ok((status.ruleset, status.landlock))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_config_in_home_or_above_it_opens_a_broad_directory() {
        let home = Some(Path::new("/home/user-1"));
        let cases = [
            ("/home/user-1/.config/qb/gateway.toml", None),
            ("/etc/qb/gateway.toml", None),
            ("/home/user-1/gateway.toml", Some("/home/user-1")),
            ("/home/gateway.toml", Some("/home")),
            ("/gateway.toml", Some("/")),
            ("/home/user-10/gateway.toml", None),
        ];
        for (file, broad) in cases {
            let got = broad_config_dir(Path::new(file), home);
            assert_eq!(got, broad.map(PathBuf::from), "{file}");
        }
        assert_eq!(
            broad_config_dir(Path::new("/gateway.toml"), None),
            Some(PathBuf::from("/"))
        );
        assert_eq!(
            broad_config_dir(Path::new("/srv/qb/gateway.toml"), None),
            None
        );
    }

    #[test]
    fn a_resolver_file_counts_as_replaced_only_when_its_path_names_another_file() {
        let dir = crate::testdir::new("resolver");
        let (conf, hosts) = (dir.join("resolv.conf"), dir.join("hosts"));
        std::fs::write(&conf, "nameserver 192.0.2.1\n").unwrap();
        std::fs::write(&hosts, "127.0.0.1 localhost\n").unwrap();
        let bound = ResolverFiles::bound_now(&[&conf, &hosts]);
        assert!(!bound.is_empty());
        assert_eq!(bound.replaced(), None);
        assert!(!readable(&bound));

        // Rewritten in place: the same inode, which the sandbox still reads, and no event.
        std::fs::write(&conf, "nameserver 192.0.2.2\n").unwrap();
        assert_eq!(bound.replaced(), None);
        assert!(!readable(&bound));

        // Replaced by rename, as guest tools and network agents do: the watch wakes.
        let new = dir.join("resolv.conf.new");
        std::fs::write(&new, "nameserver 192.0.2.3\n").unwrap();
        assert!(readable(&bound), "creating the new file shows");
        bound.drain();
        assert!(!readable(&bound));
        std::fs::rename(&new, &conf).unwrap();
        assert!(readable(&bound), "the rename shows");
        bound.drain();
        assert!(!readable(&bound));
        assert_eq!(bound.replaced(), Some(conf.as_path()));

        // Gone: a restart would not bind it either.
        std::fs::remove_file(&conf).unwrap();
        assert_eq!(bound.replaced(), None);

        assert!(ResolverFiles::default().is_empty());
        assert_eq!(ResolverFiles::default().replaced(), None);
        assert!(ResolverFiles::default().events().is_none());
    }

    /// Whether the events descriptor of `files` is readable now.
    fn readable(files: &ResolverFiles) -> bool {
        use rustix::event::{PollFd, PollFlags, Timespec};
        let fd = files.events().expect("an inotify descriptor");
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        let zero = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        rustix::event::poll(&mut fds, Some(&zero)).expect("poll") > 0
    }
}
