//! Networks by name: `peerlark run --network home`, `peerlark@home`. Each
//! network has a directory of its own, `/var/lib/peerlark/home` (on Windows
//! `C:\ProgramData\Peerlark\home`), with its configuration (`config.toml`)
//! and, if enrolled, its enrollment's files. Configurations made by hand
//! can be `/etc/peerlark/home/config.toml` instead: a name is one of the
//! two, never both.
//!
//! Before Peerlark's rename, these were `/var/lib/weft` and `/etc/weft` (on
//! Windows `C:\ProgramData\weft`).
//! What is there is still found there, and as long as `/var/lib/weft`
//! exists, new networks go there, too: it may be a volume of a container's,
//! or in a backup.

use std::{
    io,
    path::{Path, PathBuf},
};

/// Where the networks' directories may be: the first is for a new
/// installation, the others are from before (see `base`).
#[cfg(not(windows))]
pub const STATE: &[&str] = &["/var/lib/peerlark", "/var/lib/weft"];
#[cfg(windows)]
pub const STATE: &[&str] = &[r"C:\ProgramData\Peerlark", r"C:\ProgramData\weft"];

/// Where configurations made by hand may be, too.
#[cfg(not(windows))]
const BY_HAND: &[&str] = &["/etc/peerlark", "/etc/weft"];
#[cfg(windows)]
const BY_HAND: &[&str] = &[];

/// A network's configuration file, in its directory.
pub const CONFIG_FILE: &str = "config.toml";

/// Longest name of a network.
pub const MAX_NAME: usize = 32;

/// Whether `name` will do as a network's name: lowercase letters, digits,
/// `-` and `_`, not starting with `-` (it's a directory, a systemd
/// instance and part of the local API's name).
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn check_name(name: &str) -> io::Result<()> {
    if valid_name(name) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "network {name:?}: at most {MAX_NAME} lowercase letters, digits, - and _, not \
                 starting with -"
            ),
        ))
    }
}

/// Those of `STATE` that may count. On Windows, any user can create the one
/// that isn't there: it's left out then, or what they put into it would be
/// in the way (it's never trusted, see `check_ours`). If neither is ours,
/// the errors name the first.
fn state() -> Vec<&'static str> {
    let ours = |dir: &&str| may_be_ours(Path::new(dir));
    let state: Vec<_> = STATE.iter().copied().filter(ours).collect();
    match state.is_empty() {
        true => vec![STATE[0]],
        false => state,
    }
}

/// Whether `dir` isn't known to be someone else's (on Windows; elsewhere
/// only root can create ours). Without an administrator's rights that can't
/// be told, and whoever goes on to use it gets the error.
pub fn may_be_ours(dir: &Path) -> bool {
    match crate::sys::system::check_state(&[dir]) {
        Ok(()) => true,
        Err(e) => e.raw_os_error().is_some(),
    }
}

/// Where new networks' directories go, and what the service keeps beside
/// them.
pub fn base() -> PathBuf {
    base_of(&state()).into()
}

/// The one from before, if it's there.
fn base_of<'a>(state: &[&'a str]) -> &'a str {
    let old = state.iter().skip(1).find(|dir| Path::new(dir).is_dir());
    old.unwrap_or(&state[0])
}

/// All directories that networks may be in.
fn all() -> impl Iterator<Item = &'static str> {
    state().into_iter().chain(BY_HAND.iter().copied())
}

/// All networks (those with a configuration), by name.
pub fn list() -> io::Result<Vec<String>> {
    let mut names = std::collections::BTreeSet::new();
    for base in all() {
        let entries = match std::fs::read_dir(base) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io::Error::new(e.kind(), format!("{base}: {e}"))),
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            if let Some(name) = name.to_str().filter(|n| valid_name(n))
                && entry.path().join(CONFIG_FILE).exists()
            {
                names.insert(name.to_owned());
            }
        }
    }
    Ok(names.into_iter().collect())
}

/// The network's directory: where it is, or for a new one, where it goes.
pub fn dir(name: &str) -> PathBuf {
    dir_in(&state(), name)
}

fn dir_in(state: &[&str], name: &str) -> PathBuf {
    let existing = state.iter().map(|base| Path::new(base).join(name));
    existing
        .into_iter()
        .find(|dir| dir.is_dir())
        .unwrap_or_else(|| Path::new(base_of(state)).join(name))
}

/// Where the network's configuration may be.
fn candidates(name: &str) -> Vec<PathBuf> {
    candidates_in(all(), name)
}

fn candidates_in<'a>(bases: impl Iterator<Item = &'a str>, name: &str) -> Vec<PathBuf> {
    bases
        .map(|base| Path::new(base).join(name).join(CONFIG_FILE))
        .collect()
}

/// The network's configuration file: the one of the candidates that
/// exists. Both is an error, rather than a guess.
pub fn config(name: &str) -> io::Result<PathBuf> {
    check_name(name)?;
    let path = find(name, candidates(name))?;
    check_ours(&path)?;
    Ok(path)
}

/// On Windows, a network is one that the administrators made: an older
/// `weft enroll` created `STATE` with the access rights of `%ProgramData%`,
/// in which Users may create folders and files, so one of them could have
/// put a network there (which the service would run as SYSTEM). It stays
/// where it is, for an administrator to look at and remove.
fn check_ours(config: &Path) -> io::Result<()> {
    let dir = config.parent().unwrap_or(config);
    let base = dir.parent().unwrap_or(dir);
    crate::sys::system::check_state(&[base, dir, config])
}

/// The configuration `run --config` names. The container image names
/// `/etc/peerlark/config.toml`: in setups from before the rename, it's
/// mounted in `/etc/weft`.
pub fn named(path: PathBuf) -> PathBuf {
    named_in(path, "/etc/peerlark/config.toml", "/etc/weft/config.toml")
}

fn named_in(path: PathBuf, new: &str, old: &str) -> PathBuf {
    let moved = path == Path::new(new) && !path.exists() && Path::new(old).exists();
    if moved { old.into() } else { path }
}

fn find(name: &str, all: Vec<PathBuf>) -> io::Result<PathBuf> {
    let mut found = Vec::new();
    for path in &all {
        match std::fs::metadata(path) {
            Ok(_) => {
                // the same one, where one directory is a symbolic link to
                // the other
                let real = std::fs::canonicalize(path)?;
                if !found.iter().any(|(_, r)| *r == real) {
                    found.push((path.clone(), real));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
        }
    }
    let list = |paths: &[PathBuf]| {
        paths
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(" and ")
    };
    let mut found: Vec<PathBuf> = found.into_iter().map(|(path, _)| path).collect();
    match found.len() {
        1 => Ok(found.remove(0)),
        0 => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "no network {name:?}: there's no {}",
                list(&all).replace(" and ", " or ")
            ),
        )),
        _ => Err(io::Error::other(format!(
            "network {name:?} has two configurations, {}: keep one",
            list(&found)
        ))),
    }
}

/// Whether a network of this name exists (a configuration in any of the places).
pub fn exists(name: &str) -> bool {
    candidates(name).iter().any(|p| p.exists())
}

/// A name for a network called `network` (its CA's name, e.g. "Example
/// Network" becomes `example-network`).
pub fn suggest(network: &str) -> String {
    let words: Vec<String> = network
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    let mut name = words.join("-");
    name.truncate(MAX_NAME);
    let name = name.trim_end_matches('-');
    if name.is_empty() {
        "network".into()
    } else {
        name.into()
    }
}

/// The first port a network's configuration listens on.
pub const FIRST_PORT: u16 = 4242;

/// A port for a new network's configuration: 4242, or the next one that
/// no other configuration (of a network, or e.g. `/etc/weft/config.toml`)
/// listens on, so that networks can run side by side.
pub fn free_port() -> u16 {
    let mut files = Vec::new();
    for base in all() {
        let base = Path::new(base);
        files.push(base.join(CONFIG_FILE));
        if let Ok(entries) = std::fs::read_dir(base) {
            files.extend(
                entries
                    .filter_map(Result::ok)
                    .map(|e| e.path().join(CONFIG_FILE)),
            );
        }
    }
    let used: Vec<u16> = files.iter().filter_map(|path| listen_port(path)).collect();
    free_port_of(&used)
}

fn free_port_of(used: &[u16]) -> u16 {
    (FIRST_PORT..=u16::MAX)
        .find(|port| !used.contains(port))
        .unwrap_or(FIRST_PORT)
}

/// The port a configuration file listens on, if it can be read.
fn listen_port(path: &Path) -> Option<u16> {
    #[derive(serde::Deserialize)]
    struct Listen {
        listen: std::net::SocketAddr,
    }
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).ok()?);
    let listen: Listen = toml::from_str(&text).ok()?;
    Some(listen.listen.port())
}

/// The configuration `weft enroll` writes for a network: the enrollment
/// in its directory, its own port and local API, and examples.
pub fn config_text(name: &str, network: &str, port: u16) -> String {
    let start = if cfg!(target_os = "linux") {
        format!("systemctl enable --now peerlark@{name}")
    } else {
        format!("peerlark run --network {name}")
    };
    // the network's name is the server's: kept out of the TOML
    let network: String = network
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    // literal strings: Windows paths have backslashes, and names none of '
    format!(
        "# The network {network:?}, joined with `peerlark enroll`. Start it with\n\
         #\n\
         #   {start}\n\
         #\n\
         # and after changes here, `peerlark reload --network {name}`. All settings:\n\
         # https://github.com/justusjz/peerlark/blob/main/docs/configuration.md\n\
         \n\
         listen = '[::]:{port}'\n\
         enrollment = '{dir}'\n\
         local_api = '{api}'\n\
         \n\
         # The certificate, CAs, lighthouses and relays come from the enrollment\n\
         # server; firewall rules are this device's own. Replies and pings are\n\
         # allowed; anything else others start is rejected, unless allowed here,\n\
         # e.g. SSH from the group admins:\n\
         #\n\
         # [[inbound]]\n\
         # proto = 'tcp'\n\
         # port = 22\n\
         # groups = ['admins']\n",
        dir = dir(name).display(),
        api = local_api(name),
    )
}

/// Write a new network's configuration (never over one), in its
/// directory, which only root (on Windows: administrators) can read.
pub fn create_config(name: &str, text: &str) -> io::Result<PathBuf> {
    check_name(name)?;
    if exists(name) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("network {name:?} exists already"),
        ));
    }
    let dir = dir(name);
    // not `create_dir_all`: on Windows, `base()` would get the access rights
    // of `%ProgramData%`, and the configuration those until it's written
    crate::sys::system::secure_state(&dir, &[])?;
    let path = dir.join(CONFIG_FILE);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        options.mode(0o600);
    }
    let mut file = options
        .open(&path)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    io::Write::write_all(&mut file, text.as_bytes())?;
    file.sync_all()?;
    crate::sys::system::secure_state(&dir, &[CONFIG_FILE])?;
    Ok(path)
}

/// Where nodes' sockets are: the first is for new networks, the other is
/// from before Peerlark's rename (and still has the default one, for
/// configurations without `local_api`).
#[cfg(target_os = "linux")]
const SOCKETS: [&str; 2] = ["/run/peerlark", "/run/weft"];
#[cfg(not(any(target_os = "linux", windows)))]
const SOCKETS: [&str; 2] = ["/var/run/peerlark", "/var/run/weft"];

/// The same on Windows: what the pipes' names start with.
#[cfg(windows)]
const PIPES: [&str; 2] = [r"\\.\pipe\peerlark-", r"\\.\pipe\weft-"];

/// The local API a network's configuration gets when `peerlark enroll`
/// makes it: one of its own, beside the default one, so that networks can
/// run side by side.
pub fn local_api(name: &str) -> String {
    #[cfg(windows)]
    return format!("{}{name}", PIPES[0]);
    #[cfg(not(windows))]
    format!("{}/{name}.sock", SOCKETS[0])
}

/// The local APIs of the nodes running now: the sockets in `SOCKETS` that
/// take connections (Unix; elsewhere none are found).
pub fn running() -> Vec<String> {
    #[cfg(not(windows))]
    return running_in(&SOCKETS, exists("server"));
    #[cfg(windows)]
    Vec::new()
}

/// Without the admin socket of the enrollment server, `server.sock`, which
/// isn't a node's, unless there's a network of that name (from before
/// `enroll` refused it).
#[cfg(not(windows))]
fn running_in(dirs: &[&str], server: bool) -> Vec<String> {
    let mut found: Vec<String> = dirs
        .iter()
        .filter_map(|dir| std::fs::read_dir(dir).ok())
        .flatten()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "sock"))
        .filter(|p| server || p.file_name().is_some_and(|n| n != "server.sock"))
        // a socket left behind by a node that stopped takes none
        .filter(|p| std::os::unix::net::UnixStream::connect(p).is_ok())
        .map(|p| p.display().to_string())
        .collect();
    found.sort();
    found
}

/// The network whose local API `api` is (as `local_api` names it, or did
/// before Peerlark's rename), if any.
pub fn of_local_api(api: &str) -> Option<String> {
    #[cfg(not(windows))]
    let name = {
        let path = Path::new(api);
        SOCKETS
            .iter()
            .find(|dir| path.parent() == Some(Path::new(dir)))?;
        path.file_name()?.to_str()?.strip_suffix(".sock")?
    };
    #[cfg(windows)]
    let name = PIPES.iter().find_map(|start| api.strip_prefix(start))?;
    valid_name(name).then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_configurations() {
        let text = config_text("home", "Home \"lab\"\n", 4243);
        let config = crate::node::config::Config::parse(&text).unwrap();
        assert_eq!(config.listen.port(), 4243);
        assert_eq!(config.enrollment.as_deref(), Some(dir("home").as_path()));
        assert_eq!(config.local_api, local_api("home"));
        assert!(text.contains("peerlark@home") || text.contains("peerlark run --network home"));
        // the examples are valid, too
        let examples: String = text
            .lines()
            .filter(|l| !l.starts_with("#   ") && l.starts_with("# ") && l.contains(['[', '=']))
            .map(|l| format!("{}\n", &l[2..]))
            .collect();
        let uncommented = format!("{}{examples}", text);
        let config = crate::node::config::Config::parse(&uncommented).unwrap();
        assert_eq!(config.inbound.len(), 1);
        assert_eq!(free_port_of(&[]), FIRST_PORT);
        assert_eq!(free_port_of(&[4242, 4243, 4245]), 4244);
    }

    #[test]
    fn names() {
        assert!(valid_name("home"));
        assert!(valid_name("my-net_2"));
        assert!(!valid_name(""));
        assert!(!valid_name("-x"));
        assert!(!valid_name("Home"));
        assert!(!valid_name("a/b"));
        assert!(!valid_name(".."));
        assert!(!valid_name(&"a".repeat(MAX_NAME + 1)));
        assert_eq!(suggest("Example Network"), "example-network");
        assert_eq!(suggest("Müller & Söhne"), "m-ller-s-hne");
        assert_eq!(suggest("!!!"), "network");
        assert!(valid_name(&suggest(&"Long name ".repeat(10))));
    }

    #[test]
    fn one_configuration_or_none() {
        let tmp = std::env::temp_dir().join(format!("weft-networks-{}", std::process::id()));
        let (base, legacy) = (tmp.join("lib"), tmp.join("etc"));
        let bases = [base.to_str().unwrap(), legacy.to_str().unwrap()];
        let at = |name: &str| find(name, candidates_in(bases.into_iter(), name));
        assert_eq!(at("home").unwrap_err().kind(), io::ErrorKind::NotFound);
        let write = |dir: &Path| {
            std::fs::create_dir_all(dir.join("home")).unwrap();
            std::fs::write(dir.join("home").join(CONFIG_FILE), "").unwrap();
        };
        write(&legacy);
        assert_eq!(at("home").unwrap(), legacy.join("home").join(CONFIG_FILE));
        write(&base);
        assert!(
            at("home")
                .unwrap_err()
                .to_string()
                .contains("two configurations")
        );
        std::fs::remove_file(legacy.join("home").join(CONFIG_FILE)).unwrap();
        assert_eq!(at("home").unwrap(), base.join("home").join(CONFIG_FILE));
        // moved, with a link where it was
        #[cfg(unix)]
        {
            std::fs::remove_dir_all(&legacy).unwrap();
            std::os::unix::fs::symlink(&base, &legacy).unwrap();
            assert_eq!(at("home").unwrap(), base.join("home").join(CONFIG_FILE));
        }
        std::fs::remove_dir_all(&tmp).unwrap();
        assert!(config("../x").is_err());
    }

    #[test]
    fn configuration_of_the_image() {
        let tmp = std::env::temp_dir().join(format!("weft-named-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let (new, old) = (tmp.join("new.toml"), tmp.join("old.toml"));
        let at = |path: &Path| named_in(path.into(), new.to_str().unwrap(), old.to_str().unwrap());
        // neither: the error names the new one
        assert_eq!(at(&new), new);
        std::fs::write(&old, "").unwrap();
        assert_eq!(at(&new), old);
        assert_eq!(at(&tmp.join("other.toml")), tmp.join("other.toml"));
        std::fs::write(&new, "").unwrap();
        assert_eq!(at(&new), new);
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn directories_from_before() {
        let tmp = std::env::temp_dir().join(format!("weft-bases-{}", std::process::id()));
        let (new, old) = (tmp.join("peerlark"), tmp.join("weft"));
        let state = [new.to_str().unwrap(), old.to_str().unwrap()];
        // a new installation, also once systemd made the directory
        assert_eq!(dir_in(&state, "home"), new.join("home"));
        std::fs::create_dir_all(new.join("work")).unwrap();
        assert_eq!(dir_in(&state, "home"), new.join("home"));
        // the old directory exists: new networks go there, and each one that
        // exists is where it is
        std::fs::create_dir_all(old.join("lab")).unwrap();
        assert_eq!(base_of(&state), old.to_str().unwrap());
        assert_eq!(dir_in(&state, "home"), old.join("home"));
        assert_eq!(dir_in(&state, "lab"), old.join("lab"));
        assert_eq!(dir_in(&state, "work"), new.join("work"));
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn local_apis() {
        assert_eq!(local_api("home"), r"\\.\pipe\peerlark-home");
        for api in [r"\\.\pipe\peerlark-home", r"\\.\pipe\weft-home"] {
            assert_eq!(of_local_api(api).as_deref(), Some("home"));
        }
        assert_eq!(of_local_api(crate::sys::api::DEFAULT), None);
        assert_eq!(of_local_api(r"\\.\pipe\other-home"), None);
    }

    #[cfg(not(windows))]
    #[test]
    fn local_apis() {
        let api = local_api("home");
        assert!(api.ends_with("/home.sock"));
        assert_eq!(of_local_api(&api).as_deref(), Some("home"));
        // the default one is that of a network called weft
        assert_eq!(
            of_local_api(crate::sys::api::DEFAULT).as_deref(),
            Some("weft")
        );
        assert_eq!(of_local_api("/tmp/home.sock"), None);
        // one from before
        let old = format!("{}/home.sock", SOCKETS[1]);
        assert_ne!(old, api);
        assert_eq!(of_local_api(&old).as_deref(), Some("home"));
        assert_eq!(of_local_api(&old.replace(".sock", ".txt")), None);
    }

    #[cfg(not(windows))]
    #[test]
    fn running_nodes() {
        use std::os::unix::net::UnixListener;
        let tmp = std::env::temp_dir().join(format!("weft-running-{}", std::process::id()));
        let (new, old) = (tmp.join("peerlark"), tmp.join("weft"));
        let dirs = [new.to_str().unwrap(), old.to_str().unwrap()];
        assert_eq!(running_in(&dirs, false), Vec::<String>::new());
        std::fs::create_dir_all(&new).unwrap();
        std::fs::create_dir_all(&old).unwrap();
        let _home = UnixListener::bind(new.join("home.sock")).unwrap();
        let _work = UnixListener::bind(old.join("work.sock")).unwrap();
        // left behind
        drop(UnixListener::bind(old.join("gone.sock")).unwrap());
        let path = |dir: &Path, name: &str| dir.join(name).display().to_string();
        let nodes = [path(&new, "home.sock"), path(&old, "work.sock")];
        assert_eq!(running_in(&dirs, false), nodes);
        // the enrollment server's, or that of a network called server
        let _server = UnixListener::bind(old.join("server.sock")).unwrap();
        assert_eq!(running_in(&dirs, false), nodes);
        assert_eq!(running_in(&dirs, true)[1], path(&old, "server.sock"));
        std::fs::remove_dir_all(&tmp).unwrap();
    }
}
