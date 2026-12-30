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

use zeroize::Zeroizing;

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

/// Several networks in one node: `peerlark run --network networks.together`,
/// `peerlark@networks.together`. Its "configuration" is the list of them
/// (`write_together`), which the desktop app's service keeps: those it
/// connected, as far as they can be in one node (see `together_text`). Not a
/// name that a network can have.
pub const TOGETHER: &str = "networks.together";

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

/// What `peerlark run --network` runs: a network, or `TOGETHER`.
pub fn node_config(name: &str) -> io::Result<PathBuf> {
    if name != TOGETHER {
        return config(name);
    }
    let path = together_path();
    check_ours(&path)?;
    Ok(path)
}

fn together_path() -> PathBuf {
    dir(TOGETHER).join(CONFIG_FILE)
}

/// Whether the configuration file `path` is the list of `TOGETHER`.
pub fn is_together(path: &Path) -> bool {
    path.parent().and_then(Path::file_name) == Some(TOGETHER.as_ref())
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Together {
    networks: Vec<String>,
}

/// The networks in one node, in the order they were connected in.
pub fn together() -> io::Result<Vec<String>> {
    match std::fs::exists(together_path())? {
        true => together_in(&together_path()),
        false => Ok(Vec::new()),
    }
}

fn together_in(path: &Path) -> io::Result<Vec<String>> {
    check_ours(path)?;
    let error = |e: String| io::Error::other(format!("{}: {e}", path.display()));
    let text = std::fs::read_to_string(path).map_err(|e| error(e.to_string()))?;
    let list: Together = toml::from_str(&text).map_err(|e| error(e.to_string()))?;
    for name in &list.networks {
        check_name(name)?;
    }
    Ok(list.networks)
}

/// Have these networks run in one node from its next start or reload on.
pub fn write_together(networks: &[String]) -> io::Result<()> {
    use std::io::Write;
    let dir = dir(TOGETHER);
    crate::sys::system::secure_state(&dir, &[])?;
    let list = Together {
        networks: networks.to_vec(),
    };
    let text = format!(
        "# The networks that the desktop app connected, in one node: written by its service.\n{}",
        toml::to_string(&list).map_err(io::Error::other)?
    );
    let path = dir.join(CONFIG_FILE);
    let temporary = path.with_extension("tmp");
    let _ = std::fs::remove_file(&temporary);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    crate::sys::system::restrict(&mut options, true);
    let mut file = options.open(&temporary)?;
    crate::sys::system::protect(&file, true)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temporary, &path)
}

/// The configuration that the list at `path` stands for, as if it were
/// written there (see `together_text`).
pub fn read_together(path: &Path) -> io::Result<Zeroizing<String>> {
    let mut texts = Vec::new();
    for name in together_in(path)? {
        // deleted by hand: the others go on
        if !exists(&name) {
            log::warn!(network = name.as_str(); "there's no such network anymore");
            continue;
        }
        let text = super::files::read_secret(&config(&name)?)?;
        texts.push((name, text));
    }
    together_text(&texts).map_err(io::Error::other)
}

/// One configuration for the networks with these ones, by name: the first at
/// the top, the others as `[[networks]]`. A network's own `local_api` doesn't
/// count, `lock_memory` and `sandbox` must be the same for all, and there may be
/// nothing else for a whole node but `[[routes]]` and the resolver: such a network needs a node of
/// its own.
pub fn together_text(
    networks: &[(String, Zeroizing<String>)],
) -> Result<Zeroizing<String>, String> {
    use super::config::NETWORK_SETTINGS;
    use toml::Value;
    let mut all: Option<toml::Table> = None;
    let mut others = Vec::new();
    let mut routes = Vec::new();
    let mut same = std::collections::BTreeMap::new();
    let mut resolver = false;
    for (name, text) in networks {
        let error = |e: String| format!("network {name}: {e}");
        let mut table: toml::Table =
            toml::from_str(text).map_err(|e| error(crate::util::text::toml_error(text, &e)))?;
        table.remove("local_api");
        if let Some(Value::Array(own)) = table.remove("routes") {
            routes.extend(own);
        }
        for setting in ["lock_memory", "sandbox"] {
            let value = table.remove(setting).unwrap_or(Value::Boolean(true));
            if *same.entry(setting).or_insert_with(|| value.clone()) != value {
                return Err(error(format!("{setting} isn't as in the other networks")));
            }
        }
        if let Some(Value::Table(dns)) = table.get_mut("dns") {
            resolver |= dns.remove("resolver") == Some(Value::Boolean(true));
        }
        let networks_own = |dns: &Value| {
            let table = dns.as_table();
            table.is_some_and(|dns| dns.keys().all(|key| key == "forward" || key == "serve"))
        };
        let other = table.iter().find(|(key, value)| match key.as_str() {
            "dns" => !networks_own(value),
            // the first one's stays, whatever network that is
            "tun_name" => true,
            key => !NETWORK_SETTINGS.contains(&key),
        });
        if let Some((key, _)) = other {
            return Err(error(format!(
                "{key} is for a whole node, but it runs together with others: disconnect it, \
                 and connect it again"
            )));
        }
        table.insert("name".into(), Value::String(name.clone()));
        match &all {
            None => all = Some(table),
            Some(_) => others.push(Value::Table(table)),
        }
    }
    let mut all = all.ok_or("no network is connected")?;
    all.insert("local_api".into(), Value::String(local_api(TOGETHER)));
    all.extend(
        same.into_iter()
            .map(|(setting, value)| (setting.into(), value)),
    );
    if resolver {
        let dns = all
            .entry("dns")
            .or_insert_with(|| Value::Table(toml::Table::new()));
        if let Value::Table(dns) = dns {
            dns.insert("resolver".into(), Value::Boolean(true));
        }
    }
    if !routes.is_empty() {
        all.insert("routes".into(), Value::Array(routes));
    }
    if !others.is_empty() {
        all.insert("networks".into(), Value::Array(others));
    }
    toml::to_string(&all)
        .map(Zeroizing::new)
        .map_err(|e| e.to_string())
}

/// Whether the network `name` runs with others, in the node of `TOGETHER`,
/// rather than in one of its own.
pub fn runs_together(name: &str) -> bool {
    if !together().is_ok_and(|names| names.iter().any(|n| n == name)) {
        return false;
    }
    // an administrator may have stopped that one, and started its own
    #[cfg(not(windows))]
    return !super::config::Config::load(&config(name).unwrap_or_default())
        .is_ok_and(|config| std::os::unix::net::UnixStream::connect(config.local_api).is_ok());
    #[cfg(windows)]
    true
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

/// The configuration `weft enroll` writes for a network: the enrollment
/// in its directory, its own local API, and examples.
pub fn config_text(name: &str, network: &str) -> String {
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
         enrollment = '{dir}'\n\
         local_api = '{api}'\n\
         \n\
         # It uses any free UDP port. For a fixed one, e.g. for a port forwarding:\n\
         #\n\
         # listen = '[::]:4242'\n\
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
        let text = config_text("home", "Home \"lab\"\n");
        let config = crate::node::config::Config::parse(&text).unwrap();
        assert_eq!(config.listen.port(), 0);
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
        assert_eq!(config.listen.port(), 4242);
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

    #[test]
    fn several_in_one_node() {
        use super::super::config::Config;
        let text = |name: &str, more: &str| {
            let text = format!("{more}{}", config_text(name, name));
            (name.to_owned(), Zeroizing::new(text))
        };
        let ssh = "inbound = [{ proto = 'tcp', port = 22 }]\n";
        let home = text("home", ssh);
        let parsed = |networks: &[_]| Config::parse(&together_text(networks)?);
        let one = parsed(std::slice::from_ref(&home)).unwrap();
        assert_eq!(one.name.as_deref(), Some("home"));
        assert_eq!(one.local_api, local_api(TOGETHER));
        assert_eq!((one.networks.len(), one.inbound.len()), (0, 1));

        let zone =
            "[dns]\nresolver = true\n[[dns.forward]]\nzones = ['corp']\nservers = ['fd0b::53']\n";
        let route = "[[routes]]\nprefix = '10.0.0.0/8'\nvia = 'fd0b::1'\n";
        let mut work = text("work", "");
        work.1.push_str(&format!("{zone}{route}"));
        let both = parsed(&[home.clone(), work]).unwrap();
        let names: Vec<_> = both.all_networks().map(|n| n.name.as_deref()).collect();
        assert_eq!(names, [Some("home"), Some("work")]);
        assert_eq!(both.networks[0].inbound.len(), 0);
        assert_eq!(both.networks[0].dns.forward.len(), 1);
        assert!(both.dns.resolver && both.dns.forward.is_empty());
        assert_eq!(both.networks[0].enrollment.as_ref(), Some(&dir("work")));
        assert_eq!(both.routes.len(), 1);

        // what is for a node as a whole
        for more in [
            "listen = '[::]:4242'\n",
            "mtu = 1300\n",
            "lock_memory = false\n",
        ] {
            let error = parsed(&[home.clone(), text("work", more)]).err().unwrap();
            assert!(error.starts_with("network work: "), "{error}");
        }
        let unlocked = text("work", "lock_memory = false\n");
        assert!(!parsed(&[unlocked]).unwrap().lock_memory);
        assert!(together_text(&[]).is_err());
        assert!(!valid_name(TOGETHER));
        assert!(is_together(&together_path()) && !is_together(&dir("home").join(CONFIG_FILE)));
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
