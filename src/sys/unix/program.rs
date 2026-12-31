//! Finding the system's own tools (`resolvectl`, `nmcli`, `resolvconf`).
//!
//! They are looked up in `PATH`, like a shell would, since where they are
//! differs between systems. But they run with our privileges, and `PATH`
//! comes from whoever started us: a directory that others can write to
//! (or `.`) would let them put a program of that name there. So only
//! absolute directories count, and only what is root's or our own and that
//! nobody else can write to: the program, its directory, and the
//! directories above that (unless only a file's owner can replace it
//! there, as in `/tmp`).

use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use nix::unistd::geteuid;

/// The program `name`, from the first directory of `PATH` that has it and
/// can be trusted with it.
pub fn find(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    find_in(std::env::split_paths(&path), name)
}

fn find_in(directories: impl IntoIterator<Item = PathBuf>, name: &str) -> Option<PathBuf> {
    directories
        .into_iter()
        .filter(|dir| dir.is_absolute() && ours_alone(dir) && dir.ancestors().skip(1).all(kept))
        .map(|dir| dir.join(name))
        .find(|program| program.is_file() && ours_alone(program))
}

/// Whether only root or we can change `path` (what a link leads to).
fn ours_alone(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    let owner = metadata.uid();
    (owner == 0 || owner == geteuid().as_raw() || Some(owner) == unmapped_root())
        && metadata.mode() & 0o022 == 0
}

/// Whether what is in the directory `path` stays what it is: nobody else
/// can write to the directory, or only owners can replace their files.
fn kept(path: &Path) -> bool {
    ours_alone(path) || fs::metadata(path).is_ok_and(|m| m.mode() & 0o1000 != 0)
}

/// In a user namespace, root's files belong to the user that stands for
/// every user the namespace doesn't have.
#[cfg(target_os = "linux")]
fn unmapped_root() -> Option<u32> {
    let map = fs::read_to_string("/proc/self/uid_map").ok()?;
    let whole: Vec<&str> = map.split_whitespace().collect();
    if whole == ["0", "0", "4294967295"] {
        return None;
    }
    fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()?
        .trim()
        .parse()
        .ok()
}

#[cfg(not(target_os = "linux"))]
fn unmapped_root() -> Option<u32> {
    None
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// Also in a user namespace, where root's files aren't root's.
    #[test]
    fn finds_the_systems_own() {
        let system = ["/usr/bin", "/bin"].map(PathBuf::from);
        assert!(find_in(system, "sh").is_some());
    }

    #[test]
    fn only_from_directories_nobody_else_writes_to() {
        let base = std::env::temp_dir().join(format!("weft-programs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let make = |dir: &str, mode: u32, program_mode: u32| {
            let dir = base.join(dir);
            fs::create_dir(&dir).unwrap();
            let program = dir.join("tool");
            fs::write(&program, "#!/bin/sh\n").unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(program_mode)).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
            dir
        };
        let open = make("open", 0o777, 0o755);
        let group = make("group", 0o775, 0o755);
        let writable = make("writable", 0o755, 0o757);
        let good = make("good", 0o755, 0o755);
        let later = make("later", 0o755, 0o755);
        // ours (the tests' user made them): the first one nobody else can
        // write to, or to its program
        let all = [&open, &group, &writable, &good, &later].map(|d| d.clone());
        assert_eq!(find_in(all, "tool"), Some(good.join("tool")));
        assert_eq!(find_in([open, group, writable], "tool"), None);
        assert_eq!(find_in([good.clone()], "other"), None);
        // nor a directory that someone else could replace
        let inner = base.join("open").join("inner");
        fs::create_dir(&inner).unwrap();
        fs::write(inner.join("tool"), "#!/bin/sh\n").unwrap();
        assert_eq!(find_in([inner], "tool"), None);
        // relative directories never count
        assert_eq!(find_in([PathBuf::from("."), PathBuf::new()], "tool"), None);
        // nor a link to a directory that others can write to
        let link = base.join("link");
        std::os::unix::fs::symlink(base.join("open"), &link).unwrap();
        assert_eq!(find_in([link], "tool"), None);
        fs::remove_dir_all(&base).unwrap();
    }
}
