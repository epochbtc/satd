//! Durable replacement of small state files (#1431).
//!
//! Every state file the node rewrites whole (the address book, anchors, the
//! ban list, the onion key, the fee and mempool-health histories, the NAP
//! store, the peer survey, the clean-shutdown marker, `mempool.dat`) goes
//! through [`write_atomic`]: the bytes go to a temporary file beside it, the
//! temporary is synced, renamed over the file, and then the directory is
//! synced. The rename is atomic, so a crash leaves the old file or the new
//! one, never half of either; the directory sync is what makes the rename
//! itself survive a power loss. Without it the directory entry can still
//! name the old inode after a restart, or, for a file written for the first
//! time, no inode at all. Core does the same through `RenameOver` and
//! `DirectoryCommit` (`util/fs_helpers.cpp`).

use std::io::{self, Write as _};
use std::path::Path;

/// Replace `path` with `bytes` durably: write them to `tmp`, sync it,
/// rename it over `path` and sync the directory. `tmp` must be in the same
/// directory as `path`. On failure the temporary is removed and `path` is
/// left as it was.
pub fn write_atomic(path: &Path, tmp: &Path, bytes: &[u8]) -> io::Result<()> {
    write_atomic_inner(path, tmp, bytes, None, false)
}

/// [`write_atomic`], creating the temporary with `mode` (Unix only, less
/// the umask, which only takes bits away). On a filesystem that has no
/// permission bits the mode is ignored and the write still succeeds, as
/// `open(2)` ignores it there.
pub fn write_atomic_mode(path: &Path, tmp: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    write_atomic_inner(path, tmp, bytes, Some(mode), false)
}

/// [`write_atomic`], with the file's permission bits set to exactly `mode`
/// (Unix only) before the rename publishes it, whatever the umask. Fails
/// where the mode cannot be set.
pub fn write_atomic_exact_mode(
    path: &Path,
    tmp: &Path,
    bytes: &[u8],
    mode: Option<u32>,
) -> io::Result<()> {
    write_atomic_inner(path, tmp, bytes, mode, true)
}

fn write_atomic_inner(
    path: &Path,
    tmp: &Path,
    bytes: &[u8],
    mode: Option<u32>,
    exact: bool,
) -> io::Result<()> {
    let written = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        if let Some(mode) = mode {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(mode);
        }
        let mut f = opts.open(tmp)?;
        #[cfg(unix)]
        if let Some(mode) = mode.filter(|_| exact) {
            use std::os::unix::fs::PermissionsExt as _;
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        #[cfg(not(unix))]
        let _ = (mode, exact);
        f.write_all(bytes)?;
        sync_file(&f, tmp)?;
        drop(f);
        std::fs::rename(tmp, path)
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(tmp);
        return Err(e);
    }
    sync_parent_dir(path);
    Ok(())
}

/// Sync the directory holding `path`, so a rename or unlink in it outlives a
/// power loss. Best effort, as Core's `DirectoryCommit`: not every platform
/// or filesystem can open or sync a directory, and the files themselves are
/// already synced.
pub fn sync_parent_dir(path: &Path) {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let _ = sync_dir(dir);
}

/// Sync `dir` itself, returning the error for a caller that must not go on
/// without it. Unix only; elsewhere directories cannot be opened for
/// syncing and a rename is as durable as the platform makes it.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(test)]
    record::push(&record::DIRS, dir);
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn sync_file(f: &std::fs::File, path: &Path) -> io::Result<()> {
    #[cfg(test)]
    record::push(&record::FILES, path);
    #[cfg(not(test))]
    let _ = path;
    f.sync_all()
}

/// What this thread synced, so a test can show a writer goes through
/// [`write_atomic`]: a sync is not otherwise observable short of cutting
/// the power.
#[cfg(test)]
pub(crate) mod record {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    thread_local! {
        pub(super) static DIRS: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
        pub(super) static FILES: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn push(set: &'static std::thread::LocalKey<RefCell<Vec<PathBuf>>>, path: &Path) {
        set.with(|s| s.borrow_mut().push(path.to_path_buf()));
    }

    /// Forget what this thread has synced so far.
    pub(crate) fn clear() {
        DIRS.with(|s| s.borrow_mut().clear());
        FILES.with(|s| s.borrow_mut().clear());
    }

    /// Assert that since the last [`clear`] this thread synced a file in
    /// `path`'s directory (the temporary renamed over it) and then the
    /// directory itself.
    pub(crate) fn assert_replaced_durably(path: &Path) {
        let dir = path.parent().unwrap();
        let files = FILES.with(|s| s.borrow().clone());
        let dirs = DIRS.with(|s| s.borrow().clone());
        assert!(
            files.iter().any(|f| f.parent() == Some(dir)),
            "no file synced in {} before replacing {} (synced: {files:?})",
            dir.display(),
            path.display()
        );
        assert!(
            dirs.iter().any(|d| d == dir),
            "{} not synced after replacing {} (synced: {dirs:?})",
            dir.display(),
            path.display()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_atomic_replaces_the_file_and_syncs_it_and_its_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.dat");
        let tmp = dir.path().join("state.dat.tmp");
        std::fs::write(&path, b"old").unwrap();
        record::clear();
        write_atomic(&path, &tmp, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert!(!tmp.exists());
        record::assert_replaced_durably(&path);
    }

    #[test]
    fn a_failed_write_atomic_leaves_the_file_and_no_temporary() {
        let dir = tempfile::tempdir().unwrap();
        // A directory where the file should be: the rename fails.
        let path = dir.path().join("state.dat");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("inside"), b"x").unwrap();
        let tmp = dir.path().join("state.dat.tmp");
        assert!(write_atomic(&path, &tmp, b"new").is_err());
        assert!(!tmp.exists());
        assert!(path.join("inside").exists());
    }

    /// Each state file rewritten whole syncs its temporary and, after the
    /// rename, its directory (#1431). `banlist.json` synced neither.
    #[test]
    fn every_state_file_is_replaced_durably() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let magic = [0xfa, 0xbf, 0xb5, 0xda];
        let check = |name: &str, write: &dyn Fn(&Path)| {
            let path = d.join(name);
            record::clear();
            write(&path);
            assert!(path.exists(), "{name} not written");
            record::assert_replaced_durably(&path);
        };
        check("peers.dat", &|p| {
            crate::net::addrman::AddrMan::new().dump(p).unwrap()
        });
        check("anchors.dat", &|p| {
            crate::net::anchors::write(p, magic, &[]).unwrap()
        });
        check("banlist.json", &|p| {
            crate::net::ban::write_banlist(p, "{\"banned_nets\":[]}").unwrap()
        });
        check("fee_history.dat", &|p| {
            crate::mempool::fee_history::HurdleHistory::new()
                .save(p, magic)
                .unwrap()
        });
        check("mempool_health.dat", &|p| {
            crate::mempool::health::write_flush_job(p, b"x")
        });
        check("nap.dat", &|p| crate::nap::store::save(p, b"").unwrap());
        check("survey.dat", &|p| {
            crate::net::survey::write_private_file(p, b"x").unwrap()
        });
        // The files named by their writers.
        record::clear();
        crate::net::tor::save_onion_key(d, "ED25519-V3:key").unwrap();
        record::assert_replaced_durably(&crate::net::tor::onion_key_path(d));
        record::clear();
        crate::shutdown::write_marker(d, "00", 1).unwrap();
        record::assert_replaced_durably(&crate::shutdown::marker_path(d));
        record::clear();
        crate::mempool::persist::dump_mempool(&crate::mempool::pool::Mempool::new(1_000_000, 0), d)
            .unwrap();
        record::assert_replaced_durably(&d.join("mempool.dat"));
        // Consuming the shutdown marker unlinks it; the unlink is synced too,
        // or a power loss could bring back a marker vouching for a clean
        // shutdown this run never made.
        record::clear();
        assert!(crate::shutdown::consume_marker(d).is_some());
        assert!(record::DIRS.with(|s| s.borrow().iter().any(|x| x == d)));
    }

    #[cfg(unix)]
    #[test]
    fn the_modes_are_set() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let mode_of = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let key = dir.path().join("key");
        write_atomic_mode(&key, &dir.path().join("key.tmp"), b"secret", 0o600).unwrap();
        // Created 0600; the umask can only take bits away.
        assert_eq!(mode_of(&key) & !0o600, 0);
        // Exact: bits the umask would strip are set all the same.
        let open = dir.path().join("open");
        write_atomic_exact_mode(&open, &dir.path().join("open.tmp"), b"x", Some(0o666)).unwrap();
        assert_eq!(mode_of(&open), 0o666);
    }
}
