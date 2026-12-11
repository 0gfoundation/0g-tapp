//! `get-app-tls-cert`: the app's key and certificate into files, for a TLS server that reads
//! files. What the `tls-init` sidecar did, with the same flags.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use tracing::warn;

use crate::tapp::{Tapp, TlsIdentity};

/// Fetch `app_id`'s TLS identity and write it out: the key to `out_key` (mode 0600), the
/// certificate chain to `out_cert`. Returns what was written, for the caller to report.
///
/// Each file is replaced in one step (written beside it, then renamed over it), so a reader
/// never sees half a file, and a symlink at either path is replaced rather than followed.
/// The exception is a file bind-mounted on its own, which can only be written in place
/// (see [`replace`]). The key goes first: a server that finds a new certificate finds its key
/// already there.
pub async fn fetch_to_files(
    tapp: &dyn Tapp,
    app_id: &str,
    out_key: &Path,
    out_cert: &Path,
) -> Result<TlsIdentity, String> {
    let id = tapp.tls_identity(app_id).await?;
    replace(out_key, id.key_pem.as_bytes(), 0o600)
        .map_err(|e| format!("{}: {e}", out_key.display()))?;
    replace(out_cert, id.cert_pem.as_bytes(), 0o644)
        .map_err(|e| format!("{}: {e}", out_cert.display()))?;
    Ok(id)
}

/// Write `bytes` to `path` by way of a new file beside it, then rename that over `path`. The
/// new file has `mode` from the moment it exists, so the key is never on disk readable by
/// anyone else.
///
/// The new file's name is random and created exclusively, so writers that share a directory
/// never touch one another's file: two containers can both be PID 1. A writer removes only its
/// own file, if it fails. One killed mid-write leaves its file behind, hidden and private;
/// nothing else depends on it.
///
/// A file bind-mounted on its own (`./tls.key:/certs/tls.key`) is a mount point, which nothing
/// can be renamed over (EBUSY). That one is written in place, as `tls-init` always did, with
/// the limits [`write_in_place`] sets.
pub(crate) fn replace(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut tmp = tempfile::Builder::new()
        .prefix(&format!(".{name}."))
        .suffix(".tmp")
        .permissions(std::fs::Permissions::from_mode(mode))
        .tempfile_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    // On failure the error carries the file, and dropping it removes it.
    match tmp.persist(path) {
        Ok(_) => Ok(()),
        Err(e) if e.error.raw_os_error() == Some(libc::EBUSY) => {
            drop(e.file);
            warn!(path = %path.display(), "cannot be replaced (a mount point?); writing in place");
            write_in_place(path, bytes, mode)
        }
        Err(e) => Err(e.error),
    }
}

/// Overwrite the regular file at `path` with `bytes`, keeping its inode. Not in one step: a
/// reader at the wrong moment sees it empty or partly written.
///
/// Refused, with the file untouched, when the file grants more than `mode`. Narrowing it now
/// would not help, because a reader that already has the file open keeps reading through
/// that descriptor whatever its mode becomes, and would read the key. Its owner has to narrow
/// it first. Nothing is removed before the file is known to take what is written: it is
/// truncated only after the checks, and a symlink at `path` is refused, not followed.
fn write_in_place(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let has = meta.permissions().mode() & 0o777;
    if has & !mode != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "mode {has:o} is wider than {mode:o}, and whoever already has it open would read \
                 what is written; `chmod {mode:o}` it where it is mounted from, then retry"
            ),
        ));
    }
    if has != mode {
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    f.set_len(0)?;
    f.write_all(bytes)?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn a_key_file_is_private_even_when_one_already_existed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tls.key");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        replace(&path, b"new", 0o600).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1,
            "no temp file left"
        );
    }

    #[test]
    fn a_file_another_writer_left_is_neither_in_the_way_nor_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tls.key");
        let theirs = dir.path().join(".tls.key.1.tmp");
        std::fs::write(&theirs, b"someone else's").unwrap();
        replace(&path, b"key", 0o600).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"key");
        assert_eq!(std::fs::read(&theirs).unwrap(), b"someone else's");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn writers_at_once_each_leave_a_whole_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tls.key");
        let len = 256 << 10;
        std::thread::scope(|s| {
            for b in 0..8u8 {
                let path = &path;
                s.spawn(move || {
                    for _ in 0..20 {
                        replace(path, &vec![b; len], 0o600).unwrap();
                    }
                });
            }
        });
        let got = std::fs::read(&path).unwrap();
        assert_eq!(got.len(), len);
        assert!(got.iter().all(|&b| b == got[0]), "one writer's file, whole");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    fn existing(dir: &Path, content: &[u8], mode: u32) -> std::path::PathBuf {
        let path = dir.join("tls.key");
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn a_file_written_in_place_keeps_its_inode_and_takes_the_new_content_whole() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let path = existing(dir.path(), b"an older and longer key", 0o600);
        let inode = std::fs::metadata(&path).unwrap().ino();
        write_in_place(&path, b"key", 0o600).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"key");
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
        assert_eq!(mode(&path), 0o600);
    }

    #[test]
    fn a_key_is_not_written_into_a_file_others_could_already_have_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = existing(dir.path(), b"old", 0o644);
        let reader = std::fs::File::open(&path).unwrap();
        let e = write_in_place(&path, b"SECRET KEY", 0o600).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
        assert!(e.to_string().contains("chmod 600"), "{e}");
        assert_eq!(std::fs::read(&path).unwrap(), b"old", "left as it was");
        let mut seen = String::new();
        std::io::Read::read_to_string(&mut &reader, &mut seen).unwrap();
        assert_eq!(seen, "old");
    }

    #[test]
    fn writing_in_place_does_not_follow_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, b"untouched").unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o600)).unwrap();
        let path = dir.path().join("tls.key");
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        assert!(write_in_place(&path, b"key", 0o600).is_err());
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"untouched");
    }

    #[test]
    fn a_symlink_is_replaced_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, b"untouched").unwrap();
        let path = dir.path().join("tls.key");
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        replace(&path, b"key", 0o600).unwrap();
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"untouched");
        assert!(!std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read(&path).unwrap(), b"key");
    }
}
