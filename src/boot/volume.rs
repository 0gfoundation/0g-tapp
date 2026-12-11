//! Per-app encrypted data volumes.
//!
//! Each app gets a LUKS2 volume backed by a sparse image file on the persistent
//! data disk ([`DATA_DISK`]), mounted at `<app_dir>/data` before its containers start. The
//! passphrase is derived by the KMS cluster under the `fde` material namespace,
//! so it is never stored anywhere: any registered node of the app re-derives the
//! same key on demand, which is what lets data survive reboots (where the RAM
//! rootfs — and the mount point with it — is wiped) and move between hosts.
//!
//! Nothing here closes a volume in use. The key lives in the kernel while the CVM
//! runs, and CVM memory is TEE-protected, so an open volume leaks nothing that a
//! closed one wouldn't; a reboot clears the kernel and locks everything at once.
//! Keeping volumes open is also what makes every step below idempotent — a
//! crashed tapp-server restarting into already-open volumes just reuses them.
//! The one volume closed is a version-1 volume once its data is on version 2.
//!
//! **Key versions.** A volume is keyed by a version-1 KMS key (the KMS's BLS master alone,
//! which a quantum computer could recompute from the master's public key) or, once the KMS
//! cluster offers them, a version-2 key (the BLS master and the KMS's symmetric master K
//! together). A new volume is version 2 whenever the KMS can give that key. An existing
//! version-1 volume is moved at the app's next start: its files are copied into a fresh
//! version-2 volume, with a new LUKS volume key, and the old image is deleted (see
//! [`ensure_encrypted`]). Re-keying the version-1 LUKS header alone would not do: the data
//! stays encrypted under the volume key that header wraps, and the old header opens it.
//! A volume on version 2 never goes back.

use crate::error::{DockerError, TappResult};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tracing::info;

/// KMS derivation namespace for volume passphrases: hex("fde").
/// Sibling of `tls_cert::KMS_MATERIAL` (hex("tls")) and the empty namespace
/// (the app's base key) — the whole registry of namespaces in use.
pub const FDE_MATERIAL: &str = "666465";

/// The node's data disk (LABEL=tapp-data), mounted here and used only by tapp-server: what
/// must persist is on it — the apps' volumes and plain data, nothing else (start-app refuses a
/// compose that mounts it writable, see compose_lint::data_disk_exposures). It is deliberately NOT `/data`: that
/// path is the runtime volume, encrypted with a key made at every boot and empty after every
/// boot, where docker keeps its state, tapp-server writes its logs, and anything an app writes
/// to an absolute `/data/...` path lands (cvm/build-tapp.sh, tapp-runtime-volume).
pub const DATA_DISK: &str = "/var/lib/tapp/disk";

/// Where volume image files live. On the persistent data disk — NEVER the RAM
/// rootfs, which is size-capped and wiped on reboot, nor the runtime volume.
const VOLUME_DIR: &str = "/var/lib/tapp/disk/tapp/volumes";

fn image_path(app_id: &str) -> PathBuf {
    PathBuf::from(VOLUME_DIR).join(format!("{app_id}.img"))
}

/// One generation of an app's encrypted volume: the KMS key version it is keyed by, its image
/// and its device-mapper name. app_id is [A-Za-z0-9_-] (no dots), so `<id>.img`,
/// `<id>.v2.img`, `<id>.v2.migrating.img` and `<id>.scratch.img` never name each other; and
/// the mapper prefixes differ at their ninth character (`tapp-fde-`, `tapp-fde2-`,
/// `tapp-fdemig-`), so no app's name for one is another app's name for another.
struct Generation {
    version: u32,
    img: PathBuf,
    mapper: String,
}

fn generation(app_id: &str, version: u32) -> Generation {
    match version {
        2 => Generation {
            version,
            img: PathBuf::from(VOLUME_DIR).join(format!("{app_id}.v2.img")),
            mapper: format!("tapp-fde2-{app_id}"),
        },
        _ => Generation {
            version: 1,
            img: image_path(app_id),
            mapper: mapper_name(app_id),
        },
    }
}

/// Where a version-2 volume is built while a version-1 volume is copied into it, and the name
/// it is opened under meanwhile. Renamed to the version-2 image only once the copy is complete
/// and on disk, so a version-2 image is never a half-copied one.
fn migration_image_path(app_id: &str) -> PathBuf {
    PathBuf::from(VOLUME_DIR).join(format!("{app_id}.v2.migrating.img"))
}

fn migration_mapper(app_id: &str) -> String {
    format!("tapp-fdemig-{app_id}")
}

/// Where the two volumes are mounted while one is copied into the other: on /run (tmpfs), so a
/// reboot leaves nothing mounted there.
const MIGRATE_DIR: &str = "/run/tapp/migrate";

/// Held for the whole of a move (see [`migrate`]).
static MOVING: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

/// Free space a migration needs beyond what the old volume holds: the new filesystem's own
/// journal (up to 1 GiB on a large disk) and LUKS header, with room to spare.
const MIGRATION_HEADROOM: u64 = 1536 << 20;

/// Where plain-mode data directories live: persistent, unencrypted — the disk
/// holder can read them, which is exactly what `data: plain` consents to.
const PLAIN_DIR: &str = "/var/lib/tapp/disk/tapp/plain";

// Scratch volumes: LUKS on the data disk keyed from the tapp-server process's root (never
// stored). The open mapping outlives a restart of the process; after a reboot the volume no
// longer opens and is wiped and recreated. Disk-sized, TEE-secret, boot-scoped.

fn scratch_image_path(app_id: &str) -> PathBuf {
    PathBuf::from(VOLUME_DIR).join(format!("{app_id}.scratch.img"))
}

fn scratch_mapper_name(app_id: &str) -> String {
    format!("tapp-scratch-{app_id}")
}

/// How an app wants its `./data` directory provided, declared in its compose
/// under the top-level `x-tapp: {data: ...}` extension (compose ignores `x-`
/// keys). The declaration is part of the compose content, so it is hashed,
/// registered on-chain and measured like everything else about the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataMode {
    /// LUKS volume on the data disk, key derived by the KMS. Persistent + secret. Default.
    Encrypted,
    /// Plain directory on the data disk. Persistent, readable by whoever holds the disk —
    /// for data that protects itself (a TEE-sealed share) or is public anyway.
    Plain,
    /// Plain directory on the RAM rootfs. Secret (TEE memory) but gone on reboot
    /// and counted against RAM.
    Ram,
    /// LUKS volume on the data disk with a per-boot key. Secret and disk-sized, gone on
    /// reboot (the key evaporates with /run; the volume is then recreated).
    Scratch,
}

/// Read the app's declared data mode out of its compose. Absent → Encrypted.
/// An unknown value is refused loudly: silently falling back to Encrypted would
/// give the app a different storage lifetime than its compose claims.
pub fn data_mode(compose: &str) -> Result<DataMode, String> {
    let doc: serde_yaml::Value = match serde_yaml::from_str(compose) {
        Ok(v) => v,
        // Unparseable compose fails later, with a better error than this one.
        Err(_) => return Ok(DataMode::Encrypted),
    };
    let Some(mode) = doc.get("x-tapp").and_then(|t| t.get("data")) else {
        return Ok(DataMode::Encrypted);
    };
    match mode.as_str() {
        Some("encrypted") => Ok(DataMode::Encrypted),
        Some("plain") => Ok(DataMode::Plain),
        Some("ram") => Ok(DataMode::Ram),
        Some("scratch") => Ok(DataMode::Scratch),
        other => Err(format!(
            "x-tapp.data must be one of encrypted|plain|ram|scratch, got {:?}",
            other.unwrap_or("<non-string>")
        )),
    }
}

/// Device-mapper name for an app's open volume. app_id is [A-Za-z0-9_-] (see
/// utils::validate_app_id), so no escaping is needed.
fn mapper_name(app_id: &str) -> String {
    format!("tapp-fde-{app_id}")
}

fn mapper_path(app_id: &str) -> PathBuf {
    PathBuf::from("/dev/mapper").join(mapper_name(app_id))
}

fn err(reason: String) -> DockerError {
    DockerError::ContainerOperationFailed {
        operation: "fde_volume".to_string(),
        reason,
    }
}

/// The admin tools used here live in sbin, which the tapp-server service unit
/// deliberately leaves out of PATH. Resolve against the standard locations and
/// fall back to PATH, so this works under the unit, in tests, and across distros.
fn resolve(program: &str) -> String {
    for dir in ["/usr/sbin", "/sbin", "/usr/local/sbin"] {
        let candidate = format!("{dir}/{program}");
        if std::path::Path::new(&candidate).exists() {
            return candidate;
        }
    }
    program.to_string()
}

/// Run a command, optionally writing `stdin` to it, and fail loudly with stderr.
async fn run(program: &str, args: &[&str], stdin: Option<&[u8]>) -> TappResult<Vec<u8>> {
    let mut cmd = Command::new(resolve(program));
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| err(format!("failed to spawn {program}: {e}")))?;
    if let Some(bytes) = stdin {
        let mut handle = child.stdin.take().expect("stdin was piped");
        handle
            .write_all(bytes)
            .await
            .map_err(|e| err(format!("failed to write {program} stdin: {e}")))?;
        drop(handle); // EOF terminates the key material
    }
    let output = child
        .wait_with_output()
        .await
        .map_err(|e| err(format!("failed to wait for {program}: {e}")))?;
    if !output.status.success() {
        return Err(err(format!(
            "{program} {} failed (exit {:?}): {}",
            args.join(" "),
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        ))
        .into());
    }
    Ok(output.stdout)
}

async fn quiet_success(program: &str, args: &[&str]) -> bool {
    Command::new(resolve(program))
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Whether `dir` is a mount point, by `mountpoint`'s exit code: 0 yes, 32 no. Anything else —
/// another code, or the tool not running — is an error, never a "no": a stop that took a
/// failure for "not mounted" would go on to delete the app directory, and with it everything
/// in the volume still mounted inside it.
async fn is_mountpoint(dir: &str) -> TappResult<bool> {
    if !Path::new(dir).exists() {
        return Ok(false);
    }
    let status = Command::new(resolve("mountpoint"))
        .args(["-q", dir])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map_err(|e| err(format!("cannot run mountpoint on {dir}: {e}")))?;
    match status.code() {
        Some(0) => Ok(true),
        Some(32) => Ok(false),
        other => Err(err(format!("mountpoint on {dir} failed ({other:?})")).into()),
    }
}

/// Whether `dev` holds a filesystem. mkfs follows a "no", so a "no" has to be known, never a
/// failure taken for one, and never an ext4 volume blkid will not vouch for:
/// - the device's first blocks are read here, so a read error is an error;
/// - blkid's low-level probe (uncached; it validates superblock checksums) says 0 for a
///   signature, 2 for none, 8 for two that conflict;
/// - a superblock that looks like ext4's (its magic, a revision of 0 or 1, a block size up to
///   64 KiB) which blkid does not vouch for — a damaged one, recoverable from a backup — is an
///   error, not a "no".
///
/// mkfs runs only on 2 with no such superblock. A volume this module has just formatted has its
/// start zeroed (see [`ensure_luks`]); one whose formatting was interrupted before that holds
/// pseudo-random bytes, which pass all three checks about once in 2^76.
async fn has_filesystem(dev: &str) -> TappResult<bool> {
    let path = dev.to_string();
    let magic = tokio::task::spawn_blocking(move || -> std::io::Result<bool> {
        use std::io::Read;
        let mut head = [0u8; 4096];
        std::fs::File::open(&path)?.read_exact(&mut head)?;
        // The superblock is at 1024: s_log_block_size at +24, s_magic at +56, s_rev_level +76.
        let u32_at =
            |o: usize| u32::from_le_bytes([head[o], head[o + 1], head[o + 2], head[o + 3]]);
        Ok(head[1080..1082] == [0x53, 0xEF] && u32_at(1024 + 76) <= 1 && u32_at(1024 + 24) <= 6)
    })
    .await
    .map_err(|e| err(format!("reading {dev}: {e}")))?
    .map_err(|e| err(format!("cannot read {dev}: {e}")))?;
    let status = Command::new(resolve("blkid"))
        .args(["-p", dev])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map_err(|e| err(format!("cannot run blkid on {dev}: {e}")))?;
    match (status.code(), magic) {
        (Some(0), _) => Ok(true),
        (Some(2), false) => Ok(false),
        (Some(2), true) => Err(err(format!(
            "{dev} carries what looks like an ext4 superblock that blkid does not vouch for (a \
             damaged one?): not formatting it; check it with e2fsck"
        ))
        .into()),
        (other, _) => Err(err(format!(
            "blkid -p on {dev} failed ({other:?}): not formatting it"
        ))
        .into()),
    }
}

/// Zero the first MiB of a volume just formatted: its decrypted bytes are otherwise
/// pseudo-random, and could carry an ext4 magic by chance.
async fn zero_start(dev: &str) -> TappResult<()> {
    let path = dev.to_string();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().write(true).open(&path)?;
        f.write_all(&vec![0u8; 1 << 20])?;
        f.sync_all()
    })
    .await
    .map_err(|e| err(format!("zeroing {dev}: {e}")))?
    .map_err(|e| err(format!("cannot zero the start of {dev}: {e}")).into())
}

/// Nominal (sparse) size of a new volume: the whole data disk. All apps on
/// a node belong to one owner, so there is no quota to arbitrate between tenants —
/// the only real limit is the physical disk, and this makes the virtual limit
/// coincide with it. Actual usage grows with actual writes.
fn nominal_size() -> TappResult<u64> {
    let stat = nix_statvfs(DATA_DISK)?;
    Ok(stat)
}

/// Persistent app data goes on the data disk or nowhere. Were it not mounted — an image
/// with the older layout (the disk at /data), or a disk that failed to mount — the
/// directories below would be created on the RAM rootfs and the data lost at the next
/// reboot, with nothing saying so.
fn require_data_disk() -> TappResult<()> {
    if is_mount_point(std::path::Path::new(DATA_DISK)) {
        Ok(())
    } else {
        Err(err(format!(
            "the data disk is not mounted at {DATA_DISK}; refusing to put persistent app \
             data anywhere else (this tapp-server needs an image with that layout)"
        ))
        .into())
    }
}

/// A directory is a mount point when it sits on another device than its parent.
fn is_mount_point(dir: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let (Ok(md), Some(parent)) = (std::fs::metadata(dir), dir.parent()) else {
        return false;
    };
    std::fs::metadata(parent).map(|p| p.dev() != md.dev()).unwrap_or(false)
}

/// Bytes in use on the filesystem at `path`, and bytes free to an unprivileged writer.
fn fs_usage(path: &Path) -> TappResult<(u64, u64)> {
    let c_path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|e| err(format!("bad statvfs path: {e}")))?;
    // SAFETY: as in nix_statvfs.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(err(format!(
            "statvfs({}) failed: {}",
            path.display(),
            std::io::Error::last_os_error()
        ))
        .into());
    }
    let frsize = stat.f_frsize as u64;
    let used = (stat.f_blocks as u64).saturating_sub(stat.f_bfree as u64) * frsize;
    Ok((used, stat.f_bavail as u64 * frsize))
}

fn nix_statvfs(path: &str) -> TappResult<u64> {
    // SAFETY: statvfs writes into the zeroed buffer on success and we check the
    // return code before reading it.
    let c_path =
        std::ffi::CString::new(path).map_err(|e| err(format!("bad statvfs path: {e}")))?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(err(format!(
            "statvfs({path}) failed: {} — is the data disk mounted?",
            std::io::Error::last_os_error()
        ))
        .into());
    }
    Ok(stat.f_blocks as u64 * stat.f_frsize as u64)
}

/// Attach `img` to a loop device and name it. Explicitly rather than letting cryptsetup
/// auto-attach: auto-attach needs the autoclear flag and fails in containers (where our e2e
/// runs), while an explicit attach works in both. `losetup -j` first, so a crash-leftover
/// attachment is reused, not doubled.
async fn loop_device(img: &Path) -> TappResult<String> {
    let img_str = img.to_string_lossy().to_string();
    let existing = run("losetup", &["-j", &img_str], None).await?;
    let existing = String::from_utf8_lossy(&existing);
    Ok(match existing.split(':').next().filter(|s| !s.is_empty()) {
        Some(dev) => dev.trim().to_string(),
        None => {
            let out = run("losetup", &["--find", "--show", &img_str], None).await?;
            String::from_utf8_lossy(&out).trim().to_string()
        }
    })
}

/// Detach every loop device `img` is attached to.
async fn detach_all(img: &Path) -> TappResult<()> {
    let img_str = img.to_string_lossy().to_string();
    let attached = run("losetup", &["-j", &img_str], None).await?;
    for line in String::from_utf8_lossy(&attached).lines() {
        if let Some(dev) = line.split(':').next().filter(|d| !d.is_empty()) {
            run("losetup", &["-d", dev.trim()], None).await?;
        }
    }
    Ok(())
}

/// What an image's LUKS header says about it, read from the image's own bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LuksHeader {
    uuid: String,
    /// LUKS2 only; empty on LUKS1 or when unset.
    label: String,
}

const LUKS_MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
const LUKS2_SECONDARY_MAGIC: &[u8; 6] = b"SKUL\xba\xbe";
/// Where cryptsetup looks for a LUKS2 secondary header, should the primary be damaged.
const LUKS2_SECONDARY_OFFSETS: [u64; 9] = [
    0x4000, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000,
];

/// The LUKS header of `img`, if it has one; `None` when there is no image or no header. Read
/// from the file rather than asked of `cryptsetup isLuks`, whose "no" is also what any failure
/// to run it looks like: what follows a "no" here is deleting or formatting the image, so it
/// has to be a fact about the bytes. An error reading them is an error, never a "no".
fn read_luks_header(img: &Path) -> std::io::Result<Option<LuksHeader>> {
    use std::io::{Read, Seek, SeekFrom};
    fn read_full(f: &mut std::fs::File, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut n = 0;
        while n < buf.len() {
            match f.read(&mut buf[n..])? {
                0 => break,
                k => n += k,
            }
        }
        Ok(n)
    }
    fn text(b: &[u8]) -> String {
        let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        String::from_utf8_lossy(&b[..end]).into_owned()
    }
    let mut f = match std::fs::File::open(img) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    // Both LUKS1 and LUKS2 keep the UUID at 168..208; LUKS2 its label at 24..72.
    let mut hdr = [0u8; 208];
    if read_full(&mut f, &mut hdr)? == hdr.len() && &hdr[..6] == LUKS_MAGIC {
        let v2 = u16::from_be_bytes([hdr[6], hdr[7]]) == 2;
        return Ok(Some(LuksHeader {
            uuid: text(&hdr[168..208]),
            label: if v2 {
                text(&hdr[24..72])
            } else {
                String::new()
            },
        }));
    }
    for offset in LUKS2_SECONDARY_OFFSETS {
        f.seek(SeekFrom::Start(offset))?;
        if read_full(&mut f, &mut hdr)? == hdr.len() && &hdr[..6] == LUKS2_SECONDARY_MAGIC {
            return Ok(Some(LuksHeader {
                uuid: text(&hdr[168..208]),
                label: text(&hdr[24..72]),
            }));
        }
    }
    Ok(None)
}

async fn luks_header(img: &Path) -> TappResult<Option<LuksHeader>> {
    let img = img.to_path_buf();
    tokio::task::spawn_blocking(move || read_luks_header(&img))
        .await
        .map_err(|e| err(format!("reading a LUKS header: {e}")))?
        .map_err(|e| err(format!("cannot read the LUKS header: {e}")).into())
}

/// Whether `img` exists and holds a LUKS header.
async fn is_luks(img: &Path) -> TappResult<bool> {
    Ok(luks_header(img).await?.is_some())
}

/// Whether `older` was modified after `newer` last changed. A move's version-1 image is only
/// read once its copy starts, and the version-2 image's change time is at least the rename that
/// completed the move, so a version-1 image modified later was written to after the move.
fn written_after(older: &Path, newer: &Path) -> TappResult<bool> {
    use std::os::unix::fs::MetadataExt;
    let meta = |p: &Path| {
        std::fs::metadata(p).map_err(|e| err(format!("cannot stat {}: {e}", p.display())))
    };
    let (o, n) = (meta(older)?, meta(newer)?);
    Ok((o.mtime(), o.mtime_nsec()) > (n.ctime(), n.ctime_nsec()))
}

/// The label a version-2 volume made by a move carries: which version-1 volume (by its LUKS
/// UUID) its data came from. That one, and only that one, may be deleted beside it.
fn moved_from_label(v1_uuid: &str) -> String {
    format!("from-v1:{v1_uuid}")
}

/// Open an existing LUKS image under `mapper` (if not open already) and return the mapper
/// device. Never formats: what it opens is data.
async fn open_existing(img: &Path, mapper: &str, key: &[u8]) -> TappResult<String> {
    let mapper_dev = PathBuf::from("/dev/mapper").join(mapper);
    if !mapper_dev.exists() {
        let loop_dev = loop_device(img).await?;
        run(
            "cryptsetup",
            &["open", "--key-file", "-", &loop_dev, mapper],
            Some(hex::encode(key).as_bytes()),
        )
        .await?;
    }
    Ok(mapper_dev.to_string_lossy().to_string())
}

async fn close_mapper(mapper: &str) -> TappResult<()> {
    if PathBuf::from("/dev/mapper").join(mapper).exists() {
        run("cryptsetup", &["close", mapper], None).await?;
    }
    Ok(())
}

async fn unmount_if_mounted(dir: &Path) -> TappResult<()> {
    let dir_str = dir.to_string_lossy().to_string();
    if is_mountpoint(&dir_str).await? {
        run("umount", &[&dir_str], None).await?;
    }
    Ok(())
}

/// Close, detach and delete a generation's image.
async fn remove_generation(g: &Generation) -> TappResult<()> {
    close_mapper(&g.mapper).await?;
    detach_all(&g.img).await?;
    if g.img.exists() {
        tokio::fs::remove_file(&g.img)
            .await
            .map_err(|e| err(format!("failed to remove {}: {e}", g.img.display())))?;
    }
    Ok(())
}

/// Fetches, and measures, an app's volume key of a version (1 or 2): built by the RPC layer,
/// which holds the KMS client. See [`super::VolumeKeys`].
async fn volume_key(keys: &super::VolumeKeys, version: u32) -> TappResult<Vec<u8>> {
    keys(version).await.map_err(|e| {
        DockerError::ContainerOperationFailed {
            operation: "fde_volume_key".to_string(),
            reason: format!(
                "KMS refused the volume key (version {version}): {e} — the app's data volume \
                 cannot be opened. Is this node registered on-chain for the app \
                 (start-app --register-onchain)? Apps that must start without the KMS can \
                 declare x-tapp.data: plain|ram|scratch."
            ),
        }
        .into()
    })
}

/// What to do with an app's encrypted volume, from what is on disk and whether the KMS gave a
/// version-2 key. A pure function, so the rule that matters — a volume on version 2 never
/// goes back to version 1 — is checked without root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Plan {
    /// Open the version-2 volume; a failure to get its key fails the start.
    OpenV2,
    /// Copy the version-1 volume into a new version-2 volume, then open that.
    Migrate,
    /// Open (or create) the version-1 volume: the KMS gave no version-2 key.
    UseV1,
    /// No volume yet: create one on version 2.
    CreateV2,
}

fn plan(v1_luks: bool, v2_luks: bool, have_key2: bool) -> Plan {
    match (v2_luks, v1_luks, have_key2) {
        (true, _, _) => Plan::OpenV2,
        (false, true, true) => Plan::Migrate,
        (false, false, true) => Plan::CreateV2,
        (false, _, false) => Plan::UseV1,
    }
}

/// Which generation the volume mounted at `mount_point` is.
async fn mounted_version(app_id: &str, mount_point: &str) -> u32 {
    let v2 = PathBuf::from("/dev/mapper").join(generation(app_id, 2).mapper);
    let source = run(
        "findmnt",
        &["-n", "-o", "SOURCE", "--mountpoint", mount_point],
        None,
    )
    .await
    .ok()
    .map(|out| String::from_utf8_lossy(&out).trim().to_string());
    let same = |a: &Path, b: &Path| match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    match source {
        Some(src) if !src.is_empty() => {
            if same(Path::new(&src), &v2) {
                2
            } else {
                1
            }
        }
        // No findmnt answer: the version-2 mapper is open only once that volume is the app's.
        _ => {
            if v2.exists() {
                2
            } else {
                1
            }
        }
    }
}

/// Open (creating if necessary) the app's encrypted volume and mount it at `<app_dir>/data`,
/// on version 2 whenever the KMS gives that key: a version-1 volume is moved to version 2
/// first (see the module doc). Every step checks state before acting, so a partial failure
/// (a crash between format and mkfs, or mid-copy, an already-mounted leftover from a previous
/// tapp-server process) is repaired on the next call rather than wedging the app.
///
/// Each key taken is asked for through `keys`, which measures it: a moving app's evidence
/// names both keys of `fde`, one under each commitment scheme.
pub async fn ensure_encrypted(app_id: &str, keys: &super::VolumeKeys) -> TappResult<()> {
    let mount_point = super::manager::DockerComposeManager::get_app_dir(app_id).join("data");
    let mount_point_str = mount_point.to_string_lossy().to_string();

    // A tapp-server restarted under a running app: leave the volume as it is (its files may be
    // open), but still ask for its key, which is what admits the start.
    if is_mountpoint(&mount_point_str).await? {
        let version = mounted_version(app_id, &mount_point_str).await;
        volume_key(keys, version).await?;
        info!(app_id, version, "encrypted volume already mounted");
        return Ok(());
    }

    require_data_disk()?;
    tokio::fs::create_dir_all(VOLUME_DIR)
        .await
        .map_err(|e| err(format!("failed to create {VOLUME_DIR}: {e}")))?;
    let v1 = generation(app_id, 1);
    let v2 = generation(app_id, 2);

    // An interrupted move left a half-built volume: it is never the data, only the attempt.
    let can_migrate = match discard_migration(app_id).await {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(app_id, error = %e, "cannot clear an interrupted move to a version-2 volume; not moving it this start");
            false
        }
    };

    if let Some(v2_header) = luks_header(&v2.img).await? {
        // A version-1 image beside it is deleted only if it is the one this volume was moved
        // from. Any other holds data of its own — most likely a tapp-server < 0.12.0 ran here
        // after the move, found no `<app_id>.img`, and made a new one the app then wrote to —
        // so the app starts on neither until someone chooses.
        let retire = match luks_header(&v1.img).await? {
            // No header: a creation interrupted before its format, holding nothing.
            None => v1.img.exists(),
            // A move that stopped after the version-2 volume was complete — unless the image
            // was written after the move: a tapp-server < 0.12.0 run in between knows only
            // `<app_id>.img` and may have opened it, and what the app wrote there is not in
            // the version-2 volume.
            Some(h) if v2_header.label == moved_from_label(&h.uuid) => {
                if written_after(&v1.img, &v2.img)? {
                    return Err(err(format!(
                        "app {app_id}: {} (version 1) was written after it was moved to {} \
                         (version 2), so it holds data the version-2 volume does not. Neither \
                         is opened or deleted. Decide which holds the data to keep; deleting {} \
                         starts the app on the version-2 volume.",
                        v1.img.display(),
                        v2.img.display(),
                        v1.img.display(),
                    ))
                    .into());
                }
                true
            }
            Some(h) => {
                return Err(err(format!(
                    "app {app_id} has two encrypted volumes: {} (version 2) and {} (version 1, \
                     LUKS UUID {}), and the version-2 volume was not moved from that one. Most \
                     likely a tapp-server older than 0.12.0 ran on this node after the move and \
                     made a new version-1 volume, which the app then wrote to. Neither is opened \
                     or deleted. Decide which holds the data to keep; deleting {} starts the app \
                     on the version-2 volume.",
                    v2.img.display(),
                    v1.img.display(),
                    h.uuid,
                    v1.img.display(),
                ))
                .into())
            }
        };
        let key2 = volume_key(keys, 2).await?;
        ensure_luks(app_id, &v2.img, &v2.mapper, &key2).await?;
        if retire {
            retire_v1(app_id, &v1).await;
        }
        return Ok(());
    }
    if v2.img.exists() {
        // A version-2 image with no LUKS header: a new volume whose format was interrupted
        // (holding nothing yet), or not ours. Either way, nothing to keep.
        tracing::warn!(app_id, img = %v2.img.display(), "removing a version-2 image that is not a LUKS volume");
        remove_generation(&v2).await?;
    }

    let v1_luks = is_luks(&v1.img).await?;
    let key2 = match volume_key(keys, 2).await {
        Ok(key) => Some(key),
        Err(e) => {
            tracing::warn!(
                app_id,
                error = %e,
                "no version-2 volume key from the KMS (a cluster without version-2 keys yet, \
                 or not reachable now): the volume stays on version 1, which a quantum \
                 computer could open. A later start moves it."
            );
            None
        }
    };
    match plan(v1_luks, false, key2.is_some()) {
        Plan::Migrate if can_migrate => {
            let key2 = key2.expect("planned with a version-2 key");
            let key1 = volume_key(keys, 1).await?;
            match migrate(app_id, &v1, &v2, &key1, &key2).await {
                Ok(()) => {
                    ensure_luks(app_id, &v2.img, &v2.mapper, &key2).await?;
                    retire_v1(app_id, &v1).await;
                    info!(app_id, "encrypted volume moved to a version-2 key");
                    Ok(())
                }
                Err(e) => {
                    if let Err(e) = discard_migration(app_id).await {
                        tracing::warn!(app_id, error = %e, "cannot clear the failed move");
                    }
                    // A version-2 volume in place means the move got as far as its last step:
                    // the app must not write to version 1 now, which the next start would
                    // retire as the volume it was moved from.
                    if is_luks(&v2.img).await? {
                        tracing::warn!(app_id, error = %e, "the move reported an error after the version-2 volume was in place; using it");
                        ensure_luks(app_id, &v2.img, &v2.mapper, &key2).await?;
                        retire_v1(app_id, &v1).await;
                        return Ok(());
                    }
                    tracing::warn!(app_id, error = %e, "could not move the volume to a version-2 key; staying on version 1 this start");
                    ensure_luks(app_id, &v1.img, &v1.mapper, &key1).await
                }
            }
        }
        Plan::Migrate | Plan::UseV1 => {
            let key1 = volume_key(keys, 1).await?;
            ensure_luks(app_id, &v1.img, &v1.mapper, &key1).await
        }
        Plan::CreateV2 => {
            if v1.img.exists() {
                // A version-1 image with no LUKS header: an interrupted creation, holding
                // nothing. The new volume is made on version 2 instead.
                remove_generation(&v1).await?;
            }
            let key2 = key2.expect("planned with a version-2 key");
            ensure_luks(app_id, &v2.img, &v2.mapper, &key2).await
        }
        Plan::OpenV2 => unreachable!("handled above"),
    }
}

/// Copy the version-1 volume into a fresh version-2 volume: a new image, LUKS-formatted under
/// the version-2 key, so a new LUKS volume key too. Renamed into place only when complete.
/// On error the caller discards what was built ([`discard_migration`]); the version-1 volume
/// is only read.
async fn migrate(
    app_id: &str,
    v1: &Generation,
    v2: &Generation,
    key1: &[u8],
    key2: &[u8],
) -> TappResult<()> {
    let work = PathBuf::from(MIGRATE_DIR).join(app_id);
    let from = work.join("from");
    let to = work.join("to");
    for dir in [&from, &to] {
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|e| err(format!("failed to create {}: {e}", dir.display())))?;
    }
    let (from_str, to_str) = (
        from.to_string_lossy().to_string(),
        to.to_string_lossy().to_string(),
    );
    info!(app_id, "moving the encrypted volume to a version-2 key");

    // The new volume is labelled with the old one's UUID, so that a version-1 image found
    // beside it later is deleted only if it is this one.
    let v1_uuid = luks_header(&v1.img)
        .await?
        .ok_or_else(|| err(format!("{} has no LUKS header", v1.img.display())))?
        .uuid;
    let label = moved_from_label(&v1_uuid);

    let source = open_existing(&v1.img, &v1.mapper, key1).await?;
    run("mount", &["-o", "ro", &source, &from_str], None).await?;

    // One move at a time on this node: each checks the free space for its own copy, and two
    // copies at once could fill the data disk under every other app's volume.
    let _one_move = MOVING.lock().await;
    let (used, _) = fs_usage(&from)?;
    let (_, free) = fs_usage(Path::new(DATA_DISK))?;
    let need = used + used / 10 + MIGRATION_HEADROOM;
    if free < need {
        return Err(err(format!(
            "not enough free space on the data disk to copy the volume: it holds {used} bytes, \
             {need} needed, {free} free"
        ))
        .into());
    }

    let tmp = migration_image_path(app_id);
    let tmp_str = tmp.to_string_lossy().to_string();
    let file =
        std::fs::File::create(&tmp).map_err(|e| err(format!("failed to create {tmp_str}: {e}")))?;
    file.set_len(nominal_size()?)
        .map_err(|e| err(format!("failed to size {tmp_str}: {e}")))?;
    drop(file);
    let loop_dev = loop_device(&tmp).await?;
    let key2_hex = hex::encode(key2);
    run(
        "cryptsetup",
        &[
            "luksFormat",
            "--type",
            "luks2",
            "--batch-mode",
            "--label",
            &label,
            "--key-file",
            "-",
            &loop_dev,
        ],
        Some(key2_hex.as_bytes()),
    )
    .await?;
    let mig = migration_mapper(app_id);
    run(
        "cryptsetup",
        &["open", "--key-file", "-", &loop_dev, &mig],
        Some(key2_hex.as_bytes()),
    )
    .await?;
    let mig_dev = format!("/dev/mapper/{mig}");
    run("mkfs.ext4", &["-q", &mig_dev], None).await?;
    run("mount", &[&mig_dev, &to_str], None).await?;

    // Everything, as it is: owners, modes, times, links, xattrs; holes stay holes.
    run(
        "cp",
        &[
            "-a",
            "--sparse=always",
            &format!("{from_str}/."),
            &format!("{to_str}/"),
        ],
        None,
    )
    .await?;
    run("sync", &["-f", &to_str], None).await?;

    run("umount", &[&to_str], None).await?;
    run("umount", &[&from_str], None).await?;
    close_mapper(&mig).await?;
    detach_all(&tmp).await?;

    // The one step that makes it version 2, after the copy is on disk. From here on the move
    // has happened, whatever follows: nothing after it may be reported as a failed move.
    tokio::fs::rename(&tmp, &v2.img)
        .await
        .map_err(|e| err(format!("failed to rename {tmp_str} into place: {e}")))?;
    if let Err(e) = std::fs::File::open(VOLUME_DIR).and_then(|d| d.sync_all()) {
        tracing::warn!(app_id, error = %e, "the move is done, but {VOLUME_DIR} could not be synced");
    }
    Ok(())
}

/// Undo whatever an interrupted or failed move left: its mounts, the half-built volume's
/// mapping, loop device and image. The version-1 volume itself is left alone.
async fn discard_migration(app_id: &str) -> TappResult<()> {
    let work = PathBuf::from(MIGRATE_DIR).join(app_id);
    unmount_if_mounted(&work.join("to")).await?;
    unmount_if_mounted(&work.join("from")).await?;
    close_mapper(&migration_mapper(app_id)).await?;
    let tmp = migration_image_path(app_id);
    if tmp.exists() {
        detach_all(&tmp).await?;
        tokio::fs::remove_file(&tmp)
            .await
            .map_err(|e| err(format!("failed to remove {}: {e}", tmp.display())))?;
        tracing::warn!(app_id, "discarded an unfinished move to a version-2 volume");
    }
    Ok(())
}

/// Delete the version-1 volume once its data is on version 2 and that is mounted. Best effort:
/// what fails is logged and tried again at the next start, which finds both images.
async fn retire_v1(app_id: &str, v1: &Generation) {
    match remove_generation(v1).await {
        Ok(()) => info!(app_id, "version-1 volume deleted"),
        Err(e) => tracing::warn!(
            app_id,
            error = %e,
            "the version-1 volume could not be deleted yet; the next start tries again"
        ),
    }
}

/// Open (creating if necessary) a version-1 volume under `key` and mount it at
/// `<app_dir>/data`: what [`ensure_encrypted`] does with no version-2 key. Kept for the
/// end-to-end test of the version-1 lifecycle.
#[cfg(test)]
pub async fn ensure_mounted(app_id: &str, key: &[u8]) -> TappResult<()> {
    ensure_luks(app_id, &image_path(app_id), &mapper_name(app_id), key).await
}

/// The file a device-mapper mapping's loop device is backed by, as `losetup` names it — with
/// " (deleted)" after it when that file has been unlinked.
async fn mapping_backing_file(mapper: &str) -> TappResult<String> {
    let status = run("cryptsetup", &["status", mapper], None).await?;
    let status = String::from_utf8_lossy(&status);
    let device = status
        .lines()
        .find_map(|l| l.trim().strip_prefix("device:"))
        .map(|d| d.trim().to_string())
        .ok_or_else(|| err(format!("cryptsetup status {mapper} names no device")))?;
    let back = run(
        "losetup",
        &["--list", "--noheadings", "--output", "BACK-FILE", &device],
        None,
    )
    .await?;
    Ok(String::from_utf8_lossy(&back).trim().to_string())
}

async fn ensure_luks(app_id: &str, img: &Path, mapper: &str, key: &[u8]) -> TappResult<()> {
    let mount_point = super::manager::DockerComposeManager::get_app_dir(app_id).join("data");
    tokio::fs::create_dir_all(&mount_point)
        .await
        .map_err(|e| err(format!("failed to create {}: {e}", mount_point.display())))?;
    let mount_point_str = mount_point.to_string_lossy().to_string();

    if is_mountpoint(&mount_point_str).await? {
        info!(app_id, "encrypted volume already mounted");
        return Ok(());
    }

    require_data_disk()?;
    tokio::fs::create_dir_all(VOLUME_DIR)
        .await
        .map_err(|e| err(format!("failed to create {VOLUME_DIR}: {e}")))?;
    let img_str = img.to_string_lossy().to_string();

    if !img.exists() {
        let size = nominal_size()?;
        let file = std::fs::File::create(img)
            .map_err(|e| err(format!("failed to create {img_str}: {e}")))?;
        file.set_len(size)
            .map_err(|e| err(format!("failed to size {img_str}: {e}")))?;
        info!(app_id, size, "created sparse volume image");
    }

    let loop_dev = loop_device(img).await?;

    // The key is passed on stdin as hex so it never touches a file or argv.
    // Hex (not raw) so the passphrase can't contain bytes cryptsetup treats
    // specially, and stays reproducible from the same KMS secret.
    let key_hex = hex::encode(key);

    // A mapping already open under this name must be this image's: one left open on an image
    // since deleted (or replaced) maps other data, which is not to be formatted, zeroed or
    // mounted as this volume. Checked before anything is written.
    let mapper_dev = PathBuf::from("/dev/mapper").join(mapper);
    if mapper_dev.exists() {
        let backing = mapping_backing_file(mapper).await?;
        let ours = std::fs::canonicalize(img)
            .map_err(|e| err(format!("cannot resolve {img_str}: {e}")))?;
        if Path::new(&backing) != ours {
            return Err(err(format!(
                "{} is open on {backing}, not on {img_str}: close it before using this volume",
                mapper_dev.display()
            ))
            .into());
        }
    }

    // State-based, not history-based: format if not LUKS, open if no mapper,
    // mkfs if no filesystem. Each test is what makes the whole sequence
    // resumable after a crash at any point.
    // Formatting is what destroys data, so "not LUKS" is read from the image's bytes, not
    // inferred from a tool that may simply have failed to run.
    let formatted = !is_luks(img).await?;
    if formatted {
        run(
            "cryptsetup",
            &[
                "luksFormat",
                "--type",
                "luks2",
                "--batch-mode",
                "--key-file",
                "-",
                &loop_dev,
            ],
            Some(key_hex.as_bytes()),
        )
        .await?;
        info!(app_id, "LUKS-formatted volume image");
    }

    let opened = !mapper_dev.exists();
    if formatted && !opened {
        // A mapping already open under this name maps something else than the image just
        // formatted (an image deleted while its mapping stayed open): it is not ours to zero.
        return Err(err(format!(
            "{} is already open, but {img_str} was only just formatted: close it first",
            mapper_dev.display()
        ))
        .into());
    }
    if opened {
        run(
            "cryptsetup",
            &["open", "--key-file", "-", &loop_dev, mapper],
            Some(key_hex.as_bytes()),
        )
        .await?;
    }
    let mapper_str = mapper_dev.to_string_lossy().to_string();
    if formatted {
        zero_start(&mapper_str).await?;
    }

    // A filesystem only where there is known to be none (see has_filesystem): mkfs over a
    // volume that has one would destroy it, and mke2fs asks no question without a terminal.
    if !has_filesystem(&mapper_str).await? {
        run("mkfs.ext4", &["-q", &mapper_str], None).await?;
        info!(app_id, "created ext4 filesystem on volume");
    }

    run("mount", &[&mapper_str, &mount_point_str], None).await?;
    info!(app_id, mount = %mount_point_str, "encrypted volume mounted");
    Ok(())
}

/// Open (creating if necessary) the app's scratch volume: LUKS on the data disk, keyed
/// per boot. A volume this key cannot open is the expected corpse of a previous
/// boot and is wiped and recreated — but ONLY on a proven key mismatch. Every
/// other failure (mount EBUSY, ENOSPC, tooling errors) propagates and stays
/// retryable: wiping on those would destroy a volume that was merely busy, and
/// wiping while its mapper is still open would leave the app running on a
/// deleted backing file.
pub async fn ensure_scratch(app_id: &str, key: &[u8]) -> TappResult<()> {
    let img = scratch_image_path(app_id);
    let mapper = scratch_mapper_name(app_id);

    // An open mapper means a key already unlocked this volume during this boot;
    // the stale-key question does not arise. Only a closed LUKS image gets the
    // key test.
    let mapper_open = PathBuf::from("/dev/mapper").join(&mapper).exists();
    if !mapper_open && img.exists() {
        // Reuse a crash-leftover attachment, as ensure_luks does.
        let loop_dev = loop_device(&img).await?;
        let key_hex = hex::encode(key);
        let stale = if !is_luks(&img).await? {
            true // interrupted format: nothing readable to preserve
        } else {
            // Exact gate: cryptsetup exit code 2 means "no key available with
            // this passphrase" — the one condition that licenses a wipe. Any
            // other failure (tooling, IO) propagates and stays retryable.
            let status = {
                let mut cmd = Command::new(resolve("cryptsetup"));
                cmd.args(["open", "--test-passphrase", "--key-file", "-", &loop_dev])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                let mut child = cmd
                    .spawn()
                    .map_err(|e| err(format!("failed to spawn cryptsetup: {e}")))?;
                let mut handle = child.stdin.take().expect("stdin was piped");
                handle
                    .write_all(key_hex.as_bytes())
                    .await
                    .map_err(|e| err(format!("failed to write cryptsetup stdin: {e}")))?;
                drop(handle);
                child
                    .wait()
                    .await
                    .map_err(|e| err(format!("failed to wait for cryptsetup: {e}")))?
            };
            match status.code() {
                Some(0) => false,
                Some(2) => true,
                other => {
                    return Err(err(format!(
                        "cryptsetup --test-passphrase failed with exit {:?} — not a key \
                         mismatch, refusing to wipe; retry the start",
                        other
                    ))
                    .into())
                }
            }
        };
        // Tear down completely — detach first, unlink second — then recreate below.
        if stale {
            tracing::warn!(
                app_id,
                "scratch volume not openable with this boot's key — wiping and recreating"
            );
            run("losetup", &["-d", &loop_dev], None).await?;
            tokio::fs::remove_file(&img)
                .await
                .map_err(|e| err(format!("failed to remove stale scratch image: {e}")))?;
        }
    }

    ensure_luks(app_id, &img, &mapper, key).await
}

/// Point `<app_dir>/data` at a plain, persistent directory on the data disk. The app
/// declared `data: plain`: readable by whoever holds the disk, survives reboots
/// — and, like the encrypted image files, `<PLAIN_DIR>/<app_id>` is left
/// in place forever after stop-app, so the data is there for a later start.
pub async fn ensure_plain(app_id: &str) -> TappResult<()> {
    require_data_disk()?;
    let target = PathBuf::from(PLAIN_DIR).join(app_id);
    let app_dir = super::manager::DockerComposeManager::get_app_dir(app_id);
    link_data_dir(&app_dir.join("data"), &target).await?;
    info!(app_id, target = %target.display(), "plain persistent data directory linked");
    Ok(())
}

/// Make `link` a symlink to `target` (created if missing), replacing only what
/// can be replaced without losing data: a stale symlink, an EMPTY directory, or
/// a stray file. A non-empty directory is refused — it is data under another
/// mode, and shadowing it silently would look like data loss.
async fn link_data_dir(link: &std::path::Path, target: &std::path::Path) -> TappResult<()> {
    tokio::fs::create_dir_all(target)
        .await
        .map_err(|e| err(format!("failed to create {}: {e}", target.display())))?;
    if let Some(parent) = link.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| err(format!("failed to create {}: {e}", parent.display())))?;
    }
    match tokio::fs::symlink_metadata(&link).await {
        Ok(md) if md.file_type().is_symlink() => {
            if tokio::fs::read_link(&link).await.ok().as_deref() == Some(target) {
                return Ok(());
            }
            tokio::fs::remove_file(&link)
                .await
                .map_err(|e| err(format!("failed to replace stale data symlink: {e}")))?;
        }
        Ok(md) if md.is_dir() => {
            tokio::fs::remove_dir(&link).await.map_err(|e| {
                err(format!(
                    "{} exists and is not empty — it holds data from another data \
                     mode; move it aside before switching to plain: {e}",
                    link.display()
                ))
            })?;
        }
        Ok(_) => {
            tokio::fs::remove_file(&link)
                .await
                .map_err(|e| err(format!("failed to remove stray data file: {e}")))?;
        }
        Err(_) => {}
    }
    tokio::fs::symlink(target, link)
        .await
        .map_err(|e| err(format!("failed to symlink {}: {e}", link.display())))?;
    Ok(())
}

/// Provide `<app_dir>/data` as a plain directory on the RAM rootfs: secret (TEE
/// memory), gone on reboot, counted against RAM. Chosen via `data: ram`, and
/// also the downgrade target when encryption was expected but no KMS is
/// configured (the caller logs that distinction).
pub async fn ensure_ram(app_id: &str) -> TappResult<()> {
    let link = super::manager::DockerComposeManager::get_app_dir(app_id).join("data");
    if let Ok(md) = tokio::fs::symlink_metadata(&link).await {
        if md.file_type().is_symlink() {
            tokio::fs::remove_file(&link)
                .await
                .map_err(|e| err(format!("failed to remove stale data symlink: {e}")))?;
        }
    }
    tokio::fs::create_dir_all(&link)
        .await
        .map_err(|e| err(format!("failed to create {}: {e}", link.display())))?;
    Ok(())
}

/// Detach the app's data mount point if it is mounted, so the app directory can
/// be removed (stop_app deletes it). Deliberately does NOT close the LUKS
/// mapping: the volume stays open per the lifecycle above, and the next start
/// simply remounts it.
pub async fn unmount(app_id: &str) -> TappResult<()> {
    let mount_point = super::manager::DockerComposeManager::get_app_dir(app_id).join("data");
    let mount_point_str = mount_point.to_string_lossy().to_string();
    if is_mountpoint(&mount_point_str).await? {
        run("umount", &[&mount_point_str], None).await?;
        info!(app_id, "encrypted volume unmounted (mapping stays open)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_mode_defaults_to_encrypted_and_rejects_unknown_values() {
        // No declaration, no x-tapp at all → encrypted.
        assert_eq!(data_mode("services: {}").unwrap(), DataMode::Encrypted);
        // Unrelated x-tapp keys don't disturb the default.
        assert_eq!(
            data_mode("x-tapp: {other: 1}\nservices: {}").unwrap(),
            DataMode::Encrypted
        );
        for (decl, want) in [
            ("encrypted", DataMode::Encrypted),
            ("plain", DataMode::Plain),
            ("ram", DataMode::Ram),
            ("scratch", DataMode::Scratch),
        ] {
            let compose = format!("x-tapp:\n  data: {decl}\nservices: {{}}");
            assert_eq!(data_mode(&compose).unwrap(), want, "mode {decl}");
        }
        // A typo must be refused, not silently mapped to some mode: the compose
        // is the on-chain claim of the app's storage semantics.
        assert!(data_mode("x-tapp: {data: palin}\nservices: {}").is_err());
        assert!(data_mode("x-tapp: {data: 3}\nservices: {}").is_err());
        // Broken YAML is not this check's problem; it fails later with a better error.
        assert_eq!(data_mode(": : :").unwrap(), DataMode::Encrypted);
    }

    /// All link_data_dir branches, with plain tempdirs — no root, no cryptsetup.
    #[tokio::test]
    async fn link_data_dir_replaces_only_what_loses_nothing() {
        let tmp = std::env::temp_dir().join(format!("tapp-link-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let target = tmp.join("target");
        let other = tmp.join("other");
        std::fs::create_dir_all(&other).unwrap();
        let link = tmp.join("app").join("data");

        // Fresh: parent + target created, symlink laid down. Then idempotent.
        link_data_dir(&link, &target).await.expect("fresh link");
        assert_eq!(std::fs::read_link(&link).unwrap(), target);
        link_data_dir(&link, &target).await.expect("idempotent");

        // Stale symlink (points elsewhere): replaced.
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&other, &link).unwrap();
        link_data_dir(&link, &target).await.expect("stale symlink replaced");
        assert_eq!(std::fs::read_link(&link).unwrap(), target);

        // Empty directory (leftover ram mode): replaced.
        std::fs::remove_file(&link).unwrap();
        std::fs::create_dir(&link).unwrap();
        link_data_dir(&link, &target).await.expect("empty dir replaced");
        assert_eq!(std::fs::read_link(&link).unwrap(), target);

        // Stray file: replaced.
        std::fs::remove_file(&link).unwrap();
        std::fs::write(&link, "stray").unwrap();
        link_data_dir(&link, &target).await.expect("stray file replaced");
        assert_eq!(std::fs::read_link(&link).unwrap(), target);

        // Non-empty directory: REFUSED, contents untouched.
        std::fs::remove_file(&link).unwrap();
        std::fs::create_dir(&link).unwrap();
        std::fs::write(link.join("keep.txt"), "precious").unwrap();
        let refused = link_data_dir(&link, &target).await;
        assert!(refused.is_err(), "non-empty dir must be refused");
        assert_eq!(
            std::fs::read_to_string(link.join("keep.txt")).unwrap(),
            "precious"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn fde_material_is_valid_hex_and_spells_fde() {
        // KMS rejects non-hex material outright, and the namespace must never
        // collide with the other two in use ("" and hex("tls")).
        let bytes = hex::decode(FDE_MATERIAL).expect("FDE_MATERIAL must be hex");
        assert_eq!(bytes, b"fde");
        assert_ne!(FDE_MATERIAL, crate::tls_cert::KMS_MATERIAL);
    }

    /// Real end-to-end: create → format → open → mkfs → mount, write a file,
    /// tear everything down (simulating a reboot), then ensure again with the
    /// same key and read the file back. Needs root, cryptsetup and loop
    /// support, and a filesystem mounted at DATA_DISK (volumes are refused
    /// anywhere else — e.g. `mount -t tmpfs tmpfs /var/lib/tapp/disk`), so it is
    /// ignored by default and run explicitly in a privileged container:
    ///
    ///   cargo test --lib -- --ignored boot::volume
    #[tokio::test]
    #[ignore]
    async fn ensure_mounted_end_to_end() {
        let app_id = "fde-e2e-test";
        let key = b"a fixed 32-byte test key .......";
        let data_dir =
            crate::boot::manager::DockerComposeManager::get_app_dir(app_id).join("data");
        let probe = data_dir.join("probe.txt");

        ensure_mounted(app_id, key).await.expect("first ensure");
        std::fs::write(&probe, "survives reboot").expect("write probe");

        // Second call while mounted must be a no-op, not a failure.
        ensure_mounted(app_id, key).await.expect("idempotent ensure");
        assert_eq!(std::fs::read_to_string(&probe).unwrap(), "survives reboot");

        // "Reboot": unmount, close the mapping (dropping the key from the
        // kernel), detach the loop device.
        let mp = data_dir.to_string_lossy().to_string();
        run("umount", &[&mp], None).await.expect("umount");
        run("cryptsetup", &["close", &mapper_name(app_id)], None)
            .await
            .expect("close");
        let img = image_path(app_id).to_string_lossy().to_string();
        let attached = run("losetup", &["-j", &img], None).await.unwrap();
        if let Some(dev) = String::from_utf8_lossy(&attached).split(':').next() {
            if !dev.is_empty() {
                run("losetup", &["-d", dev.trim()], None).await.expect("detach");
            }
        }
        assert!(!probe.exists(), "unmounted data must not be visible");

        // Same key re-derives the same volume; the data is still there.
        ensure_mounted(app_id, key).await.expect("re-ensure after reboot");
        assert_eq!(std::fs::read_to_string(&probe).unwrap(), "survives reboot");

        // A wrong key must be refused, never silently reformatted.
        run("umount", &[&mp], None).await.unwrap();
        run("cryptsetup", &["close", &mapper_name(app_id)], None)
            .await
            .unwrap();
        let wrong = ensure_mounted(app_id, b"the wrong key entirely..........").await;
        assert!(wrong.is_err(), "wrong key must fail to open the volume");

        // Leave no loop device behind (the wrong-key path re-attached one).
        let attached = run("losetup", &["-j", &img], None).await.unwrap();
        if let Some(dev) = String::from_utf8_lossy(&attached).split(':').next() {
            if !dev.is_empty() {
                let _ = run("losetup", &["-d", dev.trim()], None).await;
            }
        }
    }

    /// Scratch lifecycle: a volume the key cannot open is wiped and recreated,
    /// never reported as an error — that is the whole contract of `scratch`.
    /// Same environment needs as the test above (root + cryptsetup + loop):
    ///
    ///   cargo test --lib -- --ignored boot::volume
    #[tokio::test]
    #[ignore]
    async fn ensure_scratch_wipes_when_the_key_changed() {
        let app_id = "scratch-e2e-test";
        let boot1_key = b"scratch key of the first boot ..".to_vec();
        let data_dir =
            crate::boot::manager::DockerComposeManager::get_app_dir(app_id).join("data");
        let probe = data_dir.join("probe.txt");

        ensure_scratch(app_id, &boot1_key).await.expect("first ensure");
        std::fs::write(&probe, "scratch data").expect("write probe");
        // Idempotent while mounted.
        ensure_scratch(app_id, &boot1_key).await.expect("idempotent ensure");
        assert_eq!(std::fs::read_to_string(&probe).unwrap(), "scratch data");

        // "Reboot": unmount, close the mapping, detach the loop device. The next
        // boot has a different key tree, hence a different key.
        let mp = data_dir.to_string_lossy().to_string();
        run("umount", &[&mp], None).await.expect("umount");
        run("cryptsetup", &["close", &scratch_mapper_name(app_id)], None)
            .await
            .expect("close");
        let img = scratch_image_path(app_id).to_string_lossy().to_string();
        let attached = run("losetup", &["-j", &img], None).await.unwrap();
        if let Some(dev) = String::from_utf8_lossy(&attached).split(':').next() {
            if !dev.is_empty() {
                run("losetup", &["-d", dev.trim()], None).await.expect("detach");
            }
        }

        let boot2_key = b"scratch key of the second boot .".to_vec();
        ensure_scratch(app_id, &boot2_key)
            .await
            .expect("new key must wipe and recreate, not fail");
        assert!(!probe.exists(), "old boot's scratch data must be gone");
        std::fs::write(&probe, "new boot").expect("recreated volume must be writable");
    }

    #[test]
    fn a_volume_on_version_2_never_goes_back_and_one_on_version_1_moves_when_it_can() {
        // (v1 is LUKS, v2 is LUKS, the KMS gave a version-2 key)
        for v1 in [false, true] {
            for key2 in [false, true] {
                // Whatever else: a version-2 volume is opened as one, and without its key the
                // start fails rather than falling back to the version-1 image.
                assert_eq!(plan(v1, true, key2), Plan::OpenV2);
            }
        }
        assert_eq!(plan(true, false, true), Plan::Migrate);
        assert_eq!(plan(true, false, false), Plan::UseV1);
        assert_eq!(plan(false, false, true), Plan::CreateV2);
        assert_eq!(plan(false, false, false), Plan::UseV1);
    }

    #[test]
    fn a_luks_header_is_read_from_the_bytes_and_only_bytes_say_there_is_none() {
        let dir = std::env::temp_dir().join(format!("tapp-luks-hdr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let uuid = "3f0c2a5e-8d1b-4c6e-9a7f-1b2c3d4e5f60";
        let header = |magic: &[u8; 6], version: u16, label: &str| {
            let mut h = vec![0u8; 512];
            h[..6].copy_from_slice(magic);
            h[6..8].copy_from_slice(&version.to_be_bytes());
            h[24..24 + label.len()].copy_from_slice(label.as_bytes());
            h[168..168 + uuid.len()].copy_from_slice(uuid.as_bytes());
            h
        };
        let write = |name: &str, bytes: &[u8]| {
            let p = dir.join(name);
            std::fs::write(&p, bytes).unwrap();
            p
        };

        let label = moved_from_label("11111111-2222-3333-4444-555555555555");
        assert!(label.len() < 48, "fits the LUKS2 label field");
        let luks2 = write("luks2", &header(LUKS_MAGIC, 2, &label));
        assert_eq!(
            read_luks_header(&luks2).unwrap(),
            Some(LuksHeader {
                uuid: uuid.into(),
                label: label.clone()
            })
        );

        // LUKS1 has no label; bytes 24.. are its cipher mode.
        let luks1 = write("luks1", &header(LUKS_MAGIC, 1, "xts-plain64"));
        assert_eq!(
            read_luks_header(&luks1).unwrap(),
            Some(LuksHeader {
                uuid: uuid.into(),
                label: String::new()
            })
        );

        // A damaged primary header with an intact LUKS2 secondary is still a LUKS volume.
        let mut damaged = vec![0u8; 0x4000];
        damaged.extend(header(LUKS2_SECONDARY_MAGIC, 2, &label));
        let damaged = write("damaged", &damaged);
        assert_eq!(read_luks_header(&damaged).unwrap().unwrap().label, label);

        // No header: zeros (a sparse image never formatted), a short file, no file.
        assert_eq!(
            read_luks_header(&write("zeros", &vec![0u8; 1 << 20])).unwrap(),
            None
        );
        assert_eq!(read_luks_header(&write("short", b"LUKS")).unwrap(), None);
        assert_eq!(read_luks_header(&dir.join("absent")).unwrap(), None);

        // What cannot be read is an error, never "no header".
        assert!(
            read_luks_header(&dir).is_err(),
            "a directory is not an image"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn generations_never_share_an_image_or_a_mapper_across_apps() {
        // app ids are [A-Za-z0-9_-]: ones that look like another's suffixes.
        let ids = ["a", "v2-a", "2-a", "mig-a", "a.v2", "scratch-a", "fde-a"];
        let mut names = std::collections::HashSet::new();
        for id in ids {
            if id.contains('.') {
                continue; // not a valid app id
            }
            for g in [generation(id, 1), generation(id, 2)] {
                assert!(names.insert(g.img.to_string_lossy().to_string()));
                assert!(names.insert(g.mapper.clone()));
            }
            assert!(names.insert(migration_image_path(id).to_string_lossy().to_string()));
            assert!(names.insert(migration_mapper(id)));
            assert!(names.insert(scratch_image_path(id).to_string_lossy().to_string()));
            assert!(names.insert(scratch_mapper_name(id)));
        }
        assert_eq!(
            generation("x", 1).mapper,
            mapper_name("x"),
            "version 1 keeps its names"
        );
        assert_eq!(generation("x", 1).img, image_path("x"));
    }

    fn keys_from(v1: Vec<u8>, v2: Option<Vec<u8>>) -> crate::boot::VolumeKeys {
        Box::new(move |version| {
            let key = match version {
                1 => Ok(v1.clone()),
                _ => v2
                    .clone()
                    .ok_or_else(|| "this KMS holds no K yet".to_string()),
            };
            Box::pin(async move { key })
        })
    }

    async fn reboot(app_id: &str) {
        let data_dir = crate::boot::manager::DockerComposeManager::get_app_dir(app_id).join("data");
        // Must succeed: a volume still mounted is, rightly, left where it is by the next start.
        unmount_if_mounted(&data_dir)
            .await
            .expect("unmount (a file left open?)");
        for version in [1, 2] {
            let g = generation(app_id, version);
            let _ = close_mapper(&g.mapper).await;
            let _ = detach_all(&g.img).await;
        }
    }

    /// A version-1 volume moves to version 2 at the first start whose KMS gives that key, with
    /// its files as they were, and never goes back. Root, cryptsetup and a data disk, as above:
    ///
    ///   cargo test --lib -- --ignored boot::volume
    #[tokio::test]
    #[ignore]
    async fn a_version_1_volume_moves_to_version_2_and_stays() {
        // The move logs why it falls back rather than failing; show that here.
        let _ = tracing_subscriber::fmt().with_test_writer().try_init();
        let app_id = "fde-move-e2e-test";
        let (k1, k2) = (
            b"version-1 key of the e2e test ...".to_vec(),
            b"version-2 key of the e2e test ...".to_vec(),
        );
        let data_dir = crate::boot::manager::DockerComposeManager::get_app_dir(app_id).join("data");
        reboot(app_id).await;
        for g in [generation(app_id, 1), generation(app_id, 2)] {
            let _ = std::fs::remove_file(&g.img);
        }

        // A KMS without version-2 keys: the volume is made on version 1.
        ensure_encrypted(app_id, &keys_from(k1.clone(), None))
            .await
            .expect("v1 volume");
        assert!(generation(app_id, 1).img.exists() && !generation(app_id, 2).img.exists());
        std::fs::create_dir_all(data_dir.join("sub")).unwrap();
        std::fs::write(data_dir.join("sub/probe.txt"), "moves").unwrap();
        std::os::unix::fs::symlink("sub/probe.txt", data_dir.join("link")).unwrap();
        std::fs::File::create(data_dir.join("sparse"))
            .unwrap()
            .set_len(1 << 30) // 1 GiB of hole
            .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(data_dir.join("sub"), std::fs::Permissions::from_mode(0o750))
            .unwrap();
        reboot(app_id).await;

        // A leftover of an interrupted earlier move is discarded, not mistaken for data.
        std::fs::write(migration_image_path(app_id), b"half a copy").unwrap();

        // The KMS now gives version 2: moved, files and their kind intact, version 1 gone.
        ensure_encrypted(app_id, &keys_from(k1.clone(), Some(k2.clone())))
            .await
            .expect("move");
        assert_eq!(
            mounted_version(app_id, &data_dir.to_string_lossy()).await,
            2,
            "moved, not fallen back"
        );
        assert_eq!(
            std::fs::read_to_string(data_dir.join("sub/probe.txt")).unwrap(),
            "moves"
        );
        assert_eq!(
            std::fs::read_link(data_dir.join("link")).unwrap(),
            PathBuf::from("sub/probe.txt")
        );
        assert_eq!(
            std::fs::metadata(data_dir.join("sub"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o750
        );
        use std::os::unix::fs::MetadataExt;
        let sp = std::fs::metadata(data_dir.join("sparse")).unwrap();
        assert_eq!(sp.len(), 1 << 30);
        assert!(sp.blocks() * 512 < 1 << 20, "the hole stayed a hole");
        assert!(
            !generation(app_id, 1).img.exists(),
            "the version-1 image is deleted"
        );
        assert!(!migration_image_path(app_id).exists());
        assert_eq!(
            mounted_version(app_id, &data_dir.to_string_lossy()).await,
            2
        );
        reboot(app_id).await;

        // On version 2 now: no version-2 key fails the start; the version-1 key opens nothing.
        assert!(ensure_encrypted(app_id, &keys_from(k1.clone(), None))
            .await
            .is_err());
        ensure_encrypted(app_id, &keys_from(k1, Some(k2)))
            .await
            .expect("reopen v2");
        assert_eq!(
            std::fs::read_to_string(data_dir.join("sub/probe.txt")).unwrap(),
            "moves"
        );

        reboot(app_id).await;
        let _ = std::fs::remove_file(generation(app_id, 2).img);
    }

    /// Persistent data is refused anywhere but a mounted data disk: a directory that merely
    /// exists on the root filesystem is not one.
    #[test]
    fn only_a_mounted_filesystem_counts_as_the_data_disk() {
        assert!(is_mount_point(std::path::Path::new("/proc")));
        let plain_dir = std::env::temp_dir().join(format!("tapp-not-a-mount-{}", std::process::id()));
        std::fs::create_dir_all(&plain_dir).unwrap();
        assert!(!is_mount_point(&plain_dir));
        assert!(!is_mount_point(std::path::Path::new("/nonexistent/tapp/disk")));
        let _ = std::fs::remove_dir_all(&plain_dir);
    }

    #[test]
    fn paths_are_per_app_and_stay_inside_the_volume_dir() {
        assert_eq!(
            image_path("my-app_1").to_string_lossy(),
            "/var/lib/tapp/disk/tapp/volumes/my-app_1.img"
        );
        assert_eq!(mapper_name("my-app_1"), "tapp-fde-my-app_1");
        // validate_app_id guarantees [A-Za-z0-9_-]; this is the belt to that
        // suspenders — a traversal-shaped id must not escape the directory.
        assert!(!image_path("my-app_1")
            .to_string_lossy()
            .contains(".."));
    }
}
