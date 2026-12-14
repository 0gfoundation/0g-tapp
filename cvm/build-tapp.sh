#!/bin/bash
# build-tapp.sh <ubuntu-24.04-base.qcow2> <output gcp-tapp.qcow2>
#
# One-command pipeline that turns a stock Ubuntu 24.04 cloud image into the final
# cryptpilot tapp image. Two stages:
#   [A] provision base: tapp-server + service + /etc/tapp/config.toml + libtdx-attest (SGX repo)
#       + docker + systemd-resolved fallback DNS
#   [B] reuse prepare-tapp.sh: install gcp kernel -> fix /boot/vmlinuz symlink -> convert -> sync ESP
#
# Requires network access on the host/appliance (apt + downloads).

set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
export LIBGUESTFS_BACKEND=direct
export DEBIAN_FRONTEND=noninteractive

# ===== Tunables =====
TAPP_SERVER_BIN="${TAPP_SERVER_BIN:-}"                              # path to a local tapp-server binary; empty -> download from URL
TAPP_SERVER_URL="${TAPP_SERVER_URL:-https://github.com/0gfoundation/0g-tapp/releases/download/v0.10.0/tapp-server}"
BUILD_MODE="${BUILD_MODE:-canonical}"  # canonical (default): owner-agnostic image, one refval set for all owners.
                                       # custom: OWNER_ADDRESS baked in, per-owner initrd measurement + refval set.
OWNER_ADDRESS="${OWNER_ADDRESS:-}"     # Required when BUILD_MODE=custom; ignored in canonical mode.
KBS_URLS="${KBS_URLS:-}"             # custom mode only: KBS node URLs for [kbs] node_urls, comma-separated and quoted, e.g. KBS_URLS='"http://host1:9091", "http://host2:9091"'. Leave empty for canonical images (#169)
DNS_FALLBACK="${DNS_FALLBACK:-8.8.8.8 8.8.4.4 1.1.1.1}"
HARDEN="${HARDEN:-1}"                                   # 1=hardened (purge Tier1/2 + mask getty + replace netplan); 0=dev
# Docker version pin. Current docker-ce (28+/29+) breaks Sysbox: Docker 28+ emits the Linux time
# namespace in the OCI spec, which sysbox-runc rejects ("namespace ... does not exist"), and calls
# `sysbox-runc features` (unsupported) on startup. Nestybox officially supports Docker 20.10-27.x.
# Pin to the last 27.x; set DOCKER_VERSION="" to install the (unpinned) repo default instead.
DOCKER_VERSION="${DOCKER_VERSION:-5:27.5.1-1~ubuntu.24.04~noble}"
# Disk layout. The data disk (LABEL=tapp-data) is mounted at /var/lib/tapp/disk and holds only what
# must persist: each app's volume (encrypted, KMS key) or plain directory -- the apps' declared data,
# nothing else.
# /data is the RUNTIME VOLUME (tapp-runtime-volume, below): a file on the data disk, encrypted with a
# key made at random on every boot and re-created on every boot. Container storage lives there --
# too big for the RAM rootfs (rw_overlay="ram"), and on a disk in the clear images, containers, their
# env and logs would be readable, image layers could be altered before the next start, and a previous
# boot's containers would come back by themselves -- as do tapp-server's logs and anything an app
# writes to an absolute /data/... path. All of it is secret, cannot be altered from outside, and does not outlive the boot.
# Independent of Sysbox.
DATA_ROOT="${DATA_ROOT:-/data/docker}"                 # docker data-root (metadata/volumes/buildkit)
CONTAINERD_ROOT="${CONTAINERD_ROOT:-/data/containerd}" # containerd root (image layers + snapshots)
# Sysbox (issue #21): hostile-multi-tenant container isolation (sysbox-runc). Opt-in; default OFF.
# When ON: installs sysbox-ce and registers sysbox-runc as a dockerd runtime (storage pinning above
# happens regardless). Requires Docker <=27.x (see DOCKER_VERSION).
ENABLE_SYSBOX="${ENABLE_SYSBOX:-0}"
SYSBOX_VERSION="${SYSBOX_VERSION:-0.7.0}"
# The project's own GitHub release asset: downloads.nestybox.com no longer serves the 0.7.0 deb
# (404 since 2026-12), which failed every image build silently inside virt-customize. Pinned by
# sha256, so a changed or substituted file stops the build instead of landing in the image.
SYSBOX_DEB_URL="${SYSBOX_DEB_URL:-https://github.com/nestybox/sysbox/releases/download/v${SYSBOX_VERSION}/sysbox-ce_${SYSBOX_VERSION}.linux_amd64.deb}"
SYSBOX_DEB_SHA256="${SYSBOX_DEB_SHA256:-eeff273671467b8fa351ab3d40709759462dc03d9f7b50a1b207b37982ce40a9}"
# Two independent build dimensions (each image = one of each):
#   CLOUD       gcp | ali  — **publish target only** (Stage C: publish-gcp-image.sh vs
#               publish-ali-image.sh). It no longer changes a single byte of the image: one HWE
#               generic kernel serves every platform, and the dev variant's key injection is now
#               DEV_SSH_PUBKEY instead of a per-cloud agent. So one build can be published to
#               either cloud, or to neither and booted on bare metal.
#   BOOT_FORMAT grub | uki — boot format (stage B convert). Defaults to grub for any cloud;
#               set uki explicitly. Determines --uki + UKI prereqs + the reference-value shape (grub 5 / uki 1).
# Both exported so prepare-*.sh (stage B) inherits them.
# Orthogonal to both, and DEV ONLY: DEV_SSH_PUBKEY bakes an SSH public key so a HARDENED
# image can be logged into with no cloud component at all (see the dev-access block below).
export CLOUD="${CLOUD:-gcp}"
export BOOT_FORMAT="${BOOT_FORMAT:-grub}"
# GPU confidential computing (opt-in). Same base image and same pipeline as a CPU-only build --
# stage B just installs the NVIDIA open driver + container toolkit on top and turns CC mode on.
# It must happen there rather than in stage A, because the driver compiles against the kernel
# this image boots and stage A still has the base one. Exported so prepare-tapp.sh sees it.
export ENABLE_GPU="${ENABLE_GPU:-0}"
export NVIDIA_DRIVER_BRANCH="${NVIDIA_DRIVER_BRANCH:-580}"   # open module; 575 does not build against 6.17 (see prepare-tapp.sh [1a/4])
# passed through to prepare-tapp.sh (used by convert)
export CONFIG_DIR="${CONFIG_DIR:-$HERE/config_dir}"
export FDE_PACKAGE="${FDE_PACKAGE:-$HERE/cryptpilot-fde-guest_0.8.0_amd64.deb}"   # 0.8.0 in-image runtime (cryptpilot-fde split into -host/-guest at 0.8.0)
export ROOTFS_MODE="${ROOTFS_MODE:---rootfs-no-encryption}"
export PURGE_KERNEL="${PURGE_KERNEL:-}"   # NOTE: convert needs at least one *-generic kernel left in the image; do not purge them all
export INSTALL_KERNEL=1
# Stage C (opt-in): if set, publish $OUT to GCP as this image name after the build (raw -> tar.gz ->
# gsutil -> gcloud images create). Empty = build only. Needs gcloud/gsutil auth; see publish-gcp-image.sh
# (GCS_BUCKET / GCP_PROJECT / GUEST_OS_FEATURES are passed through to it).
PUBLISH_AS="${PUBLISH_AS:-}"
# ====================

IN="${1:?usage: $0 <ubuntu-24.04-base.qcow2> <output.qcow2>}"
OUT="${2:?usage: $0 <ubuntu-24.04-base.qcow2> <output.qcow2>}"
[ -f "$IN" ] || { echo "input image not found: $IN" >&2; exit 1; }
if [ "$BUILD_MODE" = "custom" ]; then
  [ -n "$OWNER_ADDRESS" ] || { echo "BUILD_MODE=custom requires OWNER_ADDRESS" >&2; exit 1; }
  echo "Build mode: custom (baking OWNER_ADDRESS=$OWNER_ADDRESS into image)" >&2
else
  BUILD_MODE=canonical
  OWNER_ADDRESS=""   # canonical mode never bakes an owner, even if accidentally set
  echo "Build mode: canonical (owner-agnostic, claim at runtime via ClaimConfig RPC)" >&2
fi
# KBS_URLS belongs empty in canonical mode: one image serves every network, so the claimer
# supplies it via ClaimConfig --kbs-urls (#169). Required in custom mode so the baked config is complete.
# Normalize "empty-looking" values: a literal [] (someone meaning "none") would otherwise be
# interpolated into node_urls = [$KBS_URLS] as the nested array [[]] — broken TOML semantics.
[ "$KBS_URLS" = "[]" ] && KBS_URLS=""
if [ "$BUILD_MODE" = "custom" ] && [ -z "$KBS_URLS" ]; then
  echo "BUILD_MODE=custom requires KBS_URLS, e.g. KBS_URLS='\"http://host1:9091\"' $0 ..." >&2
  exit 1
fi
[ -n "$KBS_URLS" ] && echo "KBS: baking node_urls into config.toml" >&2 || echo "KBS: not baked (supply at runtime via ClaimConfig --kbs-urls)" >&2
[ -f "$HERE/prepare-tapp.sh" ] || { echo "missing prepare-tapp.sh (must be in the same directory as this script)" >&2; exit 1; }
[ -d "$CONFIG_DIR" ] || { echo "CONFIG_DIR not found: $CONFIG_DIR" >&2; exit 1; }
[ -f "$FDE_PACKAGE" ] || { echo "FDE_PACKAGE not found: $FDE_PACKAGE" >&2; exit 1; }

TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT

# ---- obtain tapp-server ----
if [ -n "$TAPP_SERVER_BIN" ]; then
  [ -f "$TAPP_SERVER_BIN" ] || { echo "TAPP_SERVER_BIN does not exist: $TAPP_SERVER_BIN" >&2; exit 1; }
  cp "$TAPP_SERVER_BIN" "$TMPD/tapp-server"
else
  echo "==> downloading tapp-server: $TAPP_SERVER_URL"
  wget -q -O "$TMPD/tapp-server" "$TAPP_SERVER_URL" || { echo "download failed; use TAPP_SERVER_BIN=<local path> instead" >&2; exit 1; }
fi
echo "⚠️  NOTE: RTMR extend works only if tapp-server is built on guest-components 8d71a3b4 (see doc §8)."
echo "    An older GitHub-release tapp-server (5683fa5) will still report 'Cannot extend runtime measurement'."

# ---- generate temporary service / config / dns files ----
cat > "$TMPD/tapp-server.service" <<'EOF'
[Unit]
Description=TAPP gRPC Server - Trusted Application
After=network.target
Wants=network.target
# App volumes live on the data disk, and file logs on the runtime volume (/data) — not
# the RAM rootfs, which they would grow unbounded (issue #23). Fail loud without either.
RequiresMountsFor=/var/lib/tapp/disk
Requires=tapp-runtime-volume.service
After=tapp-runtime-volume.service data.mount

[Service]
Type=simple
User=root
Group=root
# Create /run/tapp (0755, cleaned on stop) so tapp-server can bind its unix_socket_path
# (/run/tapp/tapp.sock, see config.toml [server]) — app containers bind-mount this dir/socket.
RuntimeDirectory=tapp
RuntimeDirectoryMode=0755
# Preserve /run/tapp across process restarts: the claimed_owner file must
# survive `systemctl restart` (process restart) but be cleared on VM reboot
# (tmpfs lifetime = same as RTMR lifetime). Without this, systemd removes
# /run/tapp on every stop, wiping the claim and allowing re-claim on restart.
RuntimeDirectoryPreserve=yes
ExecStart=/usr/local/bin/tapp-server
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal

Environment=PATH=/usr/local/bin:/usr/bin:/bin
# Environment=LD_LIBRARY_PATH=/usr/local/lib

NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

# NOTE: remote management encryption is served by tapp-server itself (>=0.8.0):
# a TLS listener on :50052 with a per-boot in-memory self-signed cert
# (config [server] tls_bind_address). No proxy is baked into the image.

# legacy baked owner: only emit the line when OWNER_ADDRESS was provided
OWNER_LINE=""
[ -n "$OWNER_ADDRESS" ] && OWNER_LINE="owner_address = \"$OWNER_ADDRESS\""

cat > "$TMPD/config.toml" <<EOF
[logging]
level = "info"
format = "pretty"
# On the runtime volume (/data): encrypted, disk-sized, and gone after a reboot like all
# else that is not an app's declared data. NOT the RAM rootfs (rw_overlay="ram"), which
# file logs would grow unbounded (issue #23). tapp-server keeps at most
# \`max_log_files\` daily files (default 7).
file_path = "/data/log/tapp/"

[server]
# Explicit: tapp-server ≥0.7.1 defaults to loopback. A node must stay reachable
# on TCP — teeUrl points here, and evidence fetching (scan, verify-app) and the
# remote claim/bring-up flow all depend on it. The port stays plaintext; key
# material is socket-only, and remote encryption is a reverse proxy's job.
bind_address = "0.0.0.0:50051"
# Serve the gRPC service on this Unix domain socket in addition to TCP.
# App containers bind-mount this file and set their tapp socket path to it.
unix_socket_path = "/run/tapp/tapp.sock"

[server.permission]
enabled = true
# owner: unset ⇒ boots UNCLAIMED; first valid \`tapp-cli claim-owner\` signer
# becomes the owner (measured claim_owner runtime event). A baked owner
# (legacy) re-introduces per-owner reference values.
$OWNER_LINE

[kbs]
node_urls = [$KBS_URLS]
EOF

printf '[Resolve]\nFallbackDNS=%s\n' "$DNS_FALLBACK" > "$TMPD/99-fallback-dns.conf"

# ---- base provisioning script run inside the guest ----
# preamble: interpolate host-side tunables into the guest script (unquoted heredoc)
cat > "$TMPD/provision-base.sh" <<EOF
#!/bin/bash
set -e
export DEBIAN_FRONTEND=noninteractive
DOCKER_VERSION="$DOCKER_VERSION"
DATA_ROOT="$DATA_ROOT"
CONTAINERD_ROOT="$CONTAINERD_ROOT"
EOF
# main body (quoted heredoc: no host-side interpolation; uses the vars set above)
cat >> "$TMPD/provision-base.sh" <<'EOF'
apt-get update
apt-get install -y curl gnupg ca-certificates
install -d -m0755 /etc/apt/keyrings
# Intel SGX repo (libtdx-attest, a runtime dependency of tapp-server)
curl -fsSL https://download.01.org/intel-sgx/sgx_repo/ubuntu/intel-sgx-deb.key \
  | gpg --batch --no-tty --dearmor -o /etc/apt/keyrings/intel-sgx.gpg
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/intel-sgx.gpg] https://download.01.org/intel-sgx/sgx_repo/ubuntu noble main" \
  > /etc/apt/sources.list.d/intel-sgx.list
# Docker official repo
curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
  | gpg --batch --no-tty --dearmor -o /etc/apt/keyrings/docker.gpg
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu noble stable" \
  > /etc/apt/sources.list.d/docker.list
apt-get update
# Pin Docker to a Sysbox-compatible release (see DOCKER_VERSION note in the caller). Empty
# DOCKER_VERSION -> install the unpinned repo default.
if [ -n "${DOCKER_VERSION:-}" ]; then
  DOCKER_PKGS="docker-ce=$DOCKER_VERSION docker-ce-cli=$DOCKER_VERSION containerd.io docker-buildx-plugin docker-compose-plugin"
else
  DOCKER_PKGS="docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin"
fi
apt-get install -y libtdx-attest $DOCKER_PKGS
# This image's disk layout needs tapp-server >= 0.10.0: an older one keeps app volumes under
# /data/tapp, which here is the runtime volume -- every app would start empty after each reboot,
# and an upgraded node's real volumes (now under /var/lib/tapp/disk) would be ignored. Checked
# here, in the guest, where the binary is meant to run (the build host's libc may be older), once
# its libtdx_attest is installed.
tapp_server_version="$(/usr/local/bin/tapp-server --version 2>/dev/null | awk '{print $2}')"
if [ -z "$tapp_server_version" ] || [ "$(printf '%s\n' 0.10.0 "$tapp_server_version" | sort -V | head -1)" != 0.10.0 ]; then
  echo "ERROR: tapp-server ${tapp_server_version:-<unknown version>} is too old for this image: its disk layout needs >= 0.10.0" >&2
  exit 1
fi
echo "tapp-server $tapp_server_version"
mkdir -p /var/log/tapp
systemctl enable docker tapp-server

# br_netfilter: container bridge networking with iptables -- and Docker 28's icc=false bridges (used
# by the 0g-sandbox runner) -- hard-require /proc/sys/net/bridge/bridge-nf-call-iptables, which only
# exists once br_netfilter is loaded. This minimal image does not autoload it, so a fresh CVM would
# crash the runner ("bridge-nf-call-iptables: no such file"). Persist it so every boot has it.
echo br_netfilter > /etc/modules-load.d/br_netfilter.conf

# ---- NO unattended package changes / service restarts (issue #71) -- UNCONDITIONAL ----
# A measured image must only change when an operator changes it. Ubuntu's apt-daily-upgrade
# (unattended-upgrades) breaks that twice over:
#   1) needrestart, invoked after the upgrade, restarts every service linked against an updated
#      library -- tapp-server included. tapp derives the app signer in memory, so a restart
#      silently rotates it: on-chain nodes/services of every app on this node go stale with
#      nobody having touched the machine (this is exactly what happened on wei-tapp 2026-07-28).
#   2) secondary (variant-dependent): where /boot or the ESP is writable at runtime, an
#      auto-upgraded kernel/initrd/grub also changes RTMR + kernel_cmdline, invalidating the
#      image's attestation reference values. With rw_overlay="ram" (config_dir/fde.toml) such
#      writes evaporate on reboot -- (1) is the one that actually bites, and it bites at once.
# Applied to BOTH variants, here rather than in the HARDEN=1 purge list: purging the package is
# not enough on its own (the apt-daily* units ship with `apt` itself), and it was the dev
# (HARDEN=0) image -- which purged nothing -- that actually bit us.
dpkg -s unattended-upgrades >/dev/null 2>&1 && apt-get purge -y unattended-upgrades || true
# a) kill the timers/services (mask, not disable: mask survives a package reinstall re-enabling them)
systemctl mask apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service
# b) belt-and-braces for anything invoking apt.systemd.daily directly (the periodic knobs it reads)
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'APTCONF'
// tapp: a measured image is never upgraded unattended (issue #71) -- see build-tapp.sh
APT::Periodic::Update-Package-Lists "0";
APT::Periodic::Download-Upgradeable-Packages "0";
APT::Periodic::Unattended-Upgrade "0";
APT::Periodic::AutocleanInterval "0";
APTCONF
# c) needrestart: list only, NEVER restart services on its own. This is the piece that restarted
#    tapp-server (glibc upgrade -> `systemctl restart ... tapp-server.service containerd.service
#    sysbox.service ...`); it applies to manual `apt install/upgrade` too, so an operator patching
#    a library can no longer rotate the signer by accident -- they must restart deliberately.
#    Filename MUST sort LAST: needrestart.conf ends with `foreach my $fn (sort <conf.d/*.conf>)`,
#    so the last file read wins. A `00-` prefix would be silently overridden by any later drop-in.
mkdir -p /etc/needrestart/conf.d
cat > /etc/needrestart/conf.d/99-tapp-no-auto-restart.conf <<'NRCONF'
# tapp: restart services only when an operator says so (issue #71).
# 'l' = list outdated services, restart nothing. Do NOT set 'a' (automatic).
$nrconf{restart} = 'l';
$nrconf{kernelhints} = 0;
NRCONF
# d) fail the BUILD (not the fleet) if any of the above did not take effect. Same four assertions
#    as cvm/ci/check-no-auto-update.sh, but here the failure lands next to the command that caused
#    it; the CI script re-checks them on the FINAL image (catches later apt runs pulling u-u back
#    in as a Recommends, which this in-line check cannot see).
for u in apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service; do
  [ "$(readlink -f "/etc/systemd/system/$u" 2>/dev/null)" = /dev/null ] \
    || { echo "ERROR: $u is not masked -- auto-update would still run (issue #71)"; exit 1; }
done
dpkg -s unattended-upgrades >/dev/null 2>&1 \
  && { echo "ERROR: unattended-upgrades still installed"; exit 1; } || true
grep -q 'Unattended-Upgrade "0"' /etc/apt/apt.conf.d/20auto-upgrades \
  || { echo "ERROR: 20auto-upgrades not written"; exit 1; }
# effective value = LAST assignment across needrestart.conf + conf.d (sorted); must be 'l'
[ "$(cat /etc/needrestart/needrestart.conf /etc/needrestart/conf.d/*.conf 2>/dev/null \
     | grep -oE "^\\\$nrconf\{restart\} *= *'.'" | tail -1)" = "\$nrconf{restart} = 'l'" ] \
  || { echo "ERROR: effective needrestart restart mode is not 'l' -- services would auto-restart"; exit 1; }
echo "auto-update: apt-daily* masked, unattended-upgrades purged, needrestart=list-only"

# ---- container storage on the runtime volume -- UNCONDITIONAL ----
# Two distinct stores, both on the runtime volume (see DATA_ROOT above):
#   - docker's data-root : metadata, volumes, buildkit                              -> $DATA_ROOT
#   - containerd's root  : image layers + snapshots (docker-ce defaults to the      -> $CONTAINERD_ROOT
#                          containerd image store, so layers live here, NOT data-root)
# docker + containerd require the runtime volume and FAIL LOUD without it -- never writing to the
# RAM root, nor to the data disk in the clear.
mkdir -p /data /var/lib/tapp/disk /etc/docker /etc/containerd
printf '%s\n' '{' "  \"data-root\": \"$DATA_ROOT\"" '}' > /etc/docker/daemon.json
containerd config default > /etc/containerd/config.toml
sed -i "s|^root = .*|root = \"$CONTAINERD_ROOT\"|" /etc/containerd/config.toml
mkdir -p /etc/systemd/system/docker.service.d /etc/systemd/system/containerd.service.d
for unit in docker containerd; do
  # After data.mount too: the volume is mounted by the unit's script, and at shutdown that ordering
  # is what stops docker before /data goes away.
  printf '%s\n' '[Unit]' 'Requires=tapp-runtime-volume.service' 'After=tapp-runtime-volume.service data.mount' \
    > "/etc/systemd/system/$unit.service.d/10-runtime-volume.conf"
done
# fstab: the data disk at /var/lib/tapp/disk (NOT /data, which is the runtime volume). nofail so a
# missing/blank data disk NEVER blocks boot (a non-nofail mount failure drops the whole system into
# emergency mode -> no network/SSH). With nofail only tapp-server, docker and containerd fail loud
# (they require it). x-systemd.requires pulls the provisioner first. device-timeout must comfortably
# exceed the provisioner's first-boot mkfs time: on a blank disk the by-label device only appears AFTER
# tapp-data-provision formats it, and the .device wait (which starts early in boot) must not expire
# before then, or the mount fails on first boot. 60s >> the few seconds mkfs needs; it only ever
# delays boot in the (misconfigured) no-data-disk case, where nofail then lets boot proceed anyway.
# Replaced, not skipped when present: a line from an older layout would mount the disk at /data.
sed -i '/LABEL=tapp-data/d' /etc/fstab
printf '%s\n' 'LABEL=tapp-data /var/lib/tapp/disk ext4 defaults,nofail,x-systemd.device-timeout=60s,x-systemd.requires=tapp-data-provision.service 0 2' >> /etc/fstab

# Auto-provision the data disk on first boot with NO SSH. Find the single non-boot whole disk and:
#   - blank (no filesystem signature)      -> mkfs.ext4 -L tapp-data     (fresh node)
#   - already ext4 (e.g. a migrated disk)  -> e2label tapp-data          (adopt, NEVER reformat)
# SAFE: only real disks (sd*/nvme*/vd*), never the boot disk, never a partitioned disk, never an
# ephemeral cloud scratch disk; with zero or more-than-one candidates it refuses to guess; an
# existing fs is adopted (labelled), never wiped.
# So attaching ANY single data disk -- brand-new or an old one carrying data -- just works, no SSH,
# no manual mkfs/label. A disk already labelled tapp-data short-circuits at the top. Idempotent.
cat > /usr/local/sbin/tapp-data-provision.sh <<'PROVSH'
#!/bin/bash
set -u
# A node that ends up without its data disk does not start tapp-server, and on a hardened image there is
# no shell to read the journal with -- the failure is invisible, and looks like the node is simply
# broken. So anything that leaves the data disk unprovisioned is said on the console too, where the cloud's
# serial log (or a bare-metal screen) shows it, together with the one command that fixes it.
say() {
  echo "tapp-data-provision: $*" >&2
  { echo "tapp-data-provision: $*" > /dev/console; } 2>/dev/null || true
}
udevadm settle 2>/dev/null || true
# already have a tapp-data fs (labelled on an earlier boot, or operator-provided)? done.
blkid -L tapp-data >/dev/null 2>&1 && exit 0
# the boot disk carries the ESP (UEFI label) -- never touch it
esp="$(blkid -L UEFI 2>/dev/null)" || true
bootdisk=""
[ -n "${esp:-}" ] && bootdisk="$(lsblk -no pkname "$esp" 2>/dev/null | head -1)"
# Cloud scratch ("local SSD") is ephemeral -- wiped on stop/start -- so it must never become the data disk.
# This is not a corner case: GCP attaches local SSDs unconditionally to every GPU machine type
# (a3-highgpu-1g gets two, and they cannot be declined), which leaves the "exactly one candidate"
# rule permanently unsatisfiable on a GPU host -- measured on a3-highgpu-1g, where the candidate
# set was (local-ssd, local-ssd, data-pd) and provisioning refused, so the data disk never mounted
# and tapp-server never started.
#
# GCP's own /dev/disk/by-id/google-local-nvme-ssd-N aliases are NOT available to us: those udev
# rules ship in google-guest-configs, which this image deliberately does not install. The alias
# check below is kept for images that do have them; what actually discriminates here is the NVMe
# model string, which GCP sets to "nvme_card-pd" for a persistent disk and "nvme_card<N>"
# (nvme_card0, nvme_card1, ...) for each local SSD -- so match the prefix, not a fixed string.
is_scratch() {
  local n="$1" l model
  for l in /dev/disk/by-id/*; do
    [ -e "$l" ] || continue
    case "${l##*/}" in *local-nvme-ssd*|*local-ssd*|*ephemeral*) ;; *) continue ;; esac
    [ "$(readlink -f "$l" 2>/dev/null)" = "/dev/$n" ] && return 0
  done
  model="$(tr -d ' ' < "/sys/block/$n/device/model" 2>/dev/null)"
  case "$model" in
    nvme_card-pd) return 1 ;;      # persistent disk -- a legitimate data disk candidate
    nvme_card*)   return 0 ;;      # nvme_card0, nvme_card1, ... -- local SSD
  esac
  return 1
}
# collect candidate non-boot whole disks (no partitions)
cands=()
while read -r name type; do
  [ "$type" = disk ] || continue
  case "$name" in sd*|nvme*|vd*) ;; *) continue ;; esac                            # real disks only (skip zram/loop/dm/sr)
  [ "$name" = "$bootdisk" ] && continue                                            # never the boot disk
  [ -n "$(lsblk -rno NAME "/dev/$name" 2>/dev/null | tail -n +2)" ] && continue    # skip partitioned disks
  is_scratch "$name" && continue                                                   # never ephemeral scratch
  cands+=("/dev/$name")
done < <(lsblk -dno NAME,TYPE 2>/dev/null)
if [ "${#cands[@]}" -eq 0 ]; then
  say "no candidate data disk found; it stays unmounted, so tapp-server will NOT start."
  say "remedy: attach a data disk, or pre-label one with: mkfs.ext4 -L tapp-data <device>"
  exit 0
elif [ "${#cands[@]}" -gt 1 ]; then
  say "multiple candidate disks (${cands[*]}); refusing to guess which one is the data disk."
  say "it stays unmounted, so tapp-server will NOT start."
  say "remedy: pre-label the intended disk and reboot: mkfs.ext4 -L tapp-data <device>"
  exit 0
fi
dev="${cands[0]}"
fstype="$(blkid -p -s TYPE -o value "$dev" 2>/dev/null || true)"
if [ -z "$fstype" ]; then
  mkfs.ext4 -q -F -L tapp-data "$dev"
  echo "tapp-data-provision: formatted blank $dev as LABEL=tapp-data"
elif [ "$fstype" = ext4 ]; then
  e2label "$dev" tapp-data                                                         # adopt existing data, no reformat
  echo "tapp-data-provision: adopted existing ext4 $dev -> LABEL=tapp-data (data preserved)"
else
  say "$dev has unexpected fs '$fstype'; not touching it. The data disk stays unmounted, so tapp-server"
  say "will NOT start. remedy: pre-label an ext4 disk with: mkfs.ext4 -L tapp-data <device>"
  exit 0
fi
PROVSH
chmod 0755 /usr/local/sbin/tapp-data-provision.sh
cat > /etc/systemd/system/tapp-data-provision.service <<'PROVUNIT'
[Unit]
Description=Auto-provision the data disk (format a blank one, or adopt an existing one, as tapp-data)
After=systemd-udev-settle.service
Wants=systemd-udev-settle.service
Before=var-lib-tapp-disk.mount

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/tapp-data-provision.sh
PROVUNIT

# Auto-grow the data disk's filesystem to fill the disk on boot. A hardened image has no SSH and no cloud-init/growpart,
# so an oversized persistent disk would otherwise strip nothing back -- the extra space is wasted
# forever. This oneshot resizes its ext4 online to consume the whole device (idempotent;
# no-op once full), so operators can attach an arbitrarily large data disk and it is fully used.
# NOTE: the BOOT disk is NOT grown -- the rootfs is verity + RAM overlay, so extra boot-disk space
# is unusable by design; size the boot disk ~= the image and put capacity on the data disk.
cat > /usr/local/sbin/tapp-data-grow.sh <<'GROWSH'
#!/bin/bash
# grow the ext4 fs of the data disk to fill its backing device (online resize; idempotent)
set -u
dev="$(findmnt -no SOURCE /var/lib/tapp/disk 2>/dev/null)" || exit 0
[ -n "$dev" ] || exit 0
dev="$(readlink -f "$dev")"
# if the data disk is a partition (not a whole disk), grow the partition first -- best-effort,
# needs growpart (cloud-guest-utils), which the hardened image does not ship; whole-disk ext4
# (the documented deploy: mkfs.ext4 -L tapp-data on the raw disk) needs no growpart.
base=""; partnum=""
[[ "$dev" =~ ^(/dev/nvme[0-9]+n[0-9]+)p([0-9]+)$ ]] && { base="${BASH_REMATCH[1]}"; partnum="${BASH_REMATCH[2]}"; }
[[ "$dev" =~ ^(/dev/[sv]d[a-z]+)([0-9]+)$ ]]        && { base="${BASH_REMATCH[1]}"; partnum="${BASH_REMATCH[2]}"; }
if [ -n "$base" ]; then
  if command -v growpart >/dev/null 2>&1; then growpart "$base" "$partnum" || true; partprobe "$base" 2>/dev/null || true
  else echo "tapp-data-grow: $dev is a partition but growpart is unavailable; only the filesystem will be resized" >&2; fi
fi
resize2fs "$dev" || true
GROWSH
chmod 0755 /usr/local/sbin/tapp-data-grow.sh
cat > /etc/systemd/system/tapp-data-grow.service <<'GROWUNIT'
[Unit]
Description=Grow the data disk's filesystem to fill the disk (no-SSH auto-expand)
After=var-lib-tapp-disk.mount
Requires=var-lib-tapp-disk.mount
Before=docker.service containerd.service
ConditionPathIsMountPoint=/var/lib/tapp/disk

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/tapp-data-grow.sh

[Install]
WantedBy=multi-user.target
GROWUNIT
systemctl enable tapp-data-grow.service || true

# The RUNTIME VOLUME, mounted at /data: where docker, containerd (and sysbox) keep their state, and
# where an app's absolute /data/... paths land. A sparse file on the data disk, encrypted with a key
# read from the kernel RNG at boot and held only in the kernel (TEE memory), re-created on every
# boot. It acts only when /var/lib/tapp/disk is the tapp-data disk and /data is not already a mount
# (otherwise docker stays down), and touches nothing on the disk but its own file -- and, once, the
# container storage older images left there in the clear (docker/, containerd/, sysbox/), which it
# removes. Run again within a boot, it keeps the volume (docker is using it) -- though a restart of
# the unit also restarts docker and tapp-server, which require it. Discards reach the disk, so
# deleted images free its space.
cat > /usr/local/sbin/tapp-runtime-volume.sh <<'RTVSH'
#!/bin/bash
# Create this boot's runtime volume and mount it at /data (see build-tapp.sh).
set -euo pipefail
DISK=/var/lib/tapp/disk
IMG=$DISK/tapp/runtime.img
NAME=tapp-runtime
MNT=/data
say() {
  echo "tapp-runtime-volume: $*" >&2
  { echo "tapp-runtime-volume: $*" > /dev/console; } 2>/dev/null || true
}
# Docker and tapp-server require this unit, and a hardened node has no shell to read the journal
# with: whatever stops it is said on the console (the cloud's serial log) as well.
trap 'say "failed at line $LINENO: $BASH_COMMAND -- docker and tapp-server will NOT start"' ERR
# Already created in this boot (the unit was restarted): docker is using it, keep it.
if [ -e "/dev/mapper/$NAME" ]; then
  mountpoint -q "$MNT" || mount -o discard,noinit_itable "/dev/mapper/$NAME" "$MNT"
  exit 0
fi
# Only ever on the tapp data disk. Anything else mounted there is left alone, and docker
# stays down rather than putting its state somewhere unintended.
disk_dev="$(findmnt -no SOURCE "$DISK" 2>/dev/null || true)"
want_dev="$(blkid -L tapp-data 2>/dev/null || true)"
if [ -z "$disk_dev" ] || [ -z "$want_dev" ] || [ "$(readlink -f "$disk_dev")" != "$(readlink -f "$want_dev")" ]; then
  say "$DISK is not the tapp-data disk; no runtime volume, so docker will NOT start."
  exit 1
fi
# Never mount over something already there -- above all an older layout's data disk at /data.
if mountpoint -q "$MNT"; then
  say "$MNT is already a mount point; not covering it, so docker will NOT start."
  exit 1
fi
# Container storage from images older than the runtime volume: docker's, containerd's and
# sysbox's state in the clear on this disk (old containers' env -- the values of their .env --
# images, logs). Nothing uses it any more, and on a node without a shell nobody else can remove it.
# Only these three paths, never crossing into another filesystem.
for old in "$DISK/docker" "$DISK/containerd" "$DISK/sysbox"; do
  if [ -d "$old" ]; then
    rm -rf --one-file-system "$old" && echo "tapp-runtime-volume: removed $old (pre-runtime-volume container storage)" \
      || say "could not fully remove $old; continuing"
  fi
done
mkdir -p "$DISK/tapp" "$MNT"
# The previous boot's volume cannot be read any more -- its key died with that boot -- so it is
# dropped, with any loop device a failed attempt earlier in this boot left attached to it.
for d in $(losetup -n -O NAME -j "$IMG" 2>/dev/null); do losetup -d "$d" || true; done
rm -f "$IMG"
# Sparse and nominally the whole data disk, the same rule as the app volumes: the only real
# limit is the disk. With discards passed down, what docker deletes is given back to the disk.
truncate -s "$(( $(stat -f -c %b "$DISK") * $(stat -f -c %S "$DISK") ))" "$IMG"
loop="$(losetup --find --show "$IMG")"
# Plain dm-crypt (AES-256-XTS) keyed with 64 bytes from the kernel RNG, which exist only in the
# kernel, in TEE memory: no header and nothing stored, so nothing outlives this boot.
cryptsetup open --type plain --cipher aes-xts-plain64 --key-size 512 \
  --key-file /dev/urandom --allow-discards "$loop" "$NAME"
# No journal: after a crash the node reboots, and a reboot re-creates the volume anyway. And no
# zeroing of the inode tables (noinit_itable): through dm-crypt those zeros would become ~1/64 of
# the disk in real, encrypted blocks at every boot, only to protect an fsck this volume never gets.
mkfs.ext4 -q -O ^has_journal -E nodiscard,lazy_itable_init=1 "/dev/mapper/$NAME"
mount -o discard,noinit_itable "/dev/mapper/$NAME" "$MNT"
mkdir -p "$MNT/docker" "$MNT/containerd" "$MNT/sysbox"
echo "tapp-runtime-volume: $MNT ready on $loop (per-boot key)"
RTVSH
chmod 0755 /usr/local/sbin/tapp-runtime-volume.sh
cat > /etc/systemd/system/tapp-runtime-volume.service <<'RTVUNIT'
[Unit]
Description=Per-boot encrypted runtime volume at /data
RequiresMountsFor=/var/lib/tapp/disk
After=tapp-data-grow.service
Before=containerd.service docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/tapp-runtime-volume.sh

[Install]
WantedBy=multi-user.target
RTVUNIT
systemctl enable tapp-runtime-volume.service || true
EOF

# ===== Hardening (appended when HARDEN=1): remove software that can bypass tapp and mutate the environment (Tier1+Tier2, audit in doc §11) =====
if [ "${HARDEN:-1}" = 1 ]; then
  echo "==> [harden] HARDEN=1: purge Tier1/2 + mask console getty + replace netplan with a MAC-agnostic one"
  # NOTE: unattended-upgrades is purged UNCONDITIONALLY in the block above (issue #71) --
  # it is deliberately no longer listed here, dev images must not keep auto-upgrades either.
  cat >> "$TMPD/provision-base.sh" <<'EOF'
PURGE_PKGS="openssh-server \
  google-guest-agent google-compute-engine google-compute-engine-oslogin google-osconfig-agent \
  cloud-init cloud-initramfs-copymods cloud-initramfs-dyn-netconf \
  snapd open-vm-tools google-cloud-ops-agent pollinate \
  landscape-common ubuntu-pro-client ubuntu-advantage-tools"
to_purge=""
for p in $PURGE_PKGS; do dpkg -s "$p" >/dev/null 2>&1 && to_purge="$to_purge $p" || true; done
[ -n "$to_purge" ] && { echo "purging: $to_purge"; apt-get purge -y $to_purge || true; }
apt-get autoremove --purge -y || true
rm -rf /snap /var/snap /var/lib/snapd
# disable console login (GCP serial ttyS0 + local tty1)
systemctl mask serial-getty@ttyS0.service getty@tty1.service || true
# after removing cloud-init the original MAC-matched netplan breaks -> replace with a MAC-agnostic DHCP config (otherwise a new instance has no network)
rm -f /etc/netplan/50-cloud-init.yaml /etc/netplan/90-default.yaml
cat > /etc/netplan/01-dhcp.yaml <<'NETEOF'
network:
  version: 2
  ethernets:
    alleth:
      match:
        name: "e*"
      dhcp4: true
      dhcp6: false
NETEOF
chmod 600 /etc/netplan/01-dhcp.yaml
EOF
else
  # HARDEN=0 dev variant. It used to restore whichever key-injection agent the target cloud
  # uses -- google-guest-agent reading metadata.google.internal on GCP, cloud-init pinned to
  # `datasource_list: [ AliYun ]` reading 100.100.100.200 on Alibaba Cloud -- which is what
  # forced a dev image to pick a cloud, and left bare metal with no usable dev image at all
  # (a self-launched TD is handed no metadata service to ask).
  #
  # DEV_SSH_PUBKEY replaces both: the key is baked at build time, so one dev image serves GCP,
  # Alibaba Cloud and bare metal, and the image no longer varies by cloud. See the dev-access
  # block below. Nothing cloud-specific is installed here any more.
  #
  # That is NOT the same as having no way in. Only HARDEN=1 purges cloud-init; the dev variant
  # keeps it, and dropping the AliYun datasource pin left it unpinned rather than absent -- so on
  # a cloud, ds-identify still detects the platform (GCE detection is DMI-based and needs no
  # google-guest-agent) and can inject the project's SSH key from instance metadata on first boot.
  # A keyless dev image is therefore still reachable on GCP or Alibaba Cloud by whatever keys the
  # project hands out. What it has no way into is BARE METAL, where no metadata service exists --
  # which is the gap DEV_SSH_PUBKEY closes, and the serial console is the only other route there.
  echo "==> [harden] HARDEN=0: no cloud key-injection agent installed; cloud-init is still present (see comment)"
fi

# ===== Dev SSH access, cloud-independent (opt-in via DEV_SSH_PUBKEY) =====
# Additive and opt-in: with DEV_SSH_PUBKEY unset this block does nothing and the image is
# byte-identical to before. When set, it gives a HARDENED image a way in WITHOUT any cloud
# component: the key is baked at build time instead of fetched from a metadata service at
# boot, so ONE image works on GCP, Alibaba Cloud and bare metal alike (the first two each
# have their own metadata service, the third has none at all -- which is why the HARDEN=0
# dev variants, which rely on that injection, cannot be used on bare metal).
#
# Consequence worth knowing: the cloud's own convenience paths stay dead, because they are
# the injection this removes -- `gcloud compute ssh` and GCP's browser SSH both push an
# ephemeral key to metadata for google-guest-agent to install, and that agent is purged
# (verified: "Permission denied (publickey)"). The baked key is then the only way in, and
# reading the serial console the only fallback.
#
# In exchange, WHO CAN GET IN becomes part of the measurement rather than something the
# cloud decides at boot: the key lands in the verity-sealed rootfs, whose root hash is in
# the initrd, which is in the UKI -- so an image built with a key has a different
# measurement.uki than the same image without one, and a verifier can tell them apart.
#
# DEV ONLY. This is a deliberate back door; an image built with it must never be published
# as a production image (the differing reference values make that mistake detectable, not
# impossible). Runs after the harden block, so it reinstalls the sshd HARDEN=1 purged.
DEV_SSH_UPLOAD=()   # extra virt-customize args for stage A; empty unless a key was supplied
if [ -n "${DEV_SSH_PUBKEY:-}" ]; then
  echo "==> [dev-access] DEV_SSH_PUBKEY set: reinstall sshd + bake authorized_keys (no cloud-init, no guest agent)"
  # The key is the only arbitrary user-supplied string in this build, so it is written host-side
  # and UPLOADED as a file -- never interpolated into provision-base.sh, which runs as root inside
  # the guest. An unquoted heredoc here would let an apostrophe in a legitimate key comment
  # (ssh-keygen -C "o'brien@laptop") break the generated script, and a crafted value run commands
  # as root at build time. The heredoc below is therefore quoted, and carries no user bytes.
  printf '%s\n' "$DEV_SSH_PUBKEY" > "$TMPD/dev_authorized_keys"
  DEV_SSH_UPLOAD=(
    --mkdir /root/.ssh
    --chmod 0700:/root/.ssh
    --upload "$TMPD/dev_authorized_keys":/root/.ssh/authorized_keys
    --chmod 0600:/root/.ssh/authorized_keys
  )
  cat >> "$TMPD/provision-base.sh" <<'EOF'
export DEBIAN_FRONTEND=noninteractive
apt-get install -y openssh-server
systemctl enable ssh
systemctl unmask serial-getty@ttyS0.service getty@tty1.service || true
EOF
fi

# ===== Sysbox (issue #21, Phase 1: container isolation; opt-in) =====
if [ "$ENABLE_SYSBOX" = 1 ]; then
  echo "==> [sysbox] ENABLE_SYSBOX=1: install sysbox-ce $SYSBOX_VERSION, register sysbox-runc runtime"
  # NOTE: heredoc is unquoted so $SYSBOX_DEB_URL is interpolated here (host side).
  cat >> "$TMPD/provision-base.sh" <<EOF
# --- Sysbox: hostile-multi-tenant container isolation (sysbox-runc, userns remap) ---
# Only the runtime registration is gated behind ENABLE_SYSBOX; the runtime volume above is
# unconditional. Requires Docker <=27.x (pinned above) -- sysbox-runc rejects the Linux time
# namespace that Docker 28+/29+ emits in the OCI spec.
export DEBIAN_FRONTEND=noninteractive
# fuse3 (not fuse/fuse2): sysbox-fs 0.7.0 uses libfuse3 and needs fusermount3 to mount its
# per-container FUSE fs, else container launch fails with "fusermount3: not found / FuseServer InitWait".
apt-get install -y jq rsync fuse3 || true
wget -nv -O /tmp/sysbox-ce.deb "$SYSBOX_DEB_URL"
echo "$SYSBOX_DEB_SHA256  /tmp/sysbox-ce.deb" | sha256sum -c -
dpkg -i /tmp/sysbox-ce.deb || apt-get -f install -y
rm -f /tmp/sysbox-ce.deb
systemctl enable sysbox.service || true
# Keep sysbox's data store on the runtime volume, next to docker's: it holds per-container state AND
# inner-container images (docker-in-sysbox), which would otherwise pile onto the RAM "/". Relocate
# sysbox-mgr --data-root via a drop-in that preserves the vendor ExecStart args, and make it
# require the runtime volume too.
sbx_unit="\$(ls /lib/systemd/system/sysbox-mgr.service /usr/lib/systemd/system/sysbox-mgr.service 2>/dev/null | head -1)"
if [ -n "\$sbx_unit" ]; then
  mkdir -p /etc/systemd/system/sysbox-mgr.service.d
  sbx_exec="\$(sed -n 's/^ExecStart=//p' "\$sbx_unit" | head -1)"
  printf '%s\n' '[Unit]' 'Requires=tapp-runtime-volume.service' 'After=tapp-runtime-volume.service data.mount' \
    '[Service]' 'ExecStart=' "ExecStart=\$sbx_exec --data-root /data/sysbox" \
    > /etc/systemd/system/sysbox-mgr.service.d/10-data-root.conf
fi
# Merge the sysbox-runc runtime into the existing daemon.json (which already pins data-root),
# preserving it. Written AFTER the sysbox deb so it wins over the deb's own daemon.json edits.
tmp_dj="\$(mktemp)"
jq '.runtimes."sysbox-runc" = {"path": "/usr/bin/sysbox-runc"}' /etc/docker/daemon.json > "\$tmp_dj" && mv "\$tmp_dj" /etc/docker/daemon.json
EOF
fi
chmod +x "$TMPD/provision-base.sh"

# ---- stage A: provision base directly on the input image (no copy, $IN is modified) ----
echo "==> [A] provisioning base on $IN (app/docker/SGX/config/DNS)"
virt-customize -a "$IN" \
  --upload "$TMPD/tapp-server":/usr/local/bin/tapp-server \
  --chmod 0755:/usr/local/bin/tapp-server \
  --upload "$TMPD/tapp-server.service":/etc/systemd/system/tapp-server.service \
  --mkdir /etc/tapp \
  --upload "$TMPD/config.toml":/etc/tapp/config.toml \
  --mkdir /etc/systemd/resolved.conf.d \
  --upload "$TMPD/99-fallback-dns.conf":/etc/systemd/resolved.conf.d/99-fallback-dns.conf \
  ${DEV_SSH_UPLOAD[@]+"${DEV_SSH_UPLOAD[@]}"} \
  --run "$TMPD/provision-base.sh"

# ---- stage B: kernel + convert + ESP (IN_PLACE operates on the input, reusing the validated script) ----
echo "==> [B] prepare-tapp.sh (IN_PLACE): install gcp kernel -> fix A -> convert -> fix B"
IN_PLACE=1 "$HERE/prepare-tapp.sh" "$IN" "$OUT"

echo ""
echo "[done] final image: $OUT"
echo "(note: $IN was modified in place; re-download the original base image if you need it again)"

# ---- stage C (opt-in): publish $OUT as image $PUBLISH_AS on the target cloud ----
if [ -n "$PUBLISH_AS" ]; then
  case "$CLOUD" in
    gcp) PUBLISHER="$HERE/publish-gcp-image.sh" ;;
    ali) PUBLISHER="$HERE/publish-ali-image.sh" ;;
    *)   echo "unknown CLOUD=$CLOUD (expected gcp|ali)" >&2; exit 1 ;;
  esac
  [ -x "$PUBLISHER" ] || { echo "PUBLISH_AS set but $(basename "$PUBLISHER") not found/executable in $HERE" >&2; exit 1; }
  echo "==> [C] $(basename "$PUBLISHER"): $OUT -> $CLOUD image '$PUBLISH_AS'"
  "$PUBLISHER" "$OUT" "$PUBLISH_AS"
fi
