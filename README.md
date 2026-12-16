# 0G Tapp

0G Tapp is a Trusted Application Platform that provides secure application deployment and execution within Trusted Execution Environments (TEE). It enables confidential computing with runtime measurement and attestation capabilities.

## Features

- **TEE-based Execution**: Run applications in secure enclaves (TDX, SEV, SGX)
- **Runtime Measurement**: Cryptographic measurement of application deployments
- **Remote Attestation**: Generate and verify attestation evidence
- **Docker Compose Integration**: Deploy containerized applications easily
- **gRPC API**: Comprehensive API for application lifecycle management
- **Signature-based Authentication**: EVM-compatible signature verification for access control
- **On-chain Registration**: Register apps and TEE nodes on TappRegistry smart contract
- **KMS Integration**: Fetch hardware-independent app secrets from a KMS cluster (decrypted locally within the TEE)
- **Attested TLS**: Hand an app a TLS certificate whose public key is committed to by the attestation evidence, so a client can tie the connection it made to the TEE it verified
- **Encrypted app data volumes**: Every app's persistent data lives in its own LUKS volume, keyed per-app by the KMS — encrypted at rest, isolated between apps, and portable across hosts and reboots
- **Confidential GPUs**: An opt-in build stage (`ENABLE_GPU=1`) adds the NVIDIA open driver and turns on GPU confidential-computing mode, and the resulting evidence carries a per-GPU attestation report bound to the same quote as the CPU's — see [`cvm/GPU.md`](cvm/GPU.md)

## Getting Started

### Prerequisites

- Alibaba Cloud account (for confidential computing instances)
- Docker and Docker Compose
- grpcurl (for testing)
- Rust toolchain (for building from source)

### Creating a Confidential Computing Instance

To run 0G Tapp, you need to create an Alibaba Cloud ECS instance with confidential computing support.
The same image also boots on GCP and on bare metal: see [`cvm/README.md`](cvm/README.md) and [`cvm/BARE_METAL.md`](cvm/BARE_METAL.md).

> **GCP (Intel TDX) variant**: To build a hardened, measured, attestable confidential image for Google Cloud from a stock Ubuntu 24.04 cloud image, see [`cvm/`](cvm/) — one-command build (`build-tapp.sh`), full SOP and root-cause notes in [`cvm/cryptpilot-gcp-boot-fix.md`](cvm/cryptpilot-gcp-boot-fix.md), and a security-hardening audit (removes SSH / cloud-init / google-guest-agent / metadata startup-scripts and other backdoor vectors).
>
> Because that audit removes the agent the cloud injects keys through, `gcloud compute ssh` and GCP's browser SSH do **not** work on a hardened image. For a dev image, build with `DEV_SSH_PUBKEY` to bake your own key instead (works on GCP, Alibaba Cloud and bare metal alike, and shows up in the measurement) — see [`cvm/README.md`](cvm/README.md#dev-ssh-access-cloud-independent).

#### Step 1: Import the Confidential Image

1. Navigate to [Alibaba Cloud Custom Image Import](https://www.alibabacloud.com/help/en/ecs/user-guide/import-a-custom-image#a79650c1bdp04)

2. Import the confidential image with the following parameters:
   - **Image File URL**: `https://confidential-disk.oss-cn-beijing.aliyuncs.com/0g-tapp-confidential-gpu.qcow2`
   - **Operating System Type**: Linux
   - **Operating System Version**: Aliyun
   - **Architecture**: 64-bit Operating System
   - **Boot Mode**: UEFI
   - **Image Format**: QCOW2

#### Step 2: Configure NVMe Driver Support

After the image import completes:
1. Go to the image details page
2. Change **NVMe Driver** setting to **Supported**

#### Step 3: Create ECS Instance

Create a new ECS instance with the following specifications:
- **Region**: China (Beijing) - Zone L
- **Instance Type**: `ecs.gn8v-tee.4xlarge`
- **Image**: Select the imported confidential image

Attach a data disk as well: it holds what must persist — the app volumes, and nothing else —
and `tapp-server` does not start without it (the root filesystem is a RAM overlay, so writing
there would be lost on reboot). The node mounts it at `/var/lib/tapp/disk` and provisions a single
blank attached disk by itself. `/data` is not that disk: it is the node's runtime volume, encrypted
with a key made at every boot and empty after every reboot, where the container storage lives.

Ephemeral cloud scratch disks are excluded, so a GPU machine type — where the cloud attaches
local SSDs that cannot be declined — still provisions its one attached data disk by itself.

On a host with **more than one** spare disk, which is normal on bare metal, the node cannot tell
which one is meant to be the data disk and refuses to guess rather than risk formatting the wrong disk.
**Label the intended disk before attaching it**, on any machine with a shell:

```bash
mkfs.ext4 -L tapp-data <device>
```

The label is the whole contract: a disk carrying it is used directly, on that boot and every
later one, with no guessing. A disk that already holds an ext4 filesystem is adopted by
relabelling, never reformatted, so this is safe to run against a disk holding data. If several
disks should act as one, combine them first (LVM or RAID) and label the resulting volume.

When the node has to guess and cannot, it says so on the console — naming the disks it found and
the command above — so the cloud's serial log shows why a node is idle.

Once the instance is created and running, 0G Tapp service will start automatically.

### Deploying Applications on 0G Tapp

#### Starting an Application

Use the provided example script to deploy an application. It speaks plaintext gRPC, so run it
on the node itself; from another machine use `tapp-cli -s https://<node>:50052 --tls-pin 0x<node pin> start-app …`
(see [Register during start](#register-during-start-recommended)).

```bash
examples/start_app.sh --host HOST --port PORT --app-id APP_ID --compose-file FILE [OPTIONS]

# Example with owner credentials
export TAPP_OWNER_PRIVATE_KEY="0x..."
examples/start_app.sh --host localhost --port 50051 --app-id my-nginx-app --compose-file docker-compose.yml --use-owner

# Example with custom private key
examples/start_app.sh --host localhost --port 50051 --app-id my-app --compose-file docker-compose.yml --private-key 0xabcd1234...
```

**Options:**
- `--host HOST`: gRPC server host (default: localhost)
- `--port PORT`: gRPC server port (default: 50051)
- `--app-id APP_ID`: Application ID (default: test-broker-app)
- `--private-key KEY`: Private key for signing (required unless using presets)
- `--compose-file FILE`: Docker compose file (required in practice: its default, examples/docker-compose.yml, is not shipped)
- `--use-owner`: Use pre-configured owner credentials (requires TAPP_OWNER_PRIVATE_KEY env var)
- `--use-whitelist`: Use pre-configured whitelist user credentials (requires TAPP_WHITELIST_PRIVATE_KEY env var)

**What happens:**
1. The script submits a StartApp request with Docker Compose configuration
2. Files referenced in volume mounts (e.g., `./config.yml:/app/config.yml`) are automatically uploaded. Paths that escape the compose directory (e.g., `../shared/config.yml`) are rejected with a clear error — copy such files into the compose directory and use a `./` path.
3. Returns a task ID for tracking deployment progress
4. The application deployment is cryptographically measured and extended to TEE runtime measurements

#### Where app data lives (encrypted volumes)

Each app gets its **own encrypted volume**: a LUKS2 image on the persistent data
disk, opened with a passphrase the KMS cluster derives per app (under the `fde`
material namespace) and mounted at the app's `data/` directory before its
containers start. The key is stored nowhere — any node registered on-chain for
the app re-derives the same key on demand, which is what lets data survive
reboots (a reboot wipes the kernel's key and locks the volume) and move between
hosts (copy the image file; the destination node derives the same key).

With a KMS cluster that has version-2 keys (tapp-server ≥0.12.0;
[docs/KMS.md](docs/KMS.md#version-2-keys)), the volume is keyed by the app's version-2 key,
which a quantum computer cannot recompute from the KMS's public key: a new volume is made that
way, and an existing one is **moved at the app's next start** — its files copied into a fresh
volume under the new key (a new LUKS volume key as well), the old image deleted. The copy needs
free space on the data disk for what the volume holds; without it, or without a version-2 key,
the volume stays on version 1 with a warning and a later start tries again. Once on version 2
it never goes back. The image is `<app_id>.v2.img` (version 1: `<app_id>.img`). Do not run a
tapp-server older than 0.12.0 on a node whose volumes have moved: it does not know the version-2
image, makes a new, empty `<app_id>.img` and starts the app on that. 0.12.0 then finds two volumes
and starts the app on neither until someone deletes the one not to keep. A copy of the
old image someone kept still opens with the old key: version 2 protects what is written from
then on.

Encryption is what keeps the host from **reading** the data or **forging** it. It does not make
the volume tamper-evident, and it does not prove the volume is the **latest** state — a disk
from last month decrypts today with the same key and passes every check. An app for which
corrupted or stale data would be harmful has to handle that itself;
[`docs/DATA_AT_REST.md`](docs/DATA_AT_REST.md) sets out exactly which guarantees hold, why the
missing ones are hard, and what to do about them.

What the compose file writes decides what protects it:

| compose writes to | where it lives | encrypted | survives reboot |
|---|---|---|---|
| named volume (plainly declared) | auto-redirected into the encrypted volume | ✅ | ✅ |
| `./data/...` bind mount | encrypted volume, explicit path | ✅ | ✅ |
| other `./...` relative paths | RAM rootfs — fine for configs, wrong for state | – (never on disk) | ❌ |
| absolute `/data/...` paths | the runtime volume (warned) | ✅ per-boot key | ❌ emptied at every boot |
| anonymous volumes, `external:` / custom-driver volumes, the container's own filesystem | docker's storage on the runtime volume (warned) | ✅ per-boot key | ❌ |

The first row is the important one: the standard compose idiom
(`pgdata:/var/lib/postgresql/data` plus a top-level `volumes: pgdata:`) is
encrypted **with no changes** — the server generates a
`docker-compose.override.yml` redirecting the volume into the encrypted mount.
The user's compose runs verbatim and its measured hash is untouched. Uploading
your own override file disables the redirect (loudly).

`start-app` returns any lint findings (data placed where the volume cannot
protect it, `docker.sock` mounts, `privileged`) and the CLI prints them; the
app still starts. One kind of mount is **refused** outright: a writable bind
mount reaching tapp-server's own state in `/run/tapp` — the directory itself,
anything above it (`/run`, `/`, `/var/run`), or a file in it other than the
socket. That is where the claimed owner, the trust anchors and the apps started this
boot live, read back on a process restart. Mount
`/run/tapp/tapp.sock` alone, or the directory read-only. On a KMS-configured node the start **fails** when the volume
key cannot be fetched — an app never silently runs on a plaintext directory.
The usual cause is ordering: the node must be registered on-chain for the app
first, which `start-app --register-onchain` handles.

`stop-app` stops containers and unmounts the volume, but leaves its mapping open (the key
lives in TEE-protected kernel memory; a closed volume would protect nothing an open one
doesn't), and removes the app's directory. The next start mounts it again. Anything put in
`data/` while the app is stopped lands on the RAM rootfs, not in the volume, and is hidden by
the next mount: to bring existing data in, copy it while the app runs, through a container
that mounts `data/`.

##### Choosing a different data mode (`x-tapp.data`, ≥0.8.0)

The encrypted volume is the default, not the only shape. An app declares its
`data/` mode at the top level of its compose (`x-` keys are ignored by docker,
and the declaration is part of the compose content — hashed, registered
on-chain and measured like everything else):

```yaml
x-tapp:
  data: plain   # encrypted (default) | plain | ram | scratch
services: ...
```

| mode | lives on | who can read it | after a reboot |
|---|---|---|---|
| `encrypted` (default) | data disk, LUKS, KMS key | TEE only | **still there** |
| `plain` | data disk, plaintext | whoever holds the disk | still there |
| `ram` | RAM rootfs | TEE only | gone |
| `scratch` | data disk, LUKS, per-boot key | TEE only | gone (its key comes from the tapp-server process's root; the open volume outlives a restart of the process, and after a reboot it is wiped and recreated) |

`plain` is for data that protects itself — the KMS's own TEE-sealed share is
the canonical case (and what breaks the KMS↔FDE bootstrap circle: a KMS node
cannot fetch its volume key from a cluster that hasn't formed yet). `scratch`
is disk-sized secret cache: too big for RAM, no need to outlive the boot.
Switching modes does **not** migrate data — the old volume or directory stays
where it was, and the app starts on an empty one; move data by hand. A typo'd
mode is refused at `start-app`, never silently mapped.

#### Stopping an Application

Stop and remove a deployed application (on the node, like `start_app.sh`; remotely, `tapp-cli … stop-app`):

```bash
examples/stop_app.sh --host HOST --port PORT --app-id APP_ID [OPTIONS]

# Example with owner credentials
export TAPP_OWNER_PRIVATE_KEY="0x..."
examples/stop_app.sh --host localhost --port 50051 --app-id my-nginx-app --use-owner

# Example with custom private key
examples/stop_app.sh --host localhost --port 50051 --app-id my-app --private-key 0xabcd1234...
```

**Options:**
- `--host HOST`: gRPC server host (default: localhost)
- `--port PORT`: gRPC server port (default: 50051)
- `--app-id APP_ID`: Application ID to stop (required)
- `--private-key KEY`: Private key for signing (required unless using presets)
- `--use-owner`: Use pre-configured owner credentials
- `--use-whitelist`: Use pre-configured whitelist user credentials

## Security

### Security Model: Malicious Deployer Protection

0G Tapp implements a **"Malicious Deployer" security model**, which provides the strongest security guarantees in the TEE application platform space. Under this model:

- **Even the deployer cannot compromise the application**
- **Deployers can only interact with the TDX instance through restricted gRPC interfaces** - they cannot arbitrarily access the TDX instance
- Applications run in isolated TEE environments with cryptographic integrity
- Runtime measurements ensure that deployed code matches what was intended
- Private keys are bound to specific application measurements and cannot be extracted
- TEE hardware protections prevent unauthorized access to application memory and secrets

This means that once an application is deployed and measured:
1. The deployer cannot access application secrets or private keys
2. The deployer cannot modify the running application without detection
3. All application state and data remain confidential within the TEE
4. Remote attestation allows third parties to verify application integrity

This security model is ideal for scenarios requiring maximum trust minimization, such as:
- Trustless automated executor account
- Multi-party computation platforms
- Decentralized oracle networks
- Privacy-preserving data processing
- Trustless application execution

### Trusted Execution Environment

All applications run within TEE boundaries and are cryptographically measured. The runtime measurements are extended to the TEE event log for remote attestation.

Attestation evidence returned by `GetEvidence` commits the application's TEE-derived identity into the TDX `report_data` field. `report_data` is `sha512` of a small JSON object — `runtime_data` — that travels as a third field of the evidence alongside `quote` and `cc_eventlog`:

```json
{"app_id":"my-app", "identities":[{"role":"app_signer", "…":"…"}],
 "key_commitments":[{"commitment":"0x…", "material":"70726f7669646572", "scheme":"poseidon-bn254-4-v1"}],
 "nonce": "0x…", "signer": "0x…", "tls_public_key": "0x…"}
```

(Spaced out here for reading; the bytes themselves have no whitespace.)

| field | meaning |
|---|---|
| `app_id` | The exact app namespace covered by this runtime data (empty for the common node identity). |
| `identities` | tapp-server ≥0.11.1: typed `node_signer`, `app_signer`, and `tls` public keys, their algorithm, encoding, derivation and source. KMS identities reference a commitment. See [APP_IDENTITY.md](docs/APP_IDENTITY.md). |
| `key_commitments` | Algorithm-neutral `poseidon-bn254-4-v1` commitments to fetched KMS secrets (`poseidon-bn254-4-v2` for a version-2 key, ≥0.12.0 — see [Key versions](#key-versions-post-quantum)), scoped to appId and decoded material, one per material and scheme. Each must occur in this app's replayed event log. No signing curve or address is inferred from a generic secret. |
| `kms_keys` | Legacy address/public-key declarations. Read for compatibility; new generic KMS calls do not create these entries. |
| `nonce` | Caller-supplied challenge, echoed back. A quote is self-authenticating but undated, so without a challenge a cached quote is indistinguishable from a fresh one. Pass `get-evidence --nonce <hex>` (≤64 bytes, must be random). |
| `signer` | The Ethereum address derived inside the enclave — the identity `TappRegistry` records. Verifiers match it against the registered `signerAddress` to prove a signed message and the on-chain identity come from the same app on this TEE. |
| `tls_exporter` | tapp-server ≥0.12.0: the TLS 1.3 exporter (label `EXPERIMENTAL-0g-tapp-evidence`, 32 bytes) of the connection the evidence was requested on — over the node's TLS listener, or through app-tls from an app's own endpoint. A caller that finds its own exporter here, for the app it asked about, knows the TEE is the other end of *its* connection. See [Connection-bound evidence](#connection-bound-evidence). |
| `tls_public_key` | sha256 of the app's TLS SubjectPublicKeyInfo, when it has one. This is what lets a client tie the certificate it was handed during a TLS handshake to a TEE running this app. |

`GetEvidence` with an `app_id` answers for an app that was started this boot (running, or stopped since) and for one that is **being started**. The last is for the KMS's attested admission: before it releases an encrypted app's volume key, the KMS has the verifier check this node's evidence for the app, and the start is waiting for that key. Such evidence proves the app's signer is held in this TEE, not that the app runs — there is no `start_app` event for it yet, and reconciliation (verify-app, the scan) reads that event. A second `start-app` of an app that is being started is refused.

`app_id`, `identities`, and `key_commitments` are explicit, including empty values. Optional legacy fields, nonce, TLS hash and connection exporter are omitted when unused. Two consequences for verifiers:

- **A quote alone no longer names its signer** — the structure must accompany it. Nothing in the system passes a bare quote.
- **Hash the bytes exactly as transmitted.** Never re-serialise them to check the hash.

`sha512` is not arbitrary — `report_data` is 64 bytes and `sha512` fills it exactly. To have CoCo-AS check the binding itself, hand it the object as `structured_runtime_data` with `sha512` named (its default is sha384, and `raw_runtime_data` it compares unhashed). The AS re-serialises a structured object as canonical JSON (sorted keys, no whitespace) before hashing, and tapp-server writes the fields in that order, so the hash matches.

Evidence from servers before v0.4.0 has no `runtime_data` field and a `report_data` whose first 20 bytes are the signer, zero-padded. Both readings are supported (`tapp-common/src/report_data.rs`, `tapp-common/src/verify.rs`); a missing field is reported as such rather than as a signer mismatch.

### Connection-bound evidence

`tls_public_key` proves the TEE holds a key. It does not prove the TEE is the other end of a
given connection: anyone with a copy of that key completes the handshake too, and can pass the
caller's challenge to the genuine node and hand its fresh evidence back. A pin (`--tls-pin`)
cannot tell the two apart.

From tapp-server 0.12.0 the TLS listener (:50052) is TLS 1.3 only, and `GetEvidence` over it
writes the connection's exporter into `runtime_data.tls_exporter`. Both ends of a TLS 1.3
connection derive the same exporter from that connection's handshake and nobody else can, a
holder of the private key included, since the key only signs the handshake. A relay has two
connections, so the node's evidence names the relay's connection and not the caller's. Verify
evidence fetched over a connection, and send on that same connection:

```bash
export TAPP_AS_ENDPOINT=https://tappscan.0g.ai:50004 TAPP_AS_PUBKEY=0x<AS pin, docs/TAPPSCAN.md>
tapp-cli -s https://<node>:50052 --tls-pin 0x<node pin> --attest-connection -k 0x<owner-key> start-app …
```

`--attest-connection` (tapp-cli ≥0.12.0) needs `--tls-pin`, the node's pin (its evidence's
`tls_public_key`): anyone can run a genuine tapp node, and the pin says which one is meant. It
fetches the node's evidence over the connection the command then uses, checks the quote with
the AS (which must be pinned, or on this machine) and the boot chain against the published reference values, checks
that the evidence names this connection (the exporter) and attests the key it was made with, and
refuses to send anything otherwise. Not with `--insecure`. The AS can be your own, on this
machine (`TAPP_AS_ENDPOINT=127.0.0.1:50004`, no pin needed) — or elsewhere, reached through an
SSH tunnel to this machine: unpinned and remote it is refused, your own included, since what is
sent rides on its verdict. The connection does not re-dial: if
it breaks, the command fails rather than continue over a connection nothing attested. Every
connection a command opens is attested (`start-app` opens several), and all must reach the same
node. `verify-app` in direct mode against an `https://` server reports the same check as
`connection : ✓`.

That covers what the node serves on its TLS listener. An app's own TLS is another connection,
one tapp-server never sees, so for that put **app-tls** in front of the app
([`docs/APP_TLS.md`](docs/APP_TLS.md), "Bound to the connection"). It terminates TLS 1.3 with
the app's attested key, answers `/.well-known/tapp-evidence?nonce=…` with the app's evidence
naming that very connection (it asks tapp-server for it over the Unix socket, the only place a
caller may name a connection, and only for an app), and forwards everything else to the app.
Check an app through it with

```bash
tapp-cli verify-app --app-id <app> --rpc-url <rpc> --contract 0x<registry> \
  --endpoint https://<host>:<port> --as-pubkey 0x<AS pin, docs/TAPPSCAN.md>
```

which also reconciles whatever answers with the app's on-chain registration (signer, compose,
volumes, images): its clients reach a registered node of that app, not merely some genuine tapp
node. It says `ATTESTED` only with the AS pinned or on this machine (an SSH tunnel to it counts),
since that is what you would send on. Two limits: a process on the same node that can
open the tapp socket can forge the binding for any app (the socket already hands out every
app's key), and none of this helps if quotes themselves can be forged.

### App TLS certificates

`GetAppTlsCert` hands an application the two files a TLS server wants — `key_pem` and `cert_pem` (P-256) — plus a `csr_pem` for reissuing elsewhere and `public_key_sha256`. The certificate is self-signed unless `ca_url` is configured.

`GetAppCsr` returns a signing request for a domain of your choosing, so a public CA can certify the same key. It is **public** — a signing request carries a public key, a name and a proof of possession, all of which the resulting certificate publishes anyway — so it needs neither the socket nor a key, and the app need not exist yet. The two certificates are not alternatives: one key can carry both, and then a browser checking the CA's name and a verifier checking the attested key both pass on the same endpoint.

`app-tls serve` presents such a certificate for the app's own domain names itself, beside the self-signed one, and replaces it without a restart: it orders and renews it by ACME (TLS-ALPN-01 on its own port, `APP_TLS_ACME`), or takes one the owner installs with `tapp-cli set-app-cert` (`SetAppCert`, owner-signed and measured; `get-app-cert` shows it, or with `--from` the chain an endpoint presents). A `kms` app's ACME account is derived by the KMS, so a CAA record can name it. See [`docs/APP_TLS.md`](docs/APP_TLS.md), "The app's own domain names".

**To actually serve HTTPS from an app, see [`docs/APP_TLS.md`](docs/APP_TLS.md)** — a copyable compose file that works with an unmodified `nginx` or `envoy`. A sidecar (the `tls-init` sidecar) fetches the certificate into a shared volume and exits, so the application reads two ordinary PEM files and never speaks gRPC.

What makes it trustworthy is the binding, not the issuer: `public_key_sha256` is the value `report_data` commits to, so a client compares the key it was offered during the handshake against attested evidence. A self-signed certificate is not weaker for a client that performs that check — the issuer matters only to clients that will not, such as browsers driving off a system trust store. That is the one thing a CA adds.

`[server].tls_key_source` decides where the private key comes from, and the two options trade the same property in opposite directions:

| | derived from | survives a restart | what evidence then says |
|---|---|---|---|
| `local` (default) | this CVM's own signer, which never leaves it | **no** — the signer is regenerated every boot | "the endpoint I am talking to is *this TEE instance*" — the strongest statement available |
| `kms` | `(app_id, "tls")` at the KMS cluster | yes, and identical on every node of the app | "some TEE of this app" |

Certificate pinning, Certificate Transparency monitoring and ACME renewal all need a key that outlives a restart, so they need `kms`. `local` involves nothing external — no KMS, no on-chain registration — so it works from first boot, which is why it is the default; stability is what you opt into once something needs it. Set it in `config.toml` or at claim time with `claim-config --tls-key-source local|kms`.

### Discovering another app through Scan

Applications can call **`ResolveAppIdentity`** (server ≥0.11.1) on the local
`/run/tapp/tapp.sock` with a `chain_id`, TappRegistry `registry_address`, and
`app_id`. Tapp queries Scan using the live URL and TLS pin established at claim
or by `UpdateTrustAnchors`; apps do not maintain a second copy of those anchors.
The lookup works without KMS configuration and returns verified registered node
signers, app TLS SPKI SHA256 pins, and explicit observation/expiry times.

The interface trusts the configured Scan's verification policy. Its node signer
is not a stable KMS service signer, and its `tee_url` is a management endpoint,
not the business URL to connect to with the app TLS pin. See
[`docs/APP_IDENTITY.md`](docs/APP_IDENTITY.md) for the request, response, upstream
requirements, and service-discovery boundary.

### Measurement Design Philosophy

0G Tapp implements a carefully designed measurement strategy that balances security auditability with operational efficiency:

#### What Gets Measured

**✅ Operations that execute within the TEE:**
- **Successful operations**: Application deployments, configuration changes, and lifecycle operations that complete successfully
- **Failed operations**: Operations that were permitted but failed during execution (e.g., Docker deployment failures, resource constraints)

All measurements include:
- Operation type (start_app, stop_app, etc.)
- Application configuration hashes (Docker Compose, mount files, image hash)
- Owner identity (EVM address)
- Execution result (success/failed) and error details
- Timestamp

**❌ What is NOT measured:**

- **Permission check failures**: Operations blocked by authentication or authorization layers
- **Pre-execution validation failures**: Requests rejected before entering the TEE execution context

#### Rationale

The key principle is: **Measure what the TEE cannot judge, but must record for accountability.**

**Why measure successful operations:**
- Creates an immutable audit trail of all applications deployed in the TEE
- Enables remote parties to verify exactly what code is running
- Binds cryptographic identities to specific deployments

**Why measure failed operations:**
- Failed operations represent actual execution attempts that consumed TEE resources
- Repeated failures may indicate attack probing or system misconfiguration
- Provides complete forensic history for security analysis
- Users should be accountable for what they attempted, not just what succeeded

**Why NOT measure permission denials:**
- These are policy enforcement actions that happen before TEE execution
- TAPP can definitively determine authorization - no ambiguity exists
- Recording every rejected request would create noise without security value
- The TEE didn't execute anything, so there's nothing to audit from a runtime perspective

**Example:**
- ❌ User tries to deploy without proper authentication → **Rejected, not measured** (TAPP policy enforcement)
- ✅ User deploys a Docker container that fails to start → **Measured as failure** (TEE executed, outcome uncertain)
- ✅ User deploys a malicious container that runs successfully → **Measured as success** (TEE cannot judge intent, only record what happened)

This design ensures that TEE measurements provide a complete, tamper-proof record of all operations that actually executed within the trusted environment, while avoiding unnecessary overhead from policy enforcement actions.

For more details, see the [Tapp documentation](https://0g-labs.notion.site/0G-Tapp-2bed6515e143809dbf54df5477fd3db4).

## Building from Source

```bash
# Clone repository
git clone https://github.com/0gfoundation/0g-tapp.git
cd 0g-tapp

# Build
cargo build --release

# Run
./target/release/tapp-server --config config.toml
```

## Configuration

Create a `config.toml` file. tapp-server (≥0.12.1) refuses to start if it cannot read or
parse the file, or if the file has no `[server.permission]` section — older versions fell
back to defaults, which meant signature checks off:

```toml
[server]
# Default is loopback (127.0.0.1:50051) — this port is plaintext. Remote
# management goes through the TLS listener below instead. Setting 0.0.0.0 here
# exposes remote *plaintext*: start-app payloads (compose, env, mounted files)
# become readable on the network path.
bind_address = "127.0.0.1:50051"

# The same gRPC service behind TLS. The key derives from the node's COMMON
# signer (per boot), and `get-evidence` with no app_id returns node evidence
# whose runtime_data.tls_public_key is this key's SPKI sha256 — so a client can
# bootstrap a pin from attested evidence over any channel:
#   tapp-cli -s https://<host>:50052 --insecure get-evidence   # verify quote,
#   tapp-cli -s https://<host>:50052 --tls-pin 0x<tls_public_key> …
# `--insecure` alone encrypts but defeats passive observers only. TLS 1.3 only
# (tapp-server >= 0.12.0), and evidence fetched over it names the connection:
# see "Connection-bound evidence" (`--attest-connection`). "" disables.
tls_bind_address = "0.0.0.0:50052"

# Recommended. Listened on IN ADDITION to bind_address, and the only transport that
# serves key material (GetAppSecretKey / GetSecretResource / GetAppTlsCert).
unix_socket_path = "/run/tapp/tapp.sock"

# Who may open it. 0600 admitted only root, which forced every app that fetches key
# material to run its container as root and give up real hardening for nothing — the
# socket's protection was never the file mode, since anything it is mounted into can
# read every app's keys. A container now keeps a non-root user and adds this group:
#   user: appuser
#   group_add: ["0"]
unix_socket_mode = "0660"
# unix_socket_gid = 1000      # a dedicated group instead of root

# Where app TLS private keys come from: "local" (default, bound to this instance,
# changes every boot) or "kms" (stable across restarts and shared by every node of
# the app, needs [kbs] and the app registered on chain). See "App TLS certificates" above.
tls_key_source = "local"

# Optional CA for app TLS certificates. Unset, GetAppTlsCert self-signs — which is
# enough for any client that checks the public key against the attestation.
# ca_url = "http://ca:8080"

[server.permission]
# Required (≥0.12.1). `enabled = false` turns signature checks off — development
# only. The socket-only methods stay socket-only either way.
enabled = true
# Owner is OPTIONAL: leave it unset and the tapp boots UNCLAIMED — the first
# valid signer of `tapp-cli claim-config` becomes the owner, recorded as a
# measured claim_config runtime event (keeps the CVM image owner-independent;
# one image = one set of reference values for every owner).
# Setting it here is the legacy baked-in mode and still works:
# owner_address = "0xYourOwnerAddressHere"
#
# Whitelist: use `tapp-cli add-to-whitelist` after claiming (each change is a
# measured runtime event). The old initial_whitelist config was removed.

[boot]
aa_config_path = "config/attestation-agent.toml"   # attestation agent config (default; created if missing)

[logging]
level = "info"
format = "pretty"              # "json" or "pretty"
file_path = "/var/log/tapp/"   # daily-rotated files; CVM images use the runtime volume, /data/log/tapp/ (gone after a reboot)
max_log_files = 7              # rotated daily files to keep; oldest deleted at startup and rotation (default: 7)

# Optional: KMS cluster for hardware-independent app secrets
# The KMS cluster this node draws persistent secrets from (stable TLS keys,
# volume passphrases, app base secrets). Access is authorized by on-chain
# registration alone — see docs/KMS.md for the model, the derivation
# namespaces, and the trust-anchor configuration that goes with this.
[kbs]
node_urls = [
    "https://kms-node-1:9443",
    "https://kms-node-2:9443",
]
# Take the KMS's answers only hybrid-encrypted (secp256k1 + ML-KEM-768), refusing ECIES
# alone; turn on once every node above speaks it (docs/KMS.md, "Post-quantum transport"):
# require_hybrid = false
# How long a start keeps retrying while the KMS cannot yet see a fresh registration
# (default 240000 ms; keep it under the KMS's 300 s timestamp tolerance):
# [kbs.retry]
# onchain_wait_ms = 240000
```

There is no `[chain]` section (an old one is ignored). A node is not tied to one
registry: every on-chain command takes `--rpc-url`/`--contract`, so the same node can
be registered on testnet and mainnet at once.

## Claiming Ownership (runtime owner claim)

CVM images are built **ownerless**: no owner is baked into the image, so a single
image (and a single set of boot-chain reference values) serves every owner. A
freshly booted tapp is UNCLAIMED — every owner-level RPC is rejected until someone
claims it:

```bash
# First contact: the node's own evidence authenticates itself. Verify its quote
# (verify-app, direct mode) and take runtime_data.tls_public_key as the node pin.
tapp-cli -s https://<tapp>:50052 --insecure get-evidence

tapp-cli -s https://<tapp>:50052 --tls-pin 0x<node pin> -k 0x<your-key> claim-config

# Or claim and configure in one call. CVM images bake no KMS cluster (one image
# serves both networks), so a node whose apps use the KMS needs --kbs-urls here
# or via update-trust-anchors later:
tapp-cli -s https://<tapp>:50052 --tls-pin 0x<node pin> -k 0x<your-key> claim-config \
  --kbs-urls "https://kms-1:9443,https://kms-2:9443" \
  --tls-key-source kms \
  --scan-url https://scan.example \
  --scan-pubkey 0x<sha256 of the verifier's TLS key>
```

The values to put in `--kbs-urls` — the deployed KMS cluster endpoints for
mainnet and testnet, and the group public key that verifies you reached the
right one (**both networks use the app_id `0g-kms`, but they are two different
clusters with two different masters**) — are listed in
[`docs/KMS.md`](docs/KMS.md), which also explains why `--scan-url`/`--scan-pubkey`
must accompany a `kms` setup.

### Trust anchors

Which KMS cluster a tapp draws key material from, and which verifier it believes about that
cluster's identity, can be changed after the claim — owner-only, and every change is extended
into the runtime measurement carrying the resulting anchors in full:

```bash
tapp-cli -s https://<tapp>:50052 --tls-pin 0x<node pin> -k 0x<owner-key> update-trust-anchors \
  --kbs-urls "https://kms-1:9443,https://kms-2:9443" \
  --scan-url https://scan.example --scan-pubkey 0x<sha256>
```

Mutable because a verifier serves TLS with a `local` key, re-derived at every one of its boots:
fixing the pin at claim time would mean one verifier restart invalidates every tapp at once and
the fleet has to be re-claimed. Measured because the event log is append-only, so a node that was
ever pointed at a counterfeit verifier cannot hide it — that is what makes runtime mutability
acceptable rather than a regression.

Omitted values are left alone. `--scan-url` must be https and must come with `--scan-pubkey`: a
URL without a pin is an unauthenticated channel carrying a verdict, which is worse than having no
verifier configured, because the answer would be trusted and is rewritable by anyone on the path.

### KMS node identity is verified

Before fetching key material the server pins the verifier against `--scan-pubkey`, asks it which
TLS keys the KMS app's nodes currently attest, and pins the KMS node against that set. The
certificates are self-signed and that is correct: what is checked is the public key the node's
attestation committed to, not an issuer — so this **replaces** certificate-authority validation
rather than adding to it.

The same check with ordinary tools, which is the point of publishing the set in curl's format:

```bash
curl -k --pinnedpubkey "$(curl -sk https://scan.example/api/apps/0g-kms/cert)" \
     https://<kms-node>:9443/peers
```

`-k` and `--pinnedpubkey` go together: `-k` turns off the CA check that a self-signed certificate
can never pass, leaving the pin as the real one. Either alone is useless — `-k` verifies nothing,
and `--pinnedpubkey` on its own stops at the CA error.

**No path degrades to unverified.** The set is cached so the verifier is not a hard dependency of
every fetch, but with no cache and no answer the server refuses rather than connecting blind:
falling back would let an attacker disable the check by taking the verifier offline. A pin
mismatch triggers one refresh — a node that rebooted has legitimately re-derived its key — and
then rejects.

Configure no verifier and the check does not happen, which is logged loudly at startup. That is
the weaker mode, kept possible because a tapp that has never been told which verifier to believe
cannot invent one.

- **First-come-first-served, exactly once per boot**: the request signer becomes
  the owner; later claims fail with the current owner. The CLI verifies the
  result end-to-end (server must report your address back as the live owner).
- **Measured**: the claim is extended into the runtime measurement as a
  `claim_config` event (same mechanism as `start_app`), so verifiers see WHO owns
  the node in the attestation evidence and can reconcile it with the on-chain
  registration — the owner moved from the golden values into the runtime event log.
- **Restart-safe**: the claimed owner and the claimed config (KMS cluster, TLS key
  source, trust anchors, including later `update-trust-anchors`) are persisted under
  `/run` (tmpfs) — a tapp-server process restart cannot reopen the claim and resumes
  the node as claimed. What it reads back is measured again as a `claim_resumed`
  event, so a state file changed between two processes shows in the evidence:
  verify-app reports a different owner as inconsistent, different trust anchors
  as ✗, and a claimed config the restart found but could not read as ⚠️; a VM reboot
  clears both the state and the RTMRs, so a rebooted node is claimable (and
  re-measured) again. The apps started this boot are kept the same way
  (`/run/tapp/apps.json`), so a restarted process still serves their evidence, stops
  them and checks their owner. They are measured on resume as `apps_resumed`, and
  verify-app fails a node whose resumed state for the app is not the last one this
  boot measured for it, or the one before (which a process stopped between measuring
  a change and recording it leaves).
- **Hijack window**: practically closed — don't expose :50051 or :50052 to anyone
  but yourself before claiming (cloud firewall), and claim right after boot. Even if raced, the intruder's
  address is indelibly measured, your own claim fails immediately (instant
  detection), and the box holds no secrets yet — delete and recreate.

Legacy mode: setting `owner_address` in `config.toml` still works (the owner is
claimed automatically at startup and also measured).

### Handing an app over to a new owner

Only the app's **registry** owner is transferable (TappRegistry >= 0.2.0). Machines
are not transferred — the new owner replaces them with its own.

1. **Transfer on chain**, in two steps so a mistyped address cannot strand the app
   (with no admin override, an app owned by an address nobody controls could never
   be updated, its nodes never removed, its stake never refunded):

   ```bash
   tapp-cli -k 0x<owner-key> transfer-app-ownership -a <app_id> -r <rpc> -c <registry> --new-owner 0x<new>
   tapp-cli -k 0x<new-key>   accept-app-ownership   -a <app_id> -r <rpc> -c <registry>
   ```

   Nothing changes until the nominee accepts; nominating again replaces the nominee,
   `--cancel` withdraws. Live nodes' stake travels with the app (`removeNode` refunds
   whoever owns the app at that moment); stake already locked by earlier `removeNode`
   calls stays with the address it was locked to. Acknowledgements are not
   invalidated — no code changed, and every change the new owner can make bumps the
   ack version.

2. **Replace every node** with a machine the new owner has claimed — on each one:

   ```bash
   tapp-cli -s <new-node> -k 0x<new-key> start-app -f docker-compose.yml -a <app_id> \
     --register-onchain --rpc-url <rpc> --contract <registry> --stake-wei <wei> \
     --tee-url https://<new-node>:50052 \
     [--old-signer 0x<node being replaced>]   # needed only when the app has several nodes
   ```

   Pass `--tee-url` here. Without it the replaced node's teeUrl is kept unless something
   else answers there, and the old machine's port is normally closed to the new owner
   (#141), so it would be kept — now pointing verifiers and the KMS at the old machine.

   The new signer replaces the old one in place (`updateNode`): one transaction, the
   stake carried over, no moment where the app has no node. It also orders things so
   an `encrypted` app works: the new signer is on chain before the node asks the KMS
   for its volume key.

**Until a node is replaced, its machine's owner can still obtain the app's KMS keys**
— the KMS authorizes by the on-chain node list — so replace promptly. The keys
themselves do not change: they derive from the app id, so the new nodes get the same
ones and an encrypted volume can be copied across. By the same token, anything
encrypted before the hand-over was readable by the previous owner.

### Request signing

Every signed RPC carries `x-signature` (EIP-191 `personal_sign`, 65-byte r‖s‖v),
`x-timestamp` and `x-signature-version: 2`, and signs

```
<Method>:0x<sha256 of the encoded protobuf request>:<unix timestamp>
```

— the hash is over the exact message bytes in the gRPC frame, which the server
hashes as received, so a request altered in flight no longer recovers to the
owner. Each signature is accepted **once** (replays are refused) within **±10
minutes** of its timestamp.

tapp-server >= 0.9.0 accepts **only** this form. The older `<Method>:<timestamp>`
message authorised the method with *any* body, so an observed signature could
carry a different request; it is refused (`AUTH_LEGACY_SIGNATURE_REFUSED`).

tapp-cli >= 0.9.0 signs this form. To manage a tapp-server < 0.9.0 (which reports
a body-bound signature as "Insufficient permission"), pass `--legacy-sign`. It is
never chosen automatically, since falling back on failure would hand anyone able
to make a request fail the weaker signature. The scripts under `examples/` sign
the body-bound form too (`sign_message.py` takes the request JSON).

### Signing with a key held elsewhere (`--external-signer`)

The owner key does not have to be on the machine running tapp-cli. A hardware wallet or an
MPC/multisig custodian (Fordefi, for one) looks like an ordinary address from outside and
returns ordinary signatures, so the server and the registry need nothing different. Pass the
signer's address instead of `-k`:

```bash
tapp-cli -s https://<node>:50052 --tls-pin 0x<pin> \
  --external-signer 0x<owner address> start-app -f docker-compose.yml -a my-app
```

(or set `TAPP_EXTERNAL_SIGNER`). Every command that would sign then stops and asks, unless
`--ledger` or `--fordefi` (below) has the device or the vault asked instead:

- **a request signature**: the CLI prints the one line of text above (`<Method>:0x<hash>:<ts>`).
  Sign it as a *message* (`personal_sign`), for example in Fordefi's message signing, and
  paste the 65-byte signature back. The CLI checks that it recovers to the given address
  before sending, and asks again if it does not. It has to come back within the server's
  ±10-minute window; the prompt shows the deadline.
- **an on-chain call**: the CLI prints the transaction — chain, from, contract, value, data,
  and which registry function it is. Send it from the owner address, for example as a
  contract call in Fordefi, and paste its hash back. The CLI waits for it to be mined and
  checks that it is that transaction from that address and that it succeeded, then goes on.

So multi-step commands such as `start-app --register-onchain` run to the end, with one
prompt per signature and per transaction. The signer sees a hash, not the compose: what it
approves is "this exact request", and the request is what this CLI run built. Each prompt
names what the request is for: the method, the app and the node (`StartApp app my-app on
203.0.113.7`), or for a transaction the registry function and the app.

`start-app --register-onchain` asks for the StartApp before the last registry transaction, not
after it, and sends it the moment that transaction is mined. A StartApp that arrived minutes
later could find that the scan had already looked for the app on the node, found nothing, and
kept that answer for about a minute, during which the KMS refuses the app its volume key. If
the StartApp's signature runs out of time while the transaction waits, it is asked for again
after the transaction. Should the start still fail with `GetEvidence: … App … not found`, run
`start-app` again without `--register-onchain` after a minute.

#### With a Ledger: `--ledger`

Add `--ledger` and tapp-cli drives a Ledger on this machine's USB instead of prompting:

```bash
tapp-cli --external-signer 0x<the Ledger address> --ledger start-app -f docker-compose.yml -a my-app ...
```

- The account is found **by the address**: the first ten accounts of each path style (Ledger
  Live, BIP44 standard as MetaMask offers it, and legacy MEW/MyCrypto) are searched, so there
  is no derivation index to get wrong.
- A message shows on the device as text; approve it if it matches what the CLI printed.
- A transaction is **signed only**. tapp-cli checks the signed transaction (signer, chain,
  contract, data, value) and broadcasts it itself, so a wrong one never reaches the chain.
  A registry call is contract data, which the Ethereum app signs only with **Blind
  signing** enabled in its settings.
- Keep the device unlocked with the Ethereum app open, and **close Ledger Live** (only one
  program can use the device at a time).

Ledger support is built in on **macOS**, through the system's own USB (IOKit) with nothing
else to install: install Rust and protobuf (`brew install protobuf`), then `cargo build
--release -p tapp-cli`. The release binaries are built for Linux without it. On Linux, build
with `--features ledger` (libusb; non-root access needs Ledger's udev rules).

#### With Fordefi: `--fordefi`

Add `--fordefi` (tapp-cli ≥ 0.11.0) and tapp-cli asks a Fordefi vault for each signature instead of prompting.
It goes through the [0g-fordefi-signer](https://github.com/0gfoundation/0g-fordefi-signer)
service:

```bash
export FORDEFI_SIGNER_URL=https://<the service>
export FORDEFI_SIGNER_TOKEN=<this caller's token for it>
tapp-cli --external-signer 0x<the vault address> --fordefi start-app -f docker-compose.yml -a my-app ...
```

The Fordefi API user's credentials (its access token and P-256 key) stay with the service.
This machine holds only a token that names it to the service, which the service's operator can
revoke on its own. `FORDEFI_SIGNER_URL` must be `https://`, with a certificate from a public CA
(tapp-cli trusts no other). Plain `http://` is taken only to this machine, for example through an
SSH tunnel, and never through a proxy, since the token travels on every call.

What has to exist:

- **The service**, with an entry for this caller in its policy file (see the service's README).
  The service's operator makes the token with `python auth.py <name>`.

  ```json
  "tapp": {
    "token_sha256": "<sha256 of this caller's token>",
    "contracts": ["16661:0x54874F536301c993922Dd95097e3902e7FBfe612",
                  "16602:0x2Ce80374318B1d7Fb3345724457a182E0ad165c9"],
    "functions": ["registerApp(string,bytes,bytes,bytes[],address,string)",
                  "updateApp(string,bytes,bytes,bytes[])",
                  "addNode(string,address,string,bytes,bytes)",
                  "updateNode(string,address,address,string,bytes,bytes)",
                  "removeNode(string,address)", "withdraw()",
                  "authorizeInvalidator(string,address)", "revokeInvalidator(string,address)",
                  "acceptAppOwnership(string)"],
    "max_value": "100000000000000000000",
    "messages": "[A-Z][A-Za-z]+:0x[0-9a-f]{64}:[0-9]{10}"
  }
  ```

  - `contracts`: the TappRegistry on each chain used. A call to any other contract is refused.
  - `functions`: the registry functions tapp-cli calls, and none of the registry's admin ones.
    `transferAppOwnership(string,address)` is left out: it hands an app, and the stake later
    locked under it, to another address, so with it a token could move the vault's coin out a
    call at a time. Add it only if this caller is to run `transfer-app-ownership`, and have
    Fordefi's policy require an approver for it.
  - `max_value`: the most stake one call may carry, in wei (here 100 OG). Without it, no stake
    can be sent, so `registerApp` and `addNode` are refused.
  - `max_fee` (not set here): the most gas × gas price one call may cost, default 0.1 OG.
  - `messages`: tapp's request signatures. Without it, none can be signed. `--legacy-sign`
    (tapp-server < 0.9.0) signs `Method:timestamp` and needs `(:0x[0-9a-f]{64})?` in place of
    `:0x[0-9a-f]{64}`, which also admits that older, weaker form for any node.
- **On Fordefi's side:**
  - The service's API user.
  - The organisation's **API Signer**, running and activated, with that API user's public key
    registered.
  - Fordefi's MPC is 2-of-2: one share is Fordefi's, the other is held by the API Signer.
    Fordefi takes part once its **policy** has approved the request.
- **The chain.** 0G mainnet is built into Fordefi. Any other chain, such as the Galileo testnet,
  must first be added to the organisation as a custom chain (Settings > Chains > Add EVM chain).
- **Funds.** The vault is the sender. It pays the gas of every call, and the stake of
  `registerApp` and `addNode`, on each chain used. The stake must be at least the registry's
  `minStakeAmount()`: 10 OG on mainnet since 2026-10-28 (0.1 OG before) and 1 OG on testnet.

What tapp-cli does:

- **A request signature** is a personal_sign request. Approvers see it noted
  `0g-fordefi-signer: <caller>: tapp-cli: <Method> app <app> on <node>` (no app for a request
  about the node).
  - The CLI follows its state: `waiting for approval` is the policy; `approved` means the API
    Signer has not signed yet.
  - It goes on once the signature recovers to the given address.
  - Approvers have until the server's ±10-minute window closes. After that the request is
    aborted and a new one is made for the same request, every 10 minutes until one is signed
    or the command is stopped.
- **An on-chain call** is estimated here and signed without being broadcast, with the gas, the
  gas price and the account's next nonce set here. Approvers see it noted with the registry
  function and the app: `0g-fordefi-signer: <caller>: tapp-cli: addNode(string,address,string,bytes,bytes) app <app>`.
  - tapp-cli checks the signed transaction: signer, chain, contract, data, value, gas, gas
    price, and that its nonce is still the account's next.
  - Fordefi may raise the gas limit: it added a quarter to one its simulation found within a
    few percent of the gas used. Up to half as much again as the limit asked is taken, and the
    output says so. It costs a little more: 0G charges at least 80% of a transaction's limit.
  - It then broadcasts it, waits for it to be mined and checks it again: the same path as a
    Ledger's.
  - A call not signed within 30 minutes is aborted.
- **Stopping the command** (Ctrl-C) leaves its Fordefi request open. Reject it in Fordefi, or it
  can still be approved. The same holds when asking for a signature gets no answer or a server
  error: Fordefi may have made the request anyway, and the error says which note to look for.

Neither the service nor Fordefi is trusted for what comes back. A signature from another vault,
or a transaction that differs from the one asked for in any of the fields above, stops the
command before anything is sent. Such a transaction is still signed, though: whoever holds it
can send it until the vault's next transaction uses its nonce. The error says when that nonce
is already used and the transaction can no longer be sent.

Fordefi keeps that transaction waiting to be pushed, and simulates the vault's later
transactions as if it had been sent. Asking again for the same call can then fail in Fordefi's
simulation: a second `removeNode` of an app's last node fails with `not app owner`, because the
first one unregistered the app. When the transaction is the one wanted, send it instead:
Fordefi's `POST /api/v1/transactions/<id>/push`, or broadcast its raw transaction.

Whoever holds a token can have the vault sign whatever that caller's entry and Fordefi's policy
let through. Within its entry, that is the owner's authority over the vault's apps: starting,
stopping and registering them, and, if the entry lists `transferAppOwnership` (the one above does
not), handing them to another address. So keep tokens off shared machines, and give the API user
a policy that requires approval for anything it should not sign alone.

## On-chain Registration

Register your app and TEE nodes on the TappRegistry contract using `tapp-cli`. These commands require `--private-key` (the deployer's Ethereum private key), or `--external-signer` for a key held elsewhere (see above), and `--server` (the tapp gRPC endpoint).

The node's on-chain `teeUrl` — where the scan and `verify-app` fetch its evidence — is `--tee-url` when given. Otherwise a node already on chain **keeps its recorded `teeUrl`**: a DNS name, front or private address was someone's choice, and a run from wherever the operator happens to be must not move it. A **replacement** asks the replaced slot's `teeUrl` for the app's signer. If *this* node answers (the restart case), the URL is kept. If another signer answers, or something answers that is not a tapp-server naming this node, the replacement gets a URL derived from `--server` instead, and says so. If nothing answers — a VPC-private URL seen from outside, a dead machine, or the old machine on a hand-over — the URL is kept with a warning, so those replacements need `--tee-url`. The one automatic move is the legacy `http://<host>:50051` → `https://<host>:50052` when the node serves the TLS listener (tapp-server ≥ 0.8.0). A **new** record is derived from `--server`: `https://` as given, `http://` → `https://<host>:50052`; a `--server` reached locally (`127.0.0.1`, a socket) cannot be derived from, so a new record then needs `--tee-url`. Every change is printed. `:50051` is meant to stay closed to everyone but the node (#141). `--tee-url` takes a DNS name, a TLS front, or a **private address** — a node in the scan's VPC can register `https://10.x.x.x:50052`, which only the scan reaches; everyone else verifies it through the scan relay. To move a node's `teeUrl`, pass `--tee-url` to `start-app --register-onchain` or `update-node-onchain` (signer unchanged, nothing else touched).

### Register during start (recommended)

`start-app --register-onchain` brings the chain in line with this deployment
BEFORE its containers start — one command for a first deploy, a restart, a
machine replacement and an upgrade. The server pulls the images and computes all
hashes first (measure-only), the CLI submits what the chain needs, and only after
it confirms are the containers started (so a node whose volume key comes from the
KMS is on the node list when it asks). Safe to re-run; it writes nothing when the
chain already matches.

With tapp-server ≥0.11.1, the measure-only preflight does not derive TLS keys or
contact the KMS. Its task ID and measurements can therefore be returned before
the app is registered, including on nodes using KMS-backed TLS. TLS derivation
is attempted on the subsequent real start and when the app requests a certificate.

**Each node's record says what that node runs.** A deployment rewrites only this
node's compose and mount files — stored as the node's own override where they
differ from the app's default — and never another node's. So every node can be
checked against its own record at any moment, including half-way through a
rolling upgrade, and nodes that legitimately differ (each KMS node has its own
`kms.toml`) need nothing special.

The app-level declaration is the default for new nodes. Its code (compose and
images) follows the deployment only in a **single-node** app, where the two are the
same thing; in a multi-node app it moves with an explicit `update-onchain` once every
node runs the new code. Mount files never move the app default — a node whose files
differ always records them as its own override.
Images are the one exception to "per node": the registry keeps them per app only,
so new images on one node of several are reported, not written — pin images by
digest in the compose file and the compose hash covers them per node.

The signer:
  - app not registered → `registerApp` (this node becomes the first node)
  - signer already a node → its record is corrected if needed, otherwise nothing
  - signer absent, exactly one other node → `updateNode`, **replacing** it (a
    restart re-derives the signer, so the address on chain is a dead instance)
  - signer absent, several other nodes → `addNode`; pass `--old-signer` to replace
    a specific one instead
  - `--add-node` → `addNode` regardless: how a one-node app scales out to two
  - **Apps whose external contracts key on the signer** (0g-sandbox's vouchers, for
    one) should restart with `--add-node`, let the old signer's obligations settle,
    then `remove-node-onchain` it. A one-step replacement skips that settling.

Rewriting a node's record goes through `updateNode`, which also resets the node's
on-chain `addedAt` to that block. Nothing in tapp reads it, but it means "when this
record was last written", not "when this machine joined".

```bash
tapp-cli -s https://<tapp>:50052 --tls-pin 0x<node pin> -k 0x<deployer-key> start-app \
  -f docker-compose.yml --app-id my-app \
  --register-onchain \
  --rpc-url https://evmrpc-testnet.0g.ai \
  --contract 0x<TappRegistry> \
  --stake-wei 1000000000000000000
```

Without `--register-onchain`, `start-app` behaves exactly as before (no chain
interaction). The standalone commands below remain for registering an app that
is already running:

```bash
# Register a new app (fetches hashes and signerAddress from --server automatically)
tapp-cli -s https://<tapp>:50052 --tls-pin 0x<node pin> -k 0x<deployer-key> register-onchain \
  --app-id my-app \
  --rpc-url https://evmrpc-testnet.0g.ai \
  --contract 0x<TappRegistry> \
  --stake-wei 1000000000000000000

# Set the app-level declaration (the default for new nodes) to what this node
# runs — e.g. after every node of a multi-node app has been upgraded
tapp-cli -s https://<tapp>:50052 --tls-pin 0x<node pin> -k 0x<deployer-key> update-onchain \
  --app-id my-app \
  --rpc-url https://evmrpc-testnet.0g.ai \
  --contract 0x<TappRegistry>

# Add a new TEE node to an existing app
tapp-cli -s https://<new-node>:50052 --tls-pin 0x<node pin> -k 0x<deployer-key> add-node-onchain \
  --app-id my-app \
  --rpc-url https://evmrpc-testnet.0g.ai \
  --contract 0x<TappRegistry> \
  --stake-wei 1000000000000000000

# Remove a node (starts lock period). Pass --signer-address explicitly when the
# node is unreachable; otherwise it is fetched from --server automatically.
# Removing the LAST node unregisters the app: anyone may then register the same
# app_id and take its KMS keys. To move an app, re-key or add a node instead.
tapp-cli -s https://<node>:50052 --tls-pin 0x<node pin> -k 0x<deployer-key> remove-node-onchain \
  --app-id my-app \
  --rpc-url https://evmrpc-testnet.0g.ai \
  --contract 0x<TappRegistry>

# Re-key a node: replace its old signer with a new one atomically (stake transfers
# directly, no withdrawal needed). New signer is fetched from --server unless
# --new-signer is provided.
tapp-cli -s https://<node>:50052 --tls-pin 0x<node pin> -k 0x<deployer-key> update-node-onchain \
  --app-id my-app \
  --rpc-url https://evmrpc-testnet.0g.ai \
  --contract 0x<TappRegistry>

# Withdraw all matured stake entries belonging to the caller (across all apps).
# Run this after the lock period elapses on any node you removed. No --server needed.
tapp-cli -k 0x<deployer-key> withdraw \
  --rpc-url https://evmrpc-testnet.0g.ai \
  --contract 0x<TappRegistry>
```

### Verifying an App

`tapp-cli verify-app` checks that what a node actually runs is what was published and
registered — the same checks tappscan makes, made here on your machine, plus one tappscan
does not make yet (the KMS keys below):

- **Quote, TCB, event-log replay** — the AS (`--as-endpoint`) verifies the quote's signature
  chain to Intel, reports TCB, and replays the event log against the signed RTMRs. This is
  what the AS is trusted for, and all it is trusted for.
- **Boot chain → published reference values**, compared locally against the AS's signed
  token: `boot chain : ✓ gcp/uki/v0.8.0/dev` names the image. The values are the published
  ones, `0gfoundation/0g-tapp@dev:verifier/reference-values` (pinned to the commit the ref
  resolves to, cached per commit; `GITHUB_TOKEN` is honoured), or a directory given with
  `--reference-values`. No match prints the measured digests in reference-value JSON
  (`{"measurement.<shim|grub|kernel|initrd|kernel_cmdline|uki>.SHA-384": [...]}`), ready to
  publish, and the closest published set. A newly published image needs nothing registered
  anywhere. `--policy-ids` additionally shows an AS policy's own verdict.
- **`--contract` + `--rpc-url` → the registry**: reconciles the runtime events against it —
  signer, compose, volumes, image, and **owner** (the `claim_config` event's owner vs the
  on-chain app owner) → `signer✓ compose✓ volumes✓ image✓ owner✓`. Without `--contract`
  (direct mode) it prints owner / compose / images as attested.

Both modes also print `tls key : <sha256>  (sha256 of the public key, attested)` when the app
has a TLS key, followed by the `openssl s_client | … | openssl dgst -sha256` one-liner for
comparing it against a live endpoint — that comparison is what ties a TLS connection to the
node just verified. The line is absent when the app has never asked for a key, which is not a
failure.

With tapp-cli ≥ 0.11.1, both modes also verify legacy `runtime_data.kms_keys` snapshots.
For that schema they print a `kms key : <address>  material <hex>` line for each
legacy key declaration on that node this boot (the first 20;
`get-evidence` prints them all), but only when the node's evidence can be believed: the AS
verified the quote; it was made for this request; in chain mode it names the node's signer;
the event log replays; the platform passes (DEBUG off, TCB not revoked); and the image is a
published production one, or reference values were unavailable. A dev image does not count:
its operator has a shell in the TD. Otherwise one line says how many are not shown and why.
See [A stable identity from the KMS](#a-stable-identity-from-the-kms).

- A material for which more than one key is attested fails the run (`kms keys disagree ❌`,
  exit 1): across the nodes in chain mode, and within the one node in both modes. The KMS
  gives one key per app and material, so a node holding another got it from somewhere else.
  Agreement shows the nodes use the same cluster, not that it is the right one.
- The keys are what the KMS that answered gave the node. Each key's `get_secret_resource`
  event records which KMS node answered (`kms_url`) and whether the connection to it was
  checked against attestation (`kms_attested`), as the client that made the request knew it.
  Keys whose events never say it was (no verifier, or a KMS node reached over plain http)
  get `⚠️ N of these taken while this node did not check the KMS against attestation`, and
  the run ends with `kms keys from an unchecked KMS ⚠️` (exit 2). Which cluster that was is
  the owner's setting either way: compare `kms_url` and the node's `verifier` and `kms` lines
  with [`docs/TAPPSCAN.md`](docs/TAPPSCAN.md) and [`docs/KMS.md`](docs/KMS.md). Those two
  lines show the latest settings; if they were revised this boot, the events show which
  were in force for each key.
- Keys the event log names that runtime_data does not list are counted
  (`+ N more taken this boot that only the event log names`) and compared too. A listed key
  that no event of the app names fails the run (`✗ N of these named by no
  get_secret_resource event of this app`): tapp-server lists a key only once its event is
  written, and runtime_data names no app, so such a key is another app's.

```bash
# full verification: registry + published reference values.
# tapp-cli >= 0.11.2 defaults to this AS; <= 0.11.1 to one no longer current, so give it
# there. Always give the pin (docs/TAPPSCAN.md). The AS is network-agnostic, so the mainnet scan's serves testnet too.
tapp-cli verify-app \
  --app-id my-app \
  --rpc-url https://evmrpc-testnet.0g.ai \
  --contract 0x<TappRegistry> \
  --as-endpoint https://tappscan.0g.ai:50004 \
  --as-pubkey 0x<AS pin>             # or TAPP_AS_ENDPOINT / TAPP_AS_PUBKEY
  # --relay <scan URL>               # nodes whose port is closed to you, see below
  # --reference-values <dir>         # pinned/offline values instead of the published ones

# direct mode (single node, not yet registered): prints attested values verbatim
tapp-cli -s https://<tapp>:50052 --insecure verify-app --app-id my-app \
  --as-endpoint https://tappscan.0g.ai:50004 --as-pubkey 0x<AS pin>
```

**Nodes whose port is closed to you** (open only to the scan and their operators) are
reached through the scan relay of their registry, automatically — `evidence : the node did
not answer here; relayed by …`. That is transport only: the evidence is checked exactly as
if fetched directly, and the quote must echo the random challenge sent for it
(`fresh : ✓`). An old quote is genuine too, so passing one off as new is the one thing a
relay could do, and the echo is what rules it out; a quote echoing a different challenge
fails whichever way it came. tapp-cli ≥ 0.11.2 relays through the scans below by default;
≤ 0.11.1 relays through scan URLs that are no longer current, so there pass `--relay <this network's scan URL>` (chain mode): mainnet
`https://tappscan.0g.ai`, testnet `https://tappscan-testnet.34-122-75-6.sslip.io`.

Direct mode against an `https://` server fetches the evidence over a TLS 1.3 connection and
reports whether it names that connection (`connection : ✓`; `✗` fails the run). A node before
0.12.0 shows `-` with a warning — evidence that names no connection cannot be told apart from a
newer node's fetched on its plain port and passed on — and so does an app's evidence from a node
whose boot chain could not be checked against reference values; a node that is relayed, or runs
a dev or unpublished image, fails it. See [Connection-bound evidence](#connection-bound-evidence).

`docs/verify_app.py` does all of the above the same way (give it the AS, pin and relay as
`AS_ENDPOINT`, `AS_PUBKEY`, `RELAY`), except the owner check (it does not read
`claim_config`), the ≥0.11.1 `identities`/`key_commitments` (it does not validate them) and
four KMS-key checks: it does not re-derive each address from its public key, read keys only
the event log names, fail keys no event of the app names, or judge each key by the KMS
settings it was taken under.

The AS is trusted for the quote, so **pin it** (`--as-pubkey`, or `TAPP_AS_PUBKEY` once;
the current value is in [`docs/TAPPSCAN.md`](docs/TAPPSCAN.md)). Unpinned, anyone on the
path could forge every verdict: with the default AS verify-app warns and never reports better
than ⚠️. To trust no one else's AS, run your own (0g-tapp-verifier `tdx-boot-chain/`) and name
it with `--as-endpoint`. On this machine (`127.0.0.1:50004`) it needs no pin. Elsewhere and
unpinned, verify-app shows its verdict with a reminder that this trusts the network path to it,
but nothing is sent on it: `--attest-connection` refuses it and `--endpoint` does not say
`ATTESTED`. Reach it through an SSH tunnel instead, and it is on this machine. A
**dev** image's boot chain is reported ⚠️, not ✅ — dev builds can carry an SSH key into
the TD — and on **mainnet** (chain 16661) it fails, as it does in the scan's verdict and so
at the KMS. "✅" means the boot chain matches a published image's digests; firmware
(MRTD/RTMR0) is not compared yet. verify-app **exits non-zero** when something fails or warns,
so scripts and CI can use it:

- **0**: everything checked and clean.
- **1**: a failure (a reconcile FAIL; an event log that does not replay to the quote's RTMR3;
  in direct mode, a quote made for another request, evidence relayed from another connection,
  claim events that contradict each other, an app resumed in a state this boot did not
  measure, or trust anchors resumed differently; more than one KMS key for a material; a
  listed KMS key no event of the app names; an unpublished image; a dev image on mainnet; a
  platform ✗).
- **2**: passed with a warning (unpinned AS, dev image off mainnet, a TCB trailing Intel's
  latest, reference values unavailable, KMS keys taken while the node did not check the KMS
  against attestation; in chain mode, no `claim_config` event to check the owner against, or a
  quote not proven fresh (a server that predates challenges); claimed config a restart could
  not carry over or read, or anchors a restart took over differently earlier this boot; in
  direct mode over TLS, evidence naming no connection, or a node whose boot chain could not be
  checked).

The **platform** line reads the TD itself out of the AS token, as the AS policy used to:
a TD launched with **DEBUG** fails whatever else passes (its host can read and write its
memory — on bare metal the operator launches the TD), and so does a revoked TCB. A TCB
that merely trails Intel's latest (`OutOfDate`, `SWHardeningNeeded`, …) warns: clouds
roll firmware out behind Intel, and the outstanding advisories are listed.

List the apps a server is currently running (read-only, no key needed):

```bash
tapp-cli -s https://<tapp>:50052 --tls-pin 0x<node pin> list-apps
```

### Managing Ack Invalidators

User acknowledgements (acks) on TappRegistry are tied to an app's `ackVersion`, which bumps automatically on `updateApp` and node changes. When a sibling contract (e.g. a pricing or policy contract) needs to invalidate existing user acks without changing the app's code identity, the app owner can authorize that contract as an **invalidator**. Authorized invalidators may call `invalidateAcks(appId)` to bump the version. Both commands are app-owner-only and idempotent (no-op if the state already matches).

```bash
# Authorize a sibling contract to invalidate user acks for this app
tapp-cli -k 0x<owner-key> authorize-invalidator-onchain \
  --app-id my-app \
  --rpc-url https://evmrpc-testnet.0g.ai \
  --contract 0x<TappRegistry> \
  --invalidator 0x<SiblingContract>

# Revoke a previously-authorized invalidator
tapp-cli -k 0x<owner-key> revoke-invalidator-onchain \
  --app-id my-app \
  --rpc-url https://evmrpc-testnet.0g.ai \
  --contract 0x<TappRegistry> \
  --invalidator 0x<SiblingContract>
```

## KMS Integration

When `[kbs]` is configured, apps running inside the TEE can retrieve a hardware-independent, KMS-derived secret via the `GetSecretResource` gRPC call.

### Key material is served only on the Unix socket

`GetAppSecretKey`, `GetSecretResource`, `GetAppTlsCert`, and the new `GetAppSigner` hand over private key material and are reachable **only over the Unix socket**. Over TCP they are refused with `PermissionDenied`, including from `localhost` and from a container using `host.docker.internal:host-gateway`.

The check is the transport answering rather than a judgement about an address: tonic records connect-info per listener, and a TCP connection always carries a peer address while a Unix one never does. Before v0.4.0 this was an address check that accepted the Docker bridge ranges, which meant any host that could reach `:50051` could fetch any app's private key.

Set `unix_socket_path` in the server config. The server listens on the socket **in addition to** the TCP `bind_address` (not instead of it), so management, `teeUrl` and `verify-app` keep working over TCP while key material does not travel that way at all.

```toml
[server]
unix_socket_path = "/run/tapp/tapp.sock"
```

```yaml
# docker-compose.yml for the app container
services:
  app:
    volumes:
      # The directory, read-only. tapp-server makes a new socket when it restarts; a socket
      # file bind-mounted on its own would stay the old one until the container restarts.
      - /run/tapp:/run/tapp:ro
```

```bash
# From inside the container or on the host — no signature needed, the socket is the authorization.
# The server offers no reflection, so give grpcurl the proto (proto/tapp_service.proto):
grpcurl -unix -plaintext -import-path proto -proto tapp_service.proto -d '{"app_id": "my-app"}' /run/tapp/tapp.sock tapp_service.TappService/GetSecretResource
grpcurl -unix -plaintext -import-path proto -proto tapp_service.proto -d '{"app_id": "my-app"}' /run/tapp/tapp.sock tapp_service.TappService/GetAppTlsCert
```

> **⚠️ Security note:** The Unix socket grants access to all app keys and secret
> resources on the server — any process that can open the socket can request any
> app's secrets. This is safe in the standard deployment model (one tapp = one
> owner, single trust domain) but must not be bind-mounted into untrusted or
> multi-tenant containers.

> **⚠️ Upgrading a node to v0.4.0:** any app still fetching key material over
> `host.docker.internal:50051` stops working. Add the socket mount to its compose
> before upgrading the server.

The returned `secret` bytes are the HKDF-derived app key from the KMS cluster, decrypted inside the TEE. The KMS authenticates the request by verifying the TEE node's on-chain registered `signerAddress` — so an app must be registered on chain, and shortly after a fresh registration the cluster may still answer `401` until its own view of the chain catches up ([0g-kms#11](https://github.com/0gfoundation/0g-kms/issues/11)).

### Remote / TCP access

The server always listens on `bind_address` (plaintext; default `127.0.0.1:50051`, CVM images set `0.0.0.0:50051`) and on `tls_bind_address` (default `0.0.0.0:50052`). Remote clients — management, the on-chain `teeUrl`, `verify-app` — use the TLS listener; `:50051` is meant to stay closed to all but the node (#141). The Unix socket above is additional, not a replacement. The four key-material RPCs and the app-facing `ResolveAppIdentity` lookup are socket-only; other methods work over either.

### Derivation material (per-caller keys)

`GetSecretResourceRequest` takes an optional `material` field — hex-encoded derivation material bound by KMS into the key alongside `app_id`. tapp normalizes it to lowercase hex without `0x` and refuses more than 256 decoded bytes. tapp-server ≥0.11.1 records a commitment without interpreting the secret as a signing key. This lets an app derive independent per-agent keys (e.g. `chainId ‖ contractAddress ‖ sealId`) instead of holding one app-wide secret and deriving locally.

```bash
grpcurl -unix -plaintext -import-path proto -proto tapp_service.proto \
  -d '{"app_id": "my-app", "material": "deadbeef01"}' \
  /run/tapp/tapp.sock tapp_service.TappService/GetSecretResource
```

Absent/empty `material` derives purely from the `app_id` namespace — byte-identical to the pre-material request, so existing callers and older KMS nodes are unaffected.

### Key versions (post-quantum)

The KMS's master is a BLS12-381 scalar whose public key is public, so a quantum computer could derive it, and with it every key derived from it alone. A KMS cluster with **version-2 keys** holds a second, symmetric master beside it, with no public key, and a version-2 key needs both ([docs/KMS.md](docs/KMS.md#version-2-keys)). The two versions are different keys of the same `app_id` and `material`.

`GetSecretResourceRequest.key_version` (tapp-server ≥0.12.0) picks one: `0`/`1` the version-1 key, as before; `2` the version-2 key, which fails when the KMS cluster has none yet. The response's `key_version` says which it is, and its commitment is under that version's scheme (`poseidon-bn254-4-v1` / `-v2`). An older tapp-server ignores the field and answers version 1, so check the response — `tapp_common::kms::get_secret_for` does.

```bash
grpcurl -unix -plaintext -import-path proto -proto tapp_service.proto \
  -d '{"app_id": "my-app", "material": "deadbeef01", "key_version": 2}' \
  /run/tapp/tapp.sock tapp_service.TappService/GetSecretResource
tapp-cli -s /run/tapp/tapp.sock get-secret-resource --app-id my-app --material deadbeef01 --key-version 2
```

Nothing moves to version 2 by itself here: a key an app uses as an identity keeps its address only on version 1, and data it encrypted needs the version-1 key to read. An app moving its data takes both keys — decrypt with 1, encrypt with 2 — and its evidence then carries both commitments, which is allowed: one per material and scheme. Encrypted data volumes move by themselves (see [Where app data lives](#where-app-data-lives-encrypted-volumes)).

### A stable identity from the KMS

The app's signer — the key `GetAppSecretKey` returns and the address registered on chain — is made inside the TEE and changes whenever tapp-server restarts or the VM reboots. (From ≥0.12.0 `GetAppSecretKey` also returns `root_secret`: 32 bytes per app, symmetric, with the same lifetime, for an app to derive keys of its own from — a sealing key, an ML-KEM key. The signer is itself derived from it, one-way, so a quantum adversary who recovers the signer's private key from its public one learns nothing about `root_secret` or what the app derived from it; see [docs/KMS.md](docs/KMS.md#post-quantum-transport).) That is right for the node's identity, but not for an app whose address is known outside: an address on a contract's allowlist, an oracle's signer, anything a counterparty has pinned. Such an app signs with a KMS key instead. `GetSecretResource` returns the same 32-byte secret for the same `app_id` and `material` on every node of the app, every time.

With tapp-server ≥0.11.1, call the socket-only `GetAppSigner(app_id)` for the stable
application identity. It uses the fixed `70726f7669646572` (hex `provider`) material
and interprets that secret as a secp256k1 scalar, preserving existing KMS-provider
addresses. Its response carries the secret, compressed public key, address,
commitment, derivation and explicit measurement result. The typed `app_signer`
declaration and commitment are authenticated in runtime data and the replayed
event log. Generic `GetSecretResource` returns opaque bytes and a commitment;
TLS uses a separate P-256 declaration under material `746c73`.

Commitment parameters and future proof boundaries are described in
[APP_IDENTITY.md](docs/APP_IDENTITY.md). The node signer and on-chain node
registration remain unchanged. Cache secrets in memory rather than repeatedly
fetching them: tapp-server ≥ 0.12.0 measures each key once per boot, but ≤ 0.11.1 adds an
event to the log carried by verification for every fetch.

**Legacy implementations that emitted `kms_keys`** interpreted generic secrets as secp256k1 keys:

- Those legacy responses carried `eth_address` (20 bytes) and `compressed_public_key` (33 bytes), shown by grpcurl as base64-encoded `ethAddress` and `compressedPublicKey`. Legacy CLI snapshots printed them in hex. These fields are now reserved; current generic secrets carry a commitment rather than an inferred signing identity.
- From then to the end of the boot, `GetEvidence` for the app lists the key in `runtime_data.kms_keys` (see [Trusted Execution Environment](#trusted-execution-environment)). A restarted tapp-server reads the list back from this boot's `get_secret_resource` events, which name the same address; a key is listed only once its event is written.
- **Ask once per boot.** Every verification carries the whole event log, and an AS on default settings refuses a request past 4 MiB, at which point the node fails verification, and with attested admission on, the KMS. tapp-server ≥ 0.12.0 adds one event of about 0.5 KB per key per boot: asking again for a key the log already names adds nothing, unless this answer is the first to come over a connection checked against attestation. tapp-server ≤ 0.11.1 adds an event of 1–2 KB (it copies the app's hashes) for every request, enough to reach the limit after one or two thousand ([#183](https://github.com/0gfoundation/0g-tapp/issues/183)). Keep the key in memory instead of asking again; each distinct key still adds an event.
- A verifier that checks the evidence learns that this TEE, registered on chain for the app, holds the key. `verify-app` lists each node's keys and fails the run when more than one key is attested for a material.
- `material` must be hex (digits in either case, with an optional `0x`) of at most 256 bytes; anything else is refused with `INVALID_ARGUMENT` before the KMS is asked.
- Whatever holds the socket and names the app adds to its list, including `get-secret-resource` run on the host.

Nothing needs switching on, and the on-chain signer is unchanged: the KMS still authenticates the node by it.

Know the limits before relying on it:

- **Every node of the app holds the same key**, so one compromised node exposes it everywhere. That is the trade a stable key makes, as with `tls_key_source = "kms"`.
- **The key is what the KMS that answered gave it, and the owner chooses the KMS** (`claim-config`, `update-trust-anchors`; measured in the event log). The node checks a KMS against attestation only with a verifier set and the KMS node reached over https. With no verifier it checks an https KMS only against public CAs, and an http one not at all. Each key's event records which KMS node answered and whether that check was made; `verify-app` warns about any key taken without it. An owner who points every node at a KMS of their own gets the same owner-known key listed on every node, and the nodes agree: compare the KMS node in each key's event, and the node's `verifier` and `kms` lines, with [`docs/TAPPSCAN.md`](docs/TAPPSCAN.md) and [`docs/KMS.md`](docs/KMS.md).
- **The key is as durable as the KMS cluster.** Another cluster or network gives another key, and a cluster that loses its master key loses it. Keep a way to change the address wherever it is recorded.
- **Whoever holds the app_id on chain holds its KMS keys.** Removing an app's last node unregisters the app, and anyone can then register the same app_id and take the same keys. Do not remove the last node of an app whose KMS key is its identity. Whoever can upgrade the registry can rewrite any app's owner and nodes, and so take its keys too: on testnet one address, immediately; on mainnet one address behind a 1-day timelock ([`contract/CONTRACTS.md`](contract/CONTRACTS.md)).
- **Attested admission at the KMS** releases the key only to attested TEEs registered for the app: a verified quote naming the registered signer, an event log that replays, DEBUG off, a TCB not revoked, a published image (a dev image is refused on mainnet). Without it, the owner (or anyone with the owner's key) can register a plain address as a node and take the key outside any TEE. Admission does not check the compose: the owner decides that, and one that hands the key out is allowed. That is visible on chain and in the event log, not prevented. The testnet KMS has admission on ([`docs/KMS.md`](docs/KMS.md)); check the network you use.
