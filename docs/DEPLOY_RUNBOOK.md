# App Deployment Runbook (tapp + TappRegistry)

The standard procedure — and the pitfall checklist — for deploying an app (using the sandbox **provider** + **broker** as the example) from zero onto tapp and making it usable on-chain in TappRegistry.

- **Contract**: TappRegistry BeaconProxy `0x2Ce80374318B1d7Fb3345724457a182E0ad165c9`
- **RPC / chainId**: `https://evmrpc-testnet.0g.ai` / `16602`
- **compose**: provider → `0g-sandbox/docker/sandbox/docker-compose.yml`, broker → `0g-sandbox/docker/broker/docker-compose.yml`

> For detailed contract usage see [`contract/CONTRACTS.md`](../contract/CONTRACTS.md); for tapp-cli usage see [`.claude/skills/0g-tapp-cli/SKILL.md`](../.claude/skills/0g-tapp-cli/SKILL.md).

---

## Standard steps

| # | Step | Command / key points | provider | broker |
|---|------|------------|:---:|:---:|
| 1 | Boot the node and `claim-config` it (images are ownerless; the first signer becomes the owner) | this owner key is used for all subsequent start/stop/register; pass `--kbs-urls` and `--scan-url`/`--scan-pubkey` so the KMS (encrypted volumes) works | ✅ | ✅ |
| 2 | `start-app` to bring up the services | `docker-login` to the private registry first; `.env` must have both `TAPP_REGISTRY`/`SETTLEMENT_CONTRACT` | ✅ | ✅ |
| 3 | `register-onchain` to register on-chain | 1 0G stake each | ✅ | ✅ |

> Steps 2+3 can be combined into one command: `start-app --register-onchain --rpc-url … --contract … --stake-wei …` (`--stake-wei` is needed only when the run registers the app or adds a node; tapp-cli ≤ 0.11.2 asks for it every time)
> It syncs the chain **before** the containers start: not registered→registerApp; this node's signer absent and exactly one other node→updateNode replacing it (the restart case); several other nodes→addNode unless `--old-signer` names the one to replace; `--add-node` to scale out. Each node's record is rewritten to what that node runs (its own compose/mount-file override where they differ from the app default — e.g. each KMS node's kms.toml); a single-node app's declaration follows too, a multi-node app's moves with `update-onchain` once every node is upgraded.
> The server pulls images and computes hashes first, and only brings services up after the transactions confirm. Re-running it after a restart or an upgrade is the whole re-sync.
| 4 | `authorizeInvalidator(appId, <SandboxServing contract address>)` | authorizes the sibling contract SandboxServing to call `invalidateAcks`, so that a price change can invalidate user acks; **must happen before step 5** | ✅ | — |
| 5 | `cmd/provider register` to bind the service to SandboxServing | sets `services[provider].appId` + pricing | ✅ | — |

```bash
# 1. First contact (the evidence authenticates itself: verify the quote, and its
#    runtime_data.tls_public_key is the node pin), then claim
tapp-cli -s https://<server>:50052 --insecure get-evidence
tapp-cli -s https://<server>:50052 --tls-pin 0x<node pin> -k 0x<owner-key> claim-config \
  --kbs-urls "<testnet KMS endpoints, docs/KMS.md>" \
  --scan-url https://tappscan-testnet.34-122-75-6.sslip.io --scan-pubkey 0x<testnet scan pin, docs/TAPPSCAN.md>

# 2. Start services (docker-login first)
tapp-cli -s https://<server>:50052 --tls-pin 0x<node pin> -k 0x<owner-key> docker-login -r <registry> -u <user> -p <pass>
tapp-cli -s https://<server>:50052 --tls-pin 0x<node pin> -k 0x<owner-key> start-app -f <compose> --app-id <appId>

# 3. Register on-chain (the key must be both the server owner and a funded app owner)
tapp-cli -s https://<server>:50052 --tls-pin 0x<node pin> -k 0x<owner-key> register-onchain \
  --app-id <appId> --rpc-url https://evmrpc-testnet.0g.ai \
  --contract 0x2Ce80374318B1d7Fb3345724457a182E0ad165c9 --stake-wei 1000000000000000000

# 2+3 combined: register first, then start (idempotent, safe to re-run)
tapp-cli -s https://<server>:50052 --tls-pin 0x<node pin> -k 0x<owner-key> start-app -f <compose> --app-id <appId> \
  --register-onchain --rpc-url https://evmrpc-testnet.0g.ai \
  --contract 0x2Ce80374318B1d7Fb3345724457a182E0ad165c9 --stake-wei 1000000000000000000

# 4. Authorize the invalidator (note: authorize the SandboxServing contract address, not the owner wallet)
tapp-cli -k 0x<owner-key> authorize-invalidator-onchain --app-id <appId> \
  --rpc-url https://evmrpc-testnet.0g.ai \
  --contract 0x2Ce80374318B1d7Fb3345724457a182E0ad165c9 --invalidator 0x<SANDBOX_SERVING_CONTRACT>

# 5. provider registers the service (in the 0g-sandbox repo). --kms when the node runs
#    PROVIDER_KEY_SOURCE=kms, otherwise --signer 0x<node TEE address>
OWNER_KEY=0x<owner-key> go run ./cmd/provider register --kms --contract 0x<SANDBOX_SERVING_CONTRACT> \
  --app-id <appId> --url https://<sandbox host> --price-per-cpu ... --price-per-mem ... --fee ...
```

> The broker only goes through step 3; steps 4 and 5 are provider-only.

---

## Pitfall checklist (the mistakes most likely to be repeated)

- **Three keys in one**: the `--private-key` for `register-onchain` must **simultaneously** satisfy: "can connect to the server (server owner or allowlisted)" + "will be the app's owner" + "funded on-chain (1 0G stake + gas)". All three must be the same address — this is the most common blocker.
- **Authorize the invalidator to a contract, not a wallet**: `invalidateAcks` checks `msg.sender == the SandboxServing contract`. Authorizing the owner EOA makes `isAuthorizedInvalidator` return true, but the contract call still reverts with `sandbox not authorized as invalidator`.
- **The provider address is not configured**: it is the node's TEE signer, or with `PROVIDER_KEY_SOURCE=kms` the app's KMS key (the billing server's `/api/info` `provider_address`). `cmd/provider register --kms` reads it from there; with `--signer`, give that address. The appId's on-chain owner signs the registration (`OWNER_KEY`).
- **Restart → TEE signer changes**: the TEE-derived signer is not persisted; after any `stop/start` the on-chain node is stale → start with `start-app --register-onchain`, which replaces it; for an app already running, `update-node-onchain` (pass the old one via `--old-signer`; the new signer is fetched from the server automatically).
- **Owner transfer** (TappRegistry ≥ 0.2.0): `transfer-app-ownership` then `accept-app-ownership` by the new owner, who then replaces every node with its own machine (`start-app --register-onchain`). See the README's "Handing an app over". On a 0.1.0 registry there is none: the old owner removes the nodes and the new owner registers afresh.
- **app-id is globally unique**: registering with a taken name fails with `app already exists`. For an existing one you can only `add-node` / `update-node` (`update-node` replaces the original node — be careful not to accidentally remove a production node elsewhere).
- **service appId is set-once**: changing appId fails with `appId immutable; deregister to change`; you must deregister first.
- **`cast send` rejected for gas too low**: the default tip of 1 wei is below the 2 gwei minimum; add `--legacy --gas-price 3000000000` manually. tapp-cli's onchain subcommands handle gas themselves — this flag is not needed there.
- **Private-registry temporary tokens are short-lived**: they expire soon after docker-login; if an image pull hits `unauthorized`, just log in again.
- **Some cloud hosts have no docker DNS**: `docker.io` fails to resolve and public images can't be pulled; configure docker DNS on the host (`"dns"` in `/etc/docker/daemon.json`).
- **FDE (≥0.7.0): `fde_volume_key - KMS refused the volume key` refuses to start**: a node configured with KMS must obtain the volume key before starting an app. Four possible causes — the app is not yet registered on-chain to this node (use `--register-onchain`, which handles the ordering); right after registering, Scan can look for the app before StartApp arrives and cache that negative for about a minute (`GetEvidence: Invalid app_id: App <id> not found`); tapp-server now retries this exact requested-app refusal within `[kbs.retry] onchain_wait_ms` (240s by default), alongside registry propagation, and reports a bounded timeout if it persists; the KMS trust anchors are not configured (`update-trust-anchors --scan-url --scan-pubkey`, or provide them together at claim-config time); or the KMS cluster is genuinely down. There is **no** silent fallback to plaintext startup — that is by design. With `(version 2)` in the message (≥0.12.0) the app's volume is already on a version-2 key and the KMS gave none: a KMS cluster without version-2 keys (an older build, or one that has lost its symmetric master K) cannot open it, and the start does not fall back to the old version-1 image — see docs/KMS.md "Version-2 keys".
- **FDE (≥0.12.0): `could not move the volume to a version-2 key; staying on version 1`** in the log: the app started on its old volume. Usually the data disk lacks free space for a copy of what the volume holds (the message says how much); the next start tries again.
- **FDE: where the data lands depends on how the compose spells it**: named volumes go into the encrypted volume automatically (zero changes); `./data/` goes in explicitly; other `./` relative paths live in RAM and are lost on restart; absolute `/data/...` paths are on the runtime volume — encrypted, but emptied at every reboot (start-app prints a warning). See README "Where app data lives".

---

## Root cause of all-empty imageHashes (fixed, archived)

**Symptom**: on-chain `getAppInfo(appId).imageHashes` is an empty array `[]`, and `tapp-cli get-app-info` shows `Image Hash: {}` (compose/volume hashes are normal).

**Root cause**: tapp-server enumerates images via `docker compose images --format json`. On some hosts this command outputs a **single-line JSON array** `[{...},{...}]`, while the **old tapp-server binary parsed it as NDJSON line by line** → `invalid type: map, expected a string` → the whole line skipped → `image_count=0` → image_hash `{}`.

**Fix**: `prune`/re-pulling/re-registering do not cure it — the binary must be replaced. The current source `src/boot/manager.rs` now parses the whole array with `serde_json::from_str::<Vec<ImageInfo>>(stdout.trim())`. After installing a current build of tapp-server + restarting the app + `update-onchain`, imageHashes is non-empty.
