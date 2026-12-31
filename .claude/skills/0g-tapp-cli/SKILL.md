---
name: 0g-tapp-cli
description: Use this skill when the user wants to deploy, manage, or troubleshoot applications on a 0G Tapp (Trusted Application Platform) server using tapp-cli. Covers start/stop apps, on-chain registration, registry login, check task status, view logs, and manage docker compose deployments across multiple remote TEE servers.
version: 1.32.2
author: 0G Labs
tags: [0g, tapp, tee, docker, deployment, cli, onchain]
---

# 0G Tapp CLI Skill

Deploy and manage containerized applications on 0G Tapp TEE servers using `tapp-cli`, including on-chain registration in TappRegistry.

## Environment

- **tapp-cli binary**: `/usr/local/bin/tapp-cli`
- **Getting tapp-cli**: check `tapp-cli --version` first — a CVM-era copy in `/usr/local/bin` can be far behind.
  - Linux: the release binary, checked against the release's sums:
    `V=v<x.y.z>; U=https://github.com/0gfoundation/0g-tapp/releases/download/$V; curl -fsSL -O "$U/tapp-cli" -O "$U/SHA256SUMS" && grep ' tapp-cli$' SHA256SUMS | sha256sum -c - && chmod +x tapp-cli`
  - macOS, or Linux with Ledger support: build the CLI alone — `cargo build --release -p tapp-cli` (building the whole workspace fails on tapp-server off Linux); Linux adds `--features ledger`.
- **Server**: `-s <url>` (e.g. `https://<host>:50052 --tls-pin 0x<node pin>` remotely; `http://127.0.0.1:50051` or the socket on the node). There are MANY tapp servers; always pass `-s` explicitly.
  - `https://` works too (tapp-cli ≥0.8.0): certificate checked against system CAs; add `--insecure` (long-only — `-k` is taken) for a self-signed cert, which encrypts but does not authenticate.
  - tapp-server ≥0.8.0 serves a **native TLS listener on :50052** (`[server] tls_bind_address`, per-boot in-memory self-signed cert): `https://<host>:50052 --insecure` is the encrypted management path from first boot. Prefer it over plaintext :50051 for anything remote — docker-login sends a registry token, start-app sends env/mount secrets. IP or domain in the URL both work (the cert is never read).
  - Honest limits: `--insecure` defeats **passive observers only** — an active on-path attacker can terminate TLS, read and relay. Since tapp-server 0.9.0 signatures cover the request body, so it cannot rewrite a signed request, but it reads everything (registry tokens, env/mount secrets). When that matters, pin the peer with `--tls-pin <SPKI sha256, hex or sha256//base64>`.
  - **Getting a trustworthy pin needs no out-of-band channel** (server ≥0.8.0): the node has a **common signer** (generated per boot; every app signer derives from it), the :50052 TLS key derives from it too, and `get-evidence` **without --app-id** returns the node's own evidence whose `runtime_data.tls_public_key` is that key's SPKI sha256 — Intel-signed, so it survives a hostile channel. Flow: `get-evidence` (any channel) → verify the quote → `--tls-pin 0x<tls_public_key>` for all management calls. A MITM can relay evidence but cannot forge the key inside it, and its own cert then fails the pin.
  - **`--attest-connection`** (tapp-cli ≥0.12.0, server ≥0.12.0; global, `https://` only; **requires `--tls-pin <the node's pin>`**, refused with `--insecure`): verifies the node's evidence **over the connection the command then uses** and refuses unless `runtime_data.tls_exporter` is that connection's TLS 1.3 exporter and `runtime_data.tls_public_key` the key the connection was made with. The pin says *which* node (anyone can run a genuine one); this proves the connection ends in that node's TEE — a copy of the key elsewhere, relaying our challenge to the real node, fails it. Needs the AS pinned (`TAPP_AS_PUBKEY`; `TAPP_AS_ENDPOINT` defaults to `https://tappscan.0g.ai:50004`) or on this machine (`TAPP_AS_ENDPOINT=127.0.0.1:50004`, no pin — an AS of your own elsewhere through an SSH tunnel); refuses any other unpinned AS, your own included. One AS call per connection (`start-app` opens several; all must reach the same node); a connection never re-dials (a break fails the command). Use it for commands that send secrets (`start-app` env/mounts, `docker-login`). Covers the :50052 listener only; for an app's own endpoint see `verify-app --endpoint` and app-tls below. The node's pin changes when its tapp-server restarts (the :50052 key derives from a per-process signer): re-read it from the node's evidence.
  - Two limits of that bootstrap: (1) it proves "a genuine TDX node with this measurement", **not** "the node at this address" — an attacker running their own genuine node could redirect you to it; it defends interception, not redirection (on-chain anchoring of the common signer is the follow-up). (2) The pin is **boot-scoped**: a node reboot rotates the common signer and the TLS key with it, so a stale pin fails closed — re-fetch evidence after any reboot.
  - tapp-server ≥0.7.1 defaults `bind_address` to **loopback** when the config omits it. CVM images bake an explicit `0.0.0.0:50051` (teeUrl/evidence fetching and remote claim need it), so image nodes are unaffected — the loopback default bites hand-rolled configs. "Connection refused from outside, works on the host" means the config omits `bind_address`.
- **Auth**: private key via `-k` flag or `TAPP_PRIVATE_KEY` env var — or, for a key held elsewhere (Ledger, Fordefi/MPC, someone else's hardware wallet), `--external-signer 0x<address>` / `TAPP_EXTERNAL_SIGNER` (tapp-cli ≥ 0.10.0), plus `--ledger` for a Ledger on this machine or `--fordefi` (tapp-cli ≥ 0.11.0) for a Fordefi vault reached through the 0g-fordefi-signer service. **Before any owner-level job, follow "Signing with a key held elsewhere" below** — it starts by asking the owner where the key is. Read-only commands (`get-tapp-info`, `get-service-status`, `get-app-info`, `get-app-key`, `get-evidence`, `list-apps`, `verify-app` direct mode) need no signer.
- **TappRegistry (testnet)**: proxy `0x2Ce80374318B1d7Fb3345724457a182E0ad165c9`, RPC `https://evmrpc-testnet.0g.ai`, chainId `16602`. See `contract/CONTRACTS.md`.
- **TappRegistry (mainnet)**: proxy `0x54874F536301c993922Dd95097e3902e7FBfe612`, RPC `https://evmrpc.0g.ai`, chainId `16661`. Min stake: the registry's `minStakeAmount()`, 10 OG since 2026-10-28 (0.1 OG before; testnet 1 OG; read it with `cast call <registry> 'minStakeAmount()(uint256)'`), withdraw lock 7 days. Upgrades go through a 1-day TimelockController (`0xD070792b1dB64F858ACE3E5443f2d21c0edE0BAc`) — see `contract/CONTRACTS.md`.
  - An older deployment `0x95a0BF4148b30F6F8D86870534c51df46Da5511c` is **superseded** — no `version()`, and `getNode` returns 3 fields instead of 5. Some long-lived apps (testnet sandbox provider / attestor) are still registered there, so you may still have to query it; just don't put anything new on it. Tell them apart with `cast call <proxy> "version()(string)"` — a version (`"0.2.0"` on both networks now) = current, revert = old.
- **Short flags**: `-s` = `--server` and `-k` = `--private-key` (both global). The earlier `-s` collision is **fixed** — the formerly-clashing subcommand flags (`--stake-wei`, `--service`, `--service-name`, `--signature`, `--chain-id`) are long-only now, so `-s` always means `--server`.

## Keys & servers — read this first

Each server has an **owner** address. From tapp-server v0.3.0, canonical images boot **UNCLAIMED** — owner-level RPCs are rejected until someone calls `claim-config`.

- **Unclaimed server**: `get-tapp-info` shows empty Owner. Must run `claim-config` first before any owner-level op.
- **Server ops** (start/stop/login/get-*): key must be the **server owner** (or whitelisted). Wrong key → `PermissionDenied`.
- **On-chain** (`register-onchain` etc.): the SAME `--private-key` is used to BOTH auth the `--server` AND sign+pay the tx. So it must satisfy **three things at once**: server-authorized + the app's on-chain owner + funded (stake + gas). If they can't be the same address, do the on-chain part with raw `cast send` (see below) using the funded owner key, bypassing `--server`.
- **Find a server's owner**: `tapp-cli -s <server> get-tapp-info` (read-only; prints `Owner Address`, empty = unclaimed). Then match the key whose address equals it.
- Convert a key → address: `docker run --rm --entrypoint cast ghcr.io/foundry-rs/foundry:latest wallet address 0x<key>`, or if you have `cast` installed locally: `cast wallet address 0x<key>`.

Record which key maps to which server/owner in memory — it changes per deployment.

## Core Commands

Applications can call the **Unix-socket-only `ResolveAppIdentity` RPC** (server
≥0.11.1) to query the configured Scan with its claim-time TLS pin. Supply
`chain_id`, `registry_address` (TappRegistry), and `app_id`; no separate Scan URL
or pin belongs in the application's configuration. This has no CLI command.
It returns registered node signers and app TLS SPKI pins with observation times
and local acceptance deadlines. Node signers are not stable KMS service signers;
business URLs and service authorization remain the application's responsibility.
See [`docs/APP_IDENTITY.md`](../../../docs/APP_IDENTITY.md) for the wire contract.

```bash
tapp-cli -s <server> -k 0x<key> docker-login -r <registry-host> -u <user> -p <password>
  # or DOCKER_PASSWORD=<password> instead of -p (tapp-cli ≥0.12.0; ≤0.11.2 ignores the variable)
tapp-cli -s <server> -k 0x<key> start-app -f docker-compose.yaml --app-id <id>   # async → task-id
tapp-cli -s <server> -k 0x<key> start-app -f <compose> --app-id <id> \
  --register-onchain --rpc-url <rpc> --contract 0x<reg> --stake-wei 1000000000000000000
  # ↑ syncs the chain BEFORE start (pulls+measures first, txs confirm, THEN containers start);
  #   --stake-wei only when this run registers the app or adds a node (tapp-cli ≥0.12.0;
  #   ≤0.11.2 demands it even for updates — pass it, nothing is staked then);
  #   ONE command for first deploy / restart / machine swap / upgrade. Writes nothing if in sync.
  #   Each node's record = what THAT node runs: rewrites only this node's compose + mount
  #   files (override where they differ from the app default); never another node's, so a
  #   rolling upgrade stays consistent node by node. App declaration (compose/images) follows
  #   only in a single-node app; multi-node → `update-onchain` once all nodes run the new
  #   code. Mount files are always the node's own override. Each rewrite resets addedAt.
  #   New images on one of several nodes → warning only (images are per-app on chain;
  #   pin by digest in compose to cover them per node). Signer: not registered→registerApp;
  #   already a node→fix record if needed; absent + exactly ONE other node→updateNode REPLACING
  #   it (restart re-derives the signer); absent + several→addNode — pass --old-signer 0x<addr>
  #   to replace one (a stated one that is not a node is an ERROR). --add-node = scale out
  #   Signer-keyed apps (0g-sandbox vouchers): restart with --add-node, settle, then remove the old node
  #   (a one-node app would otherwise treat the new signer as a replacement).
  #   Requires a server with measure_only support; older servers → CLI aborts ("Server did not return measurements").
  #   Server ≥0.11.1 skips TLS/KMS derivation during measure-only, so preflight can
  #   return measurements before registration even when TLS uses KMS.
tapp-cli -s <server> -k 0x<key> get-task-status --task-id <task-id>
tapp-cli -s <server> -k 0x<key> stop-app --app-id <id>
tapp-cli -s <server> -k 0x<key> stop-service  --app-id <id> --service-name <svc>  # flag is --service-name
tapp-cli -s <server> -k 0x<key> start-service --app-id <id> --service-name <svc> [--pull]  # --pull: pull the image first
tapp-cli -s <server> -k 0x<key> get-app-container-status --app-id <id>
tapp-cli -s <server> -k 0x<key> get-app-info --app-id <id>        # compose/volume/image hashes the server holds
tapp-cli -s <server> list-apps                                   # list all apps on this server (no key needed)
tapp-cli -s <server> -k 0x<key> get-app-logs --app-id <id> --service <name> -n 100  # app's docker compose logs
tapp-cli -s <server> get-app-key --app-id <id>                  # local node secp256k1 PUBLIC key and Ethereum address
tapp-cli -s <server> get-app-csr --app-id <id> --domain api.example.com --out my.csr  # v0.6.0+, PUBLIC (TCP, no key)
tapp-cli -s <server> -k 0x<owner> set-app-cert --app-id <id> --cert fullchain.pem    # v0.12.0+, OWNER: a CA cert for the app's own names; app-tls serve takes it up, no restart
tapp-cli -s <server> get-app-cert --app-id <id>                                       # v0.12.0+, PUBLIC: the installed one
tapp-cli get-app-cert --from https://<host>:443 --domain api.example.com --out fullchain.pem  # the chain an endpoint presents (to install on another node)
AS="--as-endpoint https://tappscan.0g.ai:50004 --as-pubkey 0x<AS pin, docs/TAPPSCAN.md>"   # always give both: see --as-endpoint below
tapp-cli -s <server> verify-app --app-id <id> $AS [--policy-ids <id>]                    # direct: AS-verify this node's evidence+quote, show attested values (no chain)
tapp-cli verify-app --app-id <id> --rpc-url <rpc> --contract 0x<reg> $AS [--relay <scan URL>] [--policy-ids <id>]  # chain: verify all nodes + reconcile vs on-chain
tapp-cli verify-app --app-id <id> --rpc-url <rpc> --contract 0x<reg> $AS --endpoint https://<host>:<port>  # the app's own endpoint (app-tls serve in front): evidence bound to this connection + reconciled; exit 0 = connection ATTESTED (needs the AS pinned)
tapp-cli -s <server> -k 0x<key> get-tapp-info                     # server version + Owner Address (no key needed)
tapp-cli -s <server> -k 0x<key> prune-images [--all]              # delete UNUSED images (--all removes all unused, not just dangling)
tapp-cli -s <server> -k 0x<key> get-service-logs -f <file> [-n 100] [--download-full] # tapp-server's own logs (-n limits lines; no -f lists files; --download-full = whole file)
tapp-cli -s <server> -k 0x<key> docker-logout [-r <registry>]    # no -r: the one registry it is logged in to (server ≥0.12.0; refused if several); ≤0.11.1 always docker.io
```

### verify-app: what is checked where (v0.9.0+)
- **AS** (`--as-endpoint`): quote signature chain, TCB, event-log replay → `AS : quote ✓ ; tcb_status=… ; event log replays ✓`. That is all the AS is trusted for.
- **Boot chain — compared locally**, like tappscan: the AS's signed token vs the **published reference values** (`0gfoundation/0g-tapp@dev:verifier/reference-values`, pinned to the commit, cached in `~/.cache/tapp-cli/reference-values/<commit>`; or `--reference-values <dir>`) → `boot chain : ✓ gcp/uki/v0.8.0/dev` names the image; `✗ matches no published image` prints the measured digests in reference-value JSON plus the closest set. Publishing a reference file is enough — nothing to register on the AS. `--policy-ids` is optional and only adds the AS policy's own verdict.
- **`--contract`+`--rpc-url` = the registry**: reconciles runtime events vs the chain → `reconcile : signer✓ compose✓ volumes✓ image✓ owner✓`, and requires the tapp events to replay. The **owner** check (v0.3.0+) compares the `claim_config` event's owner against the on-chain app owner (`✗` = hijacked/mismatched, or claim events that contradict each other → Result ❌; `?` = no claim_config event, so the owner is not checked (the owner line says ⚠️) → exit 2). No `--contract` → owner/compose/images printed as attested.
- **Closed node ports** (#141): a node that does not answer on its teeUrl is fetched through its registry's scan relay automatically (`evidence : … relayed by …`; hidden `--relay <url>` overrides). tapp-cli ≥0.11.2 relays through the current scans by default; ≤0.11.1 relays through scan URLs that are no longer current, so there pass `--relay <this network's scan URL>` (chain mode): mainnet `https://tappscan.0g.ai`, testnet `https://tappscan-testnet.34-122-75-6.sslip.io`. Transport only — each quote must echo our random challenge (`fresh : ✓`), else FAIL; a quote echoing a different challenge fails either way.
- **`kms : <urls>`** (v0.6.0+) lists the KMS cluster the node draws key material from, one per line, with a warning on any plaintext `http://` entry (those nodes' identity cannot be checked). `none configured` means exactly that — not that it was checked.
- **Post-quantum transport** (server ≥0.12.0 + a matching 0g-kms): KMS answers come hybrid-encrypted (secp256k1 + ML-KEM-768). A `KMS_ANSWER_ECIES` warning in the server log means a KMS node still answers in ECIES alone; once every node in `--kbs-urls` is upgraded, `[kbs] require_hybrid = true` in config.toml refuses that. Details in `docs/KMS.md` (Post-quantum transport).
- The deployed clusters per network (mainnet/testnet endpoints for `--kbs-urls`, group pubkeys — **same app_id `0g-kms`, two different masters**), the derivation namespaces, and the authorization model are in `docs/KMS.md`. Pointing a consumer at the wrong network's cluster silently derives every key from the wrong master.
- **`tls key : <sha256>  (sha256 of the public key, attested)`** (v0.4.0+) appears in both modes when the app has a TLS key, followed by the `openssl s_client | … | openssl dgst -sha256` one-liner for comparing it against a live endpoint. Line absent = no TLS key derived, which is normal, not a failure.
- **Typed identities and commitments** (tapp-server ≥0.11.1, tapp-cli ≥0.11.1): `runtime_data.identities` records explicit node/app/TLS algorithms and provenance; `key_commitments` records generic KMS commitments. A malformed typed declaration is rejected for identity use without changing legacy node parsing. See `docs/APP_IDENTITY.md` for the fixed commitment and proof extension boundary.
- **Legacy `kms key : <address>  material <hex>`** (legacy schema compatibility): address entries read from `runtime_data.kms_keys`.
  - Shown only when the node's evidence can be believed: AS-verified quote, made for this request, its signer (chain mode), event log replays, platform passes, a published production image (or values unavailable). A **dev image does not count** (its operator has a shell in the TD). Otherwise `kms keys : N not shown — <why>`.
  - A material with more than one key attested (across nodes, or within one node) → `✗ kms keys : more than one key is attested for material …` and `kms keys disagree ❌` (exit 1), in both modes. The KMS gives one key per app and material, so a node holding another got it elsewhere (another KMS cluster, a substituted answer). Agreement only shows the nodes share a cluster.
  - Each key's `get_secret_resource` event records the KMS node that answered (`kms_url`) and whether that connection was checked against attestation (`kms_attested`). Never checked (no verifier, or a KMS node over plain http) → `⚠️ N of these taken while this node did not check the KMS against attestation …` and `kms keys from an unchecked KMS ⚠️` (exit 2). The KMS is the owner's choice either way: compare `kms_url` and the node's `verifier`/`kms` lines (the latest settings only) with `docs/TAPPSCAN.md` / `docs/KMS.md`.
  - A listed key no event of the app names → `✗ N of these named by no get_secret_resource event of this app` (exit 1): runtime_data names no app, so such a key is another app's.
  - `+ N more taken this boot that only the event log names` = keys runtime_data does not list (a restarted tapp-server that could not read its log back); compared all the same.
  - No legacy lines = no `kms_keys` declarations were found. Typed identities and commitments are reported separately; their absence cannot be inferred from the legacy output.
  - Direct mode also fails a quote that echoes a different challenge (`fresh : ✗`).
- With `--policy-ids`: `AS policy : ear.status=…` and `boot-chain : ✓ (executables=3, matches policy reference)` / `✗ (executables=33, ...)` / `?` (`executables` is the AR4SI claim: **3** = approved boot chain, **33** = unrecognized).
- **`--as-endpoint`** picks the Attestation Service. tapp-cli ≥0.11.2 defaults to `https://tappscan.0g.ai:50004`; ≤0.11.1's built-in default is a host that is no longer current, so there pass it explicitly. With the default AS always pass `--as-pubkey` (below). The AS is network-agnostic: the mainnet scan's AS verifies testnet nodes too. **It speaks TLS now**, and a bare `host:port` still means plaintext — so an endpoint that moved to TLS must be given with its scheme or the connection fails as an h2 protocol error.
- Deployed verifier instances (explorer URLs per network incl. mainnet, the attested instance's trust-anchor URL+pin, the AS endpoint) are registered in `docs/TAPPSCAN.md` — the explorers are `https://tappscan.0g.ai` (mainnet) and `https://tappscan-testnet.34-122-75-6.sslip.io` (testnet).
- **`--as-pubkey 0x<sha256>`** (or env **`TAPP_AS_PUBKEY`**; `TAPP_AS_ENDPOINT` for the endpoint) pins the AS's TLS key. The AS is a TEE with a self-signed certificate, so this **replaces** CA validation rather than adding to it. Without it anyone on the path can hand back any verdict: verify-app prints a warning and the result is capped at ⚠️ (`AS unauthenticated`). **Exceptions:** an AS on this machine (`--as-endpoint 127.0.0.1:50004`, e.g. the self-hosted trustee of 0g-tapp-verifier `tdx-boot-chain/`) needs no pin anywhere. An AS you name elsewhere (any host but the default's), unpinned, is shown by verify-app with a printed reminder that this trusts the network path to it, not capped at ⚠️ — but nothing is sent on it: `--attest-connection` refuses it and `--endpoint` does not say ATTESTED. Tunnel a remote AS of your own to this machine. Current value: in `docs/TAPPSCAN.md` — the same key that scan serves, since both are the same tapp app; it changes when that TEE restarts.
- **dev images** match as `⚠️ dev image …` (they can carry an SSH key), never ✅; on mainnet (chain 16661) they fail ✗, as in the scan's verdict.
- **`platform :`** — from the AS token: TD **DEBUG on → ✗** (host can read TD memory), TCB **Revoked → ✗**, TCB `OutOfDate`/`SWHardeningNeeded`/… → ⚠️ (clouds lag Intel; advisories listed), `UpToDate` + debug off → ✓.
- **Exit status**: 0 clean, 1 failure (reconcile FAIL, event log not replaying to RTMR3, direct mode's challenge not echoed, a relayed connection, contradicting claim events, an app or anchors resumed differently, kms keys disagreeing, unpublished image, dev image on mainnet, platform ✗), 2 passed with warnings (unpinned AS, dev image off mainnet, lagging TCB, values unavailable, kms keys taken while the KMS was not checked against attestation, no claim_config event, a quote not proven fresh (chain mode), claimed config not carried over or unreadable, anchors resumed differently earlier this boot, direct mode over TLS with evidence naming no connection or a node whose boot chain was not checked). Point it at a self-hosted local AS (e.g. `127.0.0.1:50004`, see the `verifier/0g-tapp-verifier` submodule) to use RVPS-backed reference values.
- **Policy ids** — two formats depending on build mode:
  - **canonical** (v0.3.0+): `0g-tapp-<boot_format>-<version>-<env>` (e.g. `0g-tapp-grub-v0.3.0-dev`). Reference values at `verifier/reference-values/<boot_format>/<version>/<env>.json`.
  - **custom** (per-owner): `0g-tapp-<boot_format>-<version>-<env>-<owner>`. Reference values at `.../env/<owner>.json`.
  - Must be registered on the AS first (stored as `<id>_cpu`); use `verifier/register-shared-as.sh <boot_format> <version> <env> [owner] [as-endpoint]`.
  - **Images built before the cloud dimension was dropped** keep the older `0g-tapp-<cloud>-<boot_format>-…` ids and `<cloud>/<boot_format>/…` paths; those stay registered, so a node on such an image still verifies with its original policy id. New builds are cloud-free — one image now boots on GCP, Alibaba Cloud and bare metal with identical measurements.
- Note: `ear.status=affirming` also needs platform TCB `UpToDate`; `executables=3` alone (boot chain matched) is the boot-chain conclusion independent of TCB.

### Claim ownership (v0.3.0+, canonical images)
```bash
# Must run before any owner-level op on a freshly booted canonical image:
tapp-cli -s <server> -k 0x<key> claim-config                                # claim owner only
tapp-cli -s <server> -k 0x<key> claim-config \
  --kbs-urls "https://kms-1:9443,https://kms-2:9443" \
  --tls-key-source kms                                                       # claim + set KMS + TLS key source
```
- First-come-first-served, exactly once per boot. CLI verifies result end-to-end.
- **Always pass `--kbs-urls`** on a node whose apps use the KMS (FDE volumes, `kms` TLS, secrets): CVM images bake no KMS list (#169 — one image serves both networks). Forgetting it is quiet for FDE: an app in the default `encrypted` mode starts on a RAM directory (lost at reboot), warned only in the server log. KMS nodes themselves claim without it. `--tls-key-source` defaults to `local`.
- No chain is claimed (`--chain-rpc-url`/`--chain-contract` were removed in tapp-cli 0.9.0 and are now rejected; tapp-server 0.9.0 ignores them from older CLIs). A node is not tied to one registry — on-chain commands take `--rpc-url`/`--contract`, so one node can be registered on testnet and mainnet.
- **What to put in `--kbs-urls`**: the deployed cluster endpoints per network are in `docs/KMS.md` — mainnet and testnet both run app_id `0g-kms` but are two clusters with two masters; the doc's group pubkeys are how you check you reached the right one.
- `--tls-key-source local|kms` (v0.4.0+, default `local`) — decides whether app TLS keys survive a restart, see App TLS certificates above. Must be decided at claim time; `kms` on a node with no KMS config, or whose app is not registered on chain, will fail when a cert is requested.
- `--scan-url https://… --scan-pubkey 0x…` (v0.5.0+) — which verifier this node believes about KMS node identity, and its pinned key. Both or neither. See Trust anchors below.

### Trust anchors — which KMS cluster, and which verifier (v0.5.0+)

```bash
tapp-cli -s <server> -k 0x<key> update-trust-anchors \
  --kbs-urls "https://kms-1:9443,https://kms-2:9443" \
  --scan-url https://scan.example --scan-pubkey 0x<sha256 of its TLS key>
```

Owner-only, and **every call is extended into the runtime measurement** carrying the resulting anchors in full — so where a node was ever pointed cannot be hidden. That is what makes these safe to change at runtime; mutable-and-unmeasured would be worse than fixed.

- **Omitted values are left alone**; there is no way to clear one. An empty request is refused rather than measured as a no-op.
- `--scan-url` must be https and must come with `--scan-pubkey`: a URL without a pin is an unauthenticated channel carrying a verdict, which is worse than no verifier at all.
- **Why it exists**: a verifier serves TLS with a `local` key, re-derived every boot, so one verifier restart invalidates the pin on *every* tapp at once. Fixed-at-claim would mean re-claiming the fleet.
- `verify-app` prints the anchors in force and how many times they were revised; `get-tapp-info` prints them even when unset, because "no verifier" means KMS node identity is **not checked** — not that it was checked and passed.

**What the node then does** (v0.5.0+): before fetching key material it pins the verifier against `--scan-pubkey`, asks it for the KMS app's attested keys, and pins the KMS node against that set. No path degrades to unverified — if the verifier is unreachable and nothing is cached, it refuses. A pin mismatch triggers one refresh (a rebooted node has legitimately re-derived its key) then rejects.
- After VM reboot the server is UNCLAIMED again and must be claimed again.
- `start-app` **refuses** a writable bind mount reaching `/run/tapp` (the dir, `/run`, `/`, `/var/run`, or any file in it but the socket): the claimed owner/anchors live there and are re-read on restart. Mount `/run/tapp/tapp.sock:/run/tapp/tapp.sock` only (or `:ro`).
- A tapp-server **process** restart (same boot) keeps the claim: owner, KMS cluster, TLS key source and trust anchors all resume (tapp-server 0.8.1+; before it only the owner did, and the anchors had to be re-applied with `update-trust-anchors` — the symptom is `get-tapp-info` showing no verifier on a node you anchored).

### Request signing (v0.9.0+)
- tapp-cli >= 0.9.0 signs `Method:0x<sha256(encoded request)>:timestamp` with header `x-signature-version: 2` — the signature covers the request body, so a request altered in flight is refused. Window **±10 min**; every signature is **single-use**, and one made before tapp-server last started is refused (the previous process may have used it).
- Against tapp-server < 0.9.0 this shows up as `Insufficient permission for this operation` (old server cannot read v2): add the global flag `--legacy-sign`. Never automatic.
- tapp-server >= 0.9.0 accepts **only** body-bound signatures; legacy `Method:timestamp` is refused ("accepts only body-bound signatures"). Old tapp-cli cannot manage a 0.9.0 node — upgrade it.

### Signing with a key held elsewhere (`--external-signer`, tapp-cli ≥ 0.10.0)

A node's owner is whoever signed its first `claim-config` after boot. Settle how that owner signs **before** starting a job that needs owner signatures — do not guess, and do not ask for a private key the owner has not offered.

**1. Ask the owner:**
1. The owner address.
2. Where its key is: **(a)** a key the operator may use on this machine; **(b)** a **Ledger plugged into this machine**; **(c)** elsewhere — Fordefi/MPC, or a hardware wallet (Ledger, Trezor, …) held by someone else (which one?); **(d)** a **Fordefi vault this machine may use through the 0g-fordefi-signer service**: the operator has the service's URL and a token for it, and the organisation's API Signer is running.
3. For (c): the channel for sending each line to sign and getting the signature back, and whether the holder is available now — each signature must come back within 10 minutes while the command waits.

| Answer | Setup | Each signature |
|---|---|---|
| (a) | `-k` / `TAPP_PRIVATE_KEY` | automatic |
| (b) | `--external-signer 0x<owner>` (or `TAPP_EXTERNAL_SIGNER`) **and** `--ledger` on every command — it has no env var | approve on the device |
| (c) | `--external-signer 0x<owner>` / `TAPP_EXTERNAL_SIGNER` | round trip with the holder |
| (d) | `--external-signer 0x<owner>` **and** `--fordefi` on every command, with `FORDEFI_SIGNER_URL` and `FORDEFI_SIGNER_TOKEN` set | automatic once Fordefi's policy approves |

With both `TAPP_PRIVATE_KEY` and `TAPP_EXTERNAL_SIGNER` set, the external signer is used. `--ledger` or `--fordefi` without an address is refused, and the two cannot be combined.

**2. Tell the holder what is coming.** Each run of an owner-level command is one signature, named in the prompt by its RPC method, then the app (if any) and the node: `StartApp app my-app on 203.0.113.7`. Before starting, send the holder the methods in order so anything else can be refused — e.g. claim + deploy: `ClaimConfig`, `DockerLogin`, `StartApp`, `GetAppContainerStatus`, `GetAppLogs`.

| Needs | Commands (method in the prompt) |
|---|---|
| owner signature | `claim-config` (ClaimConfig; the first one after boot makes its signer the owner), `start-app` (StartApp), `stop-app` (StopApp), `start-service`/`stop-service`, `get-app-container-status` (GetAppContainerStatus), `update-trust-anchors` (UpdateTrustAnchors), `set-app-cert` (SetAppCert), whitelist commands |
| owner, or an address the owner whitelisted | `docker-login` (DockerLogin), `docker-logout`, `get-app-logs` (GetAppLogs), `get-service-logs`, `prune-images`, `withdraw-balance` |
| no signature | `get-tapp-info`, `get-service-status`, `get-app-info`, `get-app-key`, `get-app-csr`, `get-app-cert`, `get-evidence`, `get-task-status`, `list-apps` |

On-chain commands (`register-onchain`, `update-onchain`, `start-app --register-onchain`, …) additionally ask for transactions from the owner address, named by registry function and app.

`start-app --register-onchain` asks in this order: `StartApp … (measure only)`; any registry transaction but the last; `StartApp` itself; the last registry transaction. Tell the holder the StartApp comes **before** that transaction: it is sent the moment the transaction is mined, because a StartApp that arrives minutes later can be refused its volume key (the scan looked for the app on the node first, found nothing, and keeps that for about a minute). If its signature runs out of time while the transaction waits, the CLI asks for a new one after the transaction.

**(b) Ledger on this machine.**
- Needs a tapp-cli built with Ledger support (see "Getting tapp-cli"); a build without it refuses `--ledger` and says so. Linux non-root access also needs Ledger's udev rules.
- Close Ledger Live (one program per device), unlock the device, open the Ethereum app. The account is found by the address among the first 10 accounts of the Ledger Live, BIP44 and legacy paths — no index to pass.
- Each signature: the CLI prints `confirm on the Ledger: <Method> app <app> on <node>`, the signer, a deadline and the text; the device shows the same text. Approve only if it matches and the method is the next expected one.
- A transaction is signed on the device, then checked and broadcast by the CLI. Contract calls need **Blind signing** enabled in the Ethereum app.
- Device errors are translated into what to do (rejected, locked, Ethereum app not open, Ledger Live holding the device, blind signing off, address not on this device): fix it and run the command again.

**(c) Paste, with the holder.**
- The command stops with `signature needed: <Method> app <app> on <node>`, the signer, a deadline, and one line `<Method>:0x<hash>:<timestamp>`. Send the holder **exactly that line** (nothing before or after) and the step it belongs to; leave the command waiting.
- The holder checks the method is the next one on the list — the hash and timestamp cannot be checked by eye — and signs the line as a text message (personal_sign / EIP-191) with the owner account: Fordefi message signing; `cast wallet sign --ledger '<line>'`; `cast wallet sign --trezor '<line>'`. For a hardware wallet pick the account with `--mnemonic-index <n>` and check it first: `cast wallet address --ledger --mnemonic-index <n>` (or `--trezor`) must print the owner address.
- Paste the returned `0x…` (65 bytes). A signature by another account, or over text changed on the way (extra space or line break), is refused with the address it came from — the holder signs again. One that arrives after the deadline is refused and the CLI prints a new line for the same request — send that; no re-run.
- On-chain: the CLI prints the transaction (chain, from, to, value in wei and OG, data, registry function). The holder sends it from the owner address and returns the hash; the CLI waits for it to be mined and checks it is exactly that transaction and that it succeeded.

**(d) Fordefi through 0g-fordefi-signer (tapp-cli ≥ 0.11.0).**
- **Settings.**
  - `FORDEFI_SIGNER_URL`: the service. It must be `https://` with a certificate from a public CA; plain `http://` is accepted only to this machine, for example an SSH tunnel, and never goes through a proxy.
  - `FORDEFI_SIGNER_TOKEN`: this caller's token, made by the service's operator with `python auth.py <name>`.
  - The Fordefi API user's token and P-256 key stay with the service, so never ask for them here. tapp-cli does not read `.env` files.
  - A missing setting, or a plain-http URL to another machine, stops the command before anything is signed.
- **The service's own configuration.** This caller's entry in the service's policy file decides what it may have signed. The README's "With Fordefi" section has a complete entry for tapp.
  - `contracts` must list the TappRegistry for the chain, as `chain_id:0xaddress`. Otherwise every on-chain call is refused with `403 … is not one of <caller>'s contracts`.
  - `functions` must include the registry function the command calls. Otherwise `403 … is not one of <caller>'s functions`. The README's entry leaves out `transferAppOwnership`, so `transfer-app-ownership` is refused until the operator adds it.
  - `max_value` must cover the stake of `registerApp`/`addNode`. Otherwise `403 … max_value`.
  - `max_fee` (default 0.1 OG) caps gas × gas price. `403 … max_fee` means the gas price rose past it.
  - `messages` must admit tapp's `Method:0x<hash>:timestamp`, for example `[A-Z][A-Za-z]+:0x[0-9a-f]{64}:[0-9]{10}`. Otherwise every request signature is refused with `403`. `--legacy-sign` needs a pattern that also admits `Method:timestamp`.
  - `401` means the service does not take this token.
  - Only the service's operator can change these. Report the `403` text to them; do not retry.
- **The chain.** 0G mainnet is built into Fordefi. Any other chain (testnet) must first be added to the Fordefi organisation as a custom chain. Otherwise the request is refused with `502`, and the CLI points at the chain when Fordefi's reason names it as `evm_<chain id>`.
- **Funds.** The vault is the sender: it pays the gas, and the stake of `registerApp`/`addNode` (at least the registry's `minStakeAmount()`).
- **Each signature.**
  - The CLI prints `signing in Fordefi: <Method> app <app> on <node>`, the signer, the service, a deadline and the text.
  - It then asks the service for a signature and follows the Fordefi request's state. Approvers see it noted `0g-fordefi-signer: <caller>: tapp-cli: <Method> app <app> on <node>`; a transaction, `… tapp-cli: <registry function> app <app>`.
  - It goes on once the vault has signed and the signature recovers to the owner. A signature from another vault is refused, because the service signs with another vault than `--external-signer` names.
- **States.**
  - `waiting for approval` is Fordefi's policy, and approvers act in Fordefi. The 10-minute deadline still applies: after it, the CLI aborts the request and makes a new one for the same request, until one is signed or the command is stopped.
  - Staying at `approved` means the API Signer has not signed; check that it is running.
  - `ended aborted`, `ended error_signing` or any other end state stops the command. Run it again once fixed.
  - A `4xx` other than 408/429 while following a request (a revoked token, say) stops the command. Network errors, 408, 429 and `5xx` are retried, each distinct error printed once.
  - Ctrl-C leaves the Fordefi request open: tell the holder to reject it in Fordefi. So does a create that got no answer or a server error; the error ends with `Fordefi may have made the request all the same: reject any request noted "… tapp-cli: <what>"`.
- **On-chain.**
  - The CLI sets the gas, the gas price and the nonce (the account's next). The vault signs without broadcasting.
  - The CLI checks the signed transaction (signer, chain, contract, data, value, gas, gas price, nonce), then broadcasts it and waits for it to be mined.
  - Fordefi may raise the gas limit (it adds a quarter when its simulation finds the limit tight). Up to half as much again as the limit asked is taken, with `Fordefi raised the gas limit to …` in the output. It costs a little more, as 0G charges at least 80% of a gas limit. The gas price must be the one asked for.
  - A request not signed within 30 minutes is aborted.
  - `its nonce is …, but the account's next is now …` means another transaction from the vault was sent while this one waited for approval. Nothing was sent; run the command again.
  - Any `Fordefi returned a transaction that is not the one asked for` leaves that transaction signed but unsent. It stays valid until the vault's next transaction uses its nonce, which rerunning the command does; when the nonce is already used, the error says so.
  - Fordefi simulates later transactions as if that one had been sent, so rerunning the same call can fail there: a second `removeNode` of an app's last node gives `Transaction was reverted by the contract: execution reverted: not app owner`. If the signed transaction is the right one, push it instead (Fordefi `POST /api/v1/transactions/<id>/push`, or broadcast its raw transaction).
- **Security.** Whoever holds a token can have the vault sign whatever that caller's entry and Fordefi's policy let through, which within the entry is the owner's authority over the vault's apps — and, if the entry lists `transferAppOwnership` (the README's does not), handing them to another address. Keep tokens off shared machines, and do not give the service's API user a policy that auto-approves everything.

### The node has no data disk (apps will not start)

The data disk (mounted at `/var/lib/tapp/disk`, server ≥0.10.0) holds the app volumes and nothing
else (`start-app` refuses a compose mounting it writable — a guard against mistakes; a privileged container can still reach it), and `tapp-server` does not start without it — the rootfs is a RAM overlay, so anything written there is
lost at reboot. `/data` is not the data disk: it is the runtime volume (container storage, tapp-server's
logs, absolute `/data/...` binds), encrypted per boot and **empty after every reboot** — so after a
reboot there are no logs of the previous boot on the node. A node
that could not pick a data disk by itself says so **on the console** (serial log on a cloud),
naming the disks it saw. Cloud scratch disks are excluded, so a GPU machine type with one
attached data disk provisions itself; a host with several genuine spare disks does not, and the
intended disk must be labelled beforehand on any machine with a shell:

```bash
mkfs.ext4 -L tapp-data <device>
```

The label is the contract — a disk carrying it is used on every boot with no guessing, and one
already holding ext4 is adopted by relabelling, never reformatted. Combine several disks (LVM or
RAID) and label the result if they should act as one.

### Server health & whitelist
```bash
tapp-cli -s <server> get-service-status [-n 50]                   # server health + systemd journalctl, -n lines (no key needed)
tapp-cli -s <server> -k 0x<key> add-to-whitelist --address 0x<evm-addr>    # authorize another address to manage this server
tapp-cli -s <server> -k 0x<key> remove-from-whitelist --address 0x<evm-addr>
tapp-cli -s <server> -k 0x<key> list-whitelist                    # list all authorized addresses
```

### Signing & verification
```bash
tapp-cli sign-message -k 0x<key> -m "hello"                      # sign a message; returns hex + base64 signature (-k AFTER the subcommand)
tapp-cli verify-signature -m "hello" --signature 0x<hex> --public-key 0x<64-byte uncompressed pubkey>  # verify a signature (not an address)
```

### Socket-only commands — key material (v0.4.0+)
```bash
tapp-cli -s /run/tapp/tapp.sock get-app-secret-key --app-id <id> [--json]              # TEE-derived secret key
tapp-cli -s /run/tapp/tapp.sock get-secret-resource --app-id <id> [--material <hex>] [--key-version 1|2]   # KMS-derived secret
tapp-cli -s /run/tapp/tapp.sock get-app-tls-cert --app-id <id> \
  [--out-key key.pem --out-cert cert.pem]                                              # TLS key + cert (see below)
```
These three hand over **private key material** and from v0.4.0 are served **only on the Unix socket**. Over TCP — including `http://localhost:50051` and `host.docker.internal:50051` — they return `PermissionDenied` ("served only on the tapp Unix socket"). Before v0.4.0 any host that could reach `:50051` could pull any app's private key; that is now closed.

`get-secret-resource` (tapp-cli ≥0.11.1, tapp-server ≥0.11.1) prints opaque secret bytes, `commitment_scheme`, the canonical Poseidon commitment, and the explicit measurement result. It does not infer an address or signing algorithm. Stable secp256k1 applications use the socket-only `GetAppSigner` RPC with fixed hex(`provider`) material; TLS uses its own P-256 typed identity. Both typed identities refer to the same commitment format in runtime data and the replayed event log. Take generic keys **once per boot** and keep them in memory. Every verification carries the whole event log and the AS refuses past 4 MiB (#183): tapp-server ≤0.11.1 adds a 1–2 KB event for every retrieval; ≥0.11.2 adds about 0.5 KB once per key per boot (a repeat adds nothing unless it is the first over an attested KMS connection), so only the number of distinct keys grows the log. `--material` must be hex of at most 256 bytes (`INVALID_ARGUMENT` otherwise). Legacy server snapshots additionally returned inferred secp256k1 address/public-key fields, now reserved.

`--key-version 2` (tapp-cli and tapp-server ≥0.12.0, a KMS cluster with version-2 keys) asks for the material's **version-2 key**: derived from the KMS's BLS master and its symmetric master K together, so a quantum computer cannot recompute it from the KMS's public key. It is a **different key** from version 1 (the default, as before) — an app moving data takes both: decrypt with 1, encrypt with 2. Its commitment scheme is `poseidon-bn254-4-v2`; evidence may carry one commitment per material and scheme. Fails when the KMS has no version-2 keys yet; an older tapp-server answers version 1, which the CLI refuses. Identities (`GetAppSigner`, KMS TLS) stay on version 1. See docs/KMS.md "Version-2 keys".

- `-k` is **not** needed: reaching the socket *is* the authorization. Anything that can open the socket can read every app's secrets, so never bind-mount it into an untrusted container.
- A container that needs them mounts the socket's directory, read-only, instead of using `extra_hosts`:
  ```yaml
  volumes: [ "/run/tapp:/run/tapp:ro" ]
  ```
  Not the socket file on its own: tapp-server makes a new socket when it restarts, and a file bind-mounted alone stays the old one (connection refused) until the container restarts. Harmless for a one-shot fetch at start, fatal for anything resident such as `app-tls serve`.
- ⚠️ **When upgrading a node to 0.4.0**, any app still fetching keys over `host.docker.internal:50051` breaks — switch its compose to the socket mount first.

### App TLS certificates (`get-app-tls-cert`, v0.4.0+)

Returns the two files a normal TLS server wants (`key_pem` + `cert_pem`), plus a `csr_pem` for reissuing elsewhere and `public_key_sha256` (sha256 of the SubjectPublicKeyInfo). P-256; self-signed unless `ca_url` is set in config.toml.

The point is the binding, not the issuer: `public_key_sha256` is committed to by the quote's `report_data`, so a client compares the key it was handed during the handshake against attested evidence. A self-signed cert is not weaker for a client that does that check — the issuer only matters to clients using a system trust store (browsers).

`key_source` in the response says where the key came from, which decides whether it is pinnable:
| | derivation | survives restart? | statement |
|---|---|---|---|
| `local` (default) | from this CVM's signer | **no** — signer is re-derived per boot | "this exact TEE instance" (strongest) |
| `kms` | from `(app_id, "tls")` at the KMS | yes, and identical on every node | "some TEE of this app" |

Pick at claim time with `claim-config --tls-key-source local|kms`, or `tls_key_source` under `[server]` in config.toml. `kms` additionally needs the app registered on chain and the cluster reachable.

**Certificate from a public CA** (v0.6.0+): `get-app-csr` returns a signing request for a domain you choose. Unlike `get-app-tls-cert` it is **public** — a CSR carries only a public key, a name, and a proof of possession, all of which the certificate publishes anyway — so it works over TCP with no socket and no key. **The app need not exist yet**: the key derives from the app id, so the certificate can be issued before anything is deployed. Feed it to any ACME client in CSR mode (`lego --csr my.csr --http`), then serve the issued cert with the key the sidecar fetches. Requires `kms` in practice — a `local` key changes every boot and each reboot means another issuance, which Let's Encrypt's rate limits refuse.

**For clients that must know their connection ends in the app's TEE** (not just that the endpoint holds an attested key — a copy of the key passes that), use **`app-tls serve`** in front of the app instead (`docs/APP_TLS.md`, "Bound to the connection"): it terminates TLS 1.3 with the app's key (never written to disk), serves `/.well-known/tapp-evidence?nonce=<hex>` bound to the asking connection, and forwards the rest to the app over the compose network (`--upstream http://web:8080`, `--upstream-http2` for gRPC; no WebSocket yet). The app publishes no port of its own. Needs tapp-server ≥0.12.0 (older: app-tls answers 502). If tapp-server restarts on its own (crash, manual restart) a `local` key changes and bound clients are refused until the app is restarted (a `kms` key never changes, but an app started after the restart waits for it until `update-node-onchain` puts the new signer on chain). **The app's own domain names** (env `APP_TLS_DOMAINS`): app-tls also presents a CA certificate for them (by SNI; same key), replaced without a restart — ordered and renewed by itself with `APP_TLS_ACME=true` (TLS-ALPN-01 on its port: each name must point at this node, 443 reachable; renews at 1/3 lifetime left; backoff 5 min → 6 h), or installed by the owner (`set-app-cert`, polled every minute; must carry the app's key and verify for every name; then it replaces whatever is presented — installing is the owner's call; one not valid yet is retried each minute). `APP_TLS_CERT_CACHE` (on the app's volume) re-presents it after a restart. ACME account: `kms` app → KMS-derived (`acme-account`; logged URL → CAA `accounturi`), `local` → per-process throwaway or `APP_TLS_ACME_ACCOUNT_KEY` (from `.env`). One name over several nodes: order on one, `get-app-cert --from` + `set-app-cert` on the others. Limits: idle 5 min, silent 30 s, client taking no bytes 60 s, one HTTP/2 answer given no room 5 min, 4096 conns × 100 HTTP/2 streams, 4096 forwarded to the app at once (wait ≤10 s, then 503 + Retry-After), at most 512 conns and 512 forwarded per client IP (IPv6 /64), 16 evidence at a time and 2 per connection (wait ≤5 s, then 503 + Retry-After); client `Forwarded`/`X-Forwarded-*`/`X-Real-IP` are dropped. Caveat: any container on the node that mounts the tapp socket can forge the binding for any app — mount it only where you trust it as much as the app. app-tls also does `get-app-tls-cert` with tls-init's flags; not yet published, build from `docker/app-tls/`. Check with `verify-app --endpoint`.

**To make an app actually serve HTTPS**, don't hand-roll it — `docs/APP_TLS.md` has a copyable compose using the `tls-init` sidecar, which fetches the cert into a shared volume and exits so an unmodified nginx/envoy just reads two PEM files. Three things bite people: `depends_on: {condition: service_completed_successfully}` is mandatory (else the app starts before the cert exists), the cert must live in a named volume (a `local` key is re-derived every boot), and the TLS port needs opening in the cloud firewall as well as in `ports:`.

### Waiting for async tasks
`start-app`/`stop-app` return a task-id and run async. Poll until done — do NOT chain `sleep`s (blocked); use an until-loop:
```bash
until tapp-cli -s <server> -k 0x<key> get-task-status --task-id <t> 2>&1 | grep -qiE 'Completed|failed'; do sleep 5; done
tapp-cli -s <server> -k 0x<key> get-task-status --task-id <t>
```
A failed task prints the docker compose `Stderr:` (the actual root cause). A completed task does NOT include pull logs.

## On-chain Commands (TappRegistry)

The node's on-chain `teeUrl` is `--tee-url` when given; otherwise a node already on chain **keeps its recorded value** — only legacy `http://host:50051` auto-moves to `https://host:50052` (tapp-server ≥ 0.8.0). A **replacement** asks the replaced slot's URL for the app's signer: this node's (the restart case) → kept; another signer, or an answer that is not one → derived from `--server`, printed; no answer (e.g. a VPC-private URL seen from outside) → kept with a warning, so replacing a machine unreachable from here (dead, or a hand-over) needs `--tee-url`. A **new** record is derived from `--server` (`https://…` as given; `http://host:50051` → `https://host:50052`); a `127.0.0.1`/socket `--server` then needs `--tee-url`. `:50051` should stay closed to all but the node (#141). A node in the scan's VPC may register a private `https://10.x.x.x:50052` — only the scan reaches it, others verify through the scan relay. To move a `teeUrl`, pass `--tee-url` to `start-app --register-onchain` / `update-node-onchain` (rewritten in place, same signer). Key must be the app owner (see Keys above).

```bash
# Preferred for new deploys: start-app --register-onchain (see Core Commands) registers
# BEFORE containers start and is idempotent. The commands below register a RUNNING app.
register-onchain    --app-id <id> --rpc-url <rpc> --contract 0x<reg> --stake-wei 1000000000000000000 [--tee-url ..]  # 1 0G (testnet min; mainnet min 10 0G)
update-onchain      --app-id <id> --rpc-url <rpc> --contract 0x<reg>                                   # set the app default (for new nodes) to what this node runs
add-node-onchain    --app-id <id> --rpc-url <rpc> --contract 0x<reg> --stake-wei <wei> [--signer-address 0x..] [--tee-url ..]  # -s = new node
update-node-onchain --app-id <id> --rpc-url <rpc> --contract 0x<reg> [--old-signer 0x..] [--new-signer 0x..] [--tee-url ..]
update-trust-anchors --kbs-urls <urls> --scan-url https://.. --scan-pubkey 0x..   # v0.5.0+, owner-only, measured
remove-node-onchain --app-id <id> --rpc-url <rpc> --contract 0x<reg>                                   # -s = node to remove; starts the stake lock (1 day testnet, 7 days mainnet)
withdraw            --rpc-url <rpc> --contract 0x<reg>                                   # after lock elapses; uses -k key to identify caller
withdraw-balance    --app-id <id> --rpc-url <rpc> --chain-id <id> [--recipient 0x..]        # withdraw app balance to owner (or --recipient); no --contract
```
- `remove-node-onchain` accepts `--signer-address 0x<addr>` to provide the signer directly when the node is unreachable (can't connect to `--server`).
- ⚠️ Removing an app's **last** node unregisters the app: anyone may then register the same app_id and take its KMS keys (volume keys, `get-secret-resource` secrets, a KMS-key identity). Before removing the last node, confirm with the owner; to move an app, `update-node-onchain` or add the new node first.
- `update-node-onchain`: new signer auto-fetched from `--server` unless `--new-signer` given; `--tee-url` defaults as above. When that signer is **already a node**, its own record is rewritten in place (how a `teeUrl` moves) — "Nothing to update" if it already matches. Pass `--old-signer` explicitly when replacing a node on a different host.
- **Handing an app over** — only the registry owner transfers; machines are replaced, never transferred (TappRegistry >= 0.2.0):
  1. `transfer-app-ownership --app-id <id> --rpc-url <rpc> --contract 0x<reg> --new-owner 0x<new>` (owner key; `--cancel` withdraws), then `accept-app-ownership --app-id <id> --rpc-url <rpc> --contract 0x<reg>` (nominee key). Two steps because a wrong address would strand the app for good.
  2. On each machine the new owner has claimed: `start-app ... --register-onchain --tee-url https://<new-node>:50052` (+ `--old-signer` if the app has several nodes) — replaces the old node in place via updateNode (stake carried, never zero nodes, works for `encrypted` apps). **Always pass `--tee-url` here**: the old machine's port is normally closed to the new owner, so the probe gets no answer and would keep the old URL.
  - Until a node is replaced, the old machine's owner still gets the app's KMS keys (KMS authorizes by node list). Keys derive from app_id, so they do not change across the hand-over.
  - Live nodes' stake travels with the app; stake already locked stays with the old owner. Acks not invalidated. On a 0.1.0 registry `accept-app-ownership` fails decoding `pendingAppOwner` — the upgrade has not landed.
- app-id is **global & unique** in the registry. `register-onchain` on an existing id → `app already exists`; use add-node/update-node instead.

### Native on-chain subcommands
For `authorizeInvalidator` / `revokeInvalidator`, use the built-in subcommands instead of raw `cast send`:
```bash
tapp-cli -k 0x<owner-key> authorize-invalidator-onchain --app-id <id> --rpc-url <rpc> --contract 0x<reg> --invalidator 0x<addr>
tapp-cli -k 0x<owner-key> revoke-invalidator-onchain --app-id <id> --rpc-url <rpc> --contract 0x<reg> --invalidator 0x<addr>
```

### Raw contract calls (fallback)
For other contract interactions or when the funded owner key isn't the server owner, call the contract directly. **Set gas explicitly** — testnet min tip is 2 gwei, cast's default (1 wei) is rejected (`gas tip cap below minimum`):
```bash
docker run --rm --entrypoint cast ghcr.io/foundry-rs/foundry:latest send 0x<reg> \
  "authorizeInvalidator(string,address)" "<appId>" 0x<SandboxServing> \
  --rpc-url <rpc> --private-key 0x<owner-key> --legacy --gas-price 3000000000
# reads: cast call 0x<reg> "getNodeList(string)(address[])" "<appId>" --rpc-url <rpc>
#        cast call 0x<reg> "getAppInfo(string)((bytes,bytes,bytes[],address,uint256))" "<appId>" --rpc-url <rpc>
```

## Restart + re-sync on-chain

Restart / redeploy / upgrade = `stop-app` then `start-app ... --register-onchain`: it replaces a changed signer and rewrites this node's record to what it now runs, in one go (single-node app: the app declaration too). Multi-node upgrade: redeploy each node, then one `update-onchain` to move the app default.
- Without `--register-onchain` (app already running), re-sync by hand: signer changed (compare `get-app-key` vs `getNodeList`) → `update-node-onchain --old-signer <onchain> --new-signer <current>`; code changed → `update-onchain`.

Always verify after: container status `running` + (for crash-loopers) tail logs.

## Pulling an updated image

By default compose reuses the cached image on restart (no re-pull). To pick up a newly-pushed tag:
- **Preferred**: add `pull_policy: always` to the service in the compose, then restart.
- **Otherwise**: `stop-app` → `prune-images` → `start-app` (forces re-pull). Ensure registry login is valid first.

Confirm the new image landed: `get-app-info` → the service's `Image Hash` (sha256) should change.

## Deploying docker-compose Apps — Key Rules

### What tapp-cli uploads automatically
Scans `volumes:` and uploads sources starting with `./` (files or dirs, recursive). `../` paths are **rejected** (each app is sandboxed under `/var/lib/tapp/apps/<app_id>/`).

### Pitfalls and fixes
1. **`../` mount paths unsupported** → copy the file into the compose dir, use `./`.
2. **`.env` not uploaded** (not in `volumes:`) → mount `./.env:/...:ro` in a service so it uploads; compose then finds it for `${VAR}` substitution. Missing a `${VAR:?}` var → compose fails at interpolation (`required variable X is missing`).
3. **Private-registry images need login** on EACH server. The aliyun `cr_temp_user` tokens are **very short-lived** — `unauthorized: authentication required` on pull means re-`docker-login` with a fresh token. Token is account-wide (works on any server until it expires).
4. **App already running** → `stop-app` before re-deploy. **"already being started"** → a start of that app is still in flight (e.g. waiting for its KMS volume key); `get-task-status` it rather than starting again.

### Data volumes & encryption (FDE servers, 0g-tapp#107+)

Each app gets its **own encrypted volume** (LUKS; key derived per-app by the KMS cluster under the `fde` namespace, stored nowhere), mounted at `<app_dir>/data` before containers start. With a KMS cluster that has version-2 keys (tapp-server ≥0.12.0) the volume is keyed by the version-2 key: new volumes are made so, and an existing one is **moved at the app's next start** (files copied into a fresh volume, old image deleted; needs free disk for a copy of what it holds, else it stays on version 1 with a warning and the next start retries). A volume on version 2 never goes back. Where data lands decides what protects it:

| compose writes to | where it lives | encrypted | survives reboot |
|---|---|---|---|
| named volume (`pgdata:`, plainly declared) | **auto-redirected into the encrypted volume** | ✅ | ✅ |
| `./data/...` bind mount | encrypted volume (explicit path control) | ✅ | ✅ |
| other `./xxx` relative paths | RAM rootfs — fine for configs, **data-loss trap for state** | – (never on disk) | ❌ |
| absolute paths (`/data/...`) | runtime volume (server ≥0.10.0; plaintext disk before) | ✅ per-boot key | ❌ emptied every boot |
| anonymous / `external:` / custom-driver volumes, the container's own filesystem | docker's storage on the runtime volume — NOT redirected | ✅ per-boot key | ❌ |

- The standard internet compose (`pgdata:/var/lib/postgresql/data` + top-level `volumes: pgdata:`) is encrypted **with zero changes** — the server generates a `docker-compose.override.yml` redirecting it. Don't upload your own override file, it disables the redirect (loudly).
- `start-app` prints **⚠ compose warnings** from the server's lint (data placement, `docker.sock`, `privileged`). The app starts anyway — but relay these to the user, they're the only notice.
- **KMS gate**: on a KMS-configured server, start **fails** if the volume key can't be fetched — no silent plaintext downgrade. The app must be registered on-chain first (`--register-onchain` handles ordering), and the server must trust a verifier for the KMS's self-signed TLS (`update-trust-anchors --scan-url --scan-pubkey`, or `claim-config` with those flags). No KMS configured at all → a RAM directory (lost at reboot), warned only in the server log.
- `stop-app` leaves the volume open (key stays in the kernel); a CVM reboot locks everything; data survives because a registered node re-derives the same key. Volume file: `/var/lib/tapp/disk/tapp/volumes/<app_id>.img` (`/data/tapp/volumes/` before 0.10.0) (sparse — apparent size = whole disk, real usage = real writes).
- Migration of plaintext data into the volume: `stop-app` → copy into `<app_dir>/data/` (volume stays mounted) → `start-app`.
- **Per-app data mode** (server ≥0.8.0): compose top-level `x-tapp: {data: encrypted|plain|ram|scratch}` (absent = encrypted). `plain` = persistent plaintext dir on the data disk — for self-protecting data, canonically the KMS's own sealed share (breaks the KMS↔FDE bootstrap circle). `ram` = TEE-secret, gone on reboot, eats RAM. `scratch` = LUKS keyed per boot (from the node's key tree, ≥0.12.0; the app signer before) — disk-sized secret cache, auto-wiped+recreated when the key rotates. The declaration rides the compose → hashed on-chain, third-party visible. Switching modes never migrates data (old volume/dir left in place, app starts empty). Typo → start-app refused with `x-tapp.data must be one of…`.

## Troubleshooting — common errors

| Symptom | Cause / fix |
|---|---|
| `PermissionDenied` | wrong key, or server is UNCLAIMED (v0.3.0+ canonical image) — run `claim-config` first; or tapp-cli >= 0.9.0 against tapp-server < 0.9.0 — add `--legacy-sign` |
| `refusing to claim: this tapp-server reports version …` | tapp-cli >= 0.9.0 claiming a node older than 0.9.0: add `--legacy-sign`. (Refused on purpose — such a server would recover an unrelated address from the new signature and record IT as the owner.) |
| `this signature was already used` | a signature is single-use (v0.9.0+); just re-run the command (it signs afresh) |
| `this signature was made before tapp-server last started` | the server restarted after you signed; re-run. Persisting right after a restart means your clock is behind the server's — fix the clock or wait out the skew. On tapp-server ≤ 0.12.0 it can also mean the machine booted with its clock ahead (Aliyun: 8 h, on the first boot) and tapp-server started before the clock was set: then every signature is refused for that long, with your clock right. `get-service-status` shows a start time in the future — reboot the machine once; fixed in 0.12.1 |
| `this node accepts only body-bound signatures` | tapp-server >= 0.9.0 with an old tapp-cli, or `--legacy-sign` given — upgrade tapp-cli / drop the flag |
| node unreachable on every port after an image or config change; tapp-server log ends in `refusing to start` | tapp-server ≥0.12.1 will not start on a `config.toml` it cannot read or parse, or one without `[server.permission]` (older ones fell back to defaults with signature checks off). Fix the file; `enabled = false` is development only |
| `unauthorized: authentication required` (pull) | registry token expired → `docker-login` with fresh token, retry |
| `required variable TAPP_REGISTRY is missing` (compose interpolation) | that var absent from the uploaded `.env` |
| container stuck `restarting` | `get-app-logs --service <svc>` → missing env var / mount file |
| `Bind for 0.0.0.0:<port> failed: port is already allocated` | usually transient (old container hadn't released port) → retry start-app; if persistent, another app holds the port |
| `lookup registry-1.docker.io ... connection refused` | that host's docker has no DNS → fix `/etc/docker/daemon.json` `"dns"` then restart docker |
| on-chain `imageHashes` empty `[]` / `Image Hash: {}` | tapp-server bug: old binary parses `docker compose images --format json` (a JSON array) line-by-line as NDJSON → 0 images. **Server-side**: only fixed by deploying the current tapp-server build (array parsing). prune/re-register won't help. Confirm via `get-app-info`. |
| `app already exists` (register) | app-id taken globally; use add-node/update-node |
| `fde_volume_key - KMS refused the volume key` | app not registered on-chain for THIS node's signer (`start-app --register-onchain`), or KMS trust anchor missing (`update-trust-anchors --scan-url --scan-pubkey`), or the KMS cluster is actually down |
| `KMS refused the volume key (version 2)` (tapp-server ≥0.12.0) | the app's volume is on a version-2 key and the KMS gave none (a cluster without version-2 keys, e.g. pointed at another KMS): no fallback to the old image by design. Point the node at the cluster the volume was made with |
| KMS refused the volume key: `attestation not verified: GetEvidence: … App <id> not found`, right after registering | the scan looked for the app on the node before its StartApp arrived and keeps that answer for about a minute. Run `start-app` again **without** `--register-onchain` after a minute. tapp-cli ≥ 0.11.0 signs the StartApp before the registry transaction to avoid it |
| `gas tip cap ... below minimum` (cast send) | add `--legacy --gas-price 3000000000` |

## Remote Attestation — verify a node by `app_id`

Prove a tapp node is genuinely running the registered code in a real TEE. **Only input is `app_id`**; everything else is automatic. Full detail: `docs/EVIDENCE_AND_AS_VERIFICATION.md`.

**One-shot script** (does all 4 steps below): `python3 docs/verify_app.py <app_id>` — needs `cast` (foundry), `tapp-cli`, `grpcurl`, and `docs/attestation.proto` alongside it. The manual steps below are what it automates. Same logic as `verify-app` — boot chain vs the published reference values (`REFERENCE_VALUES=<dir>` to pin), relay fallback for closed ports (`RELAY=` overrides), `AS_ENDPOINT` with tapp-cli's rule (`https://` = TLS, bare `host:port` = plaintext) — give it `AS_ENDPOINT=https://tappscan.0g.ai:50004`, `AS_PUBKEY` (docs/TAPPSCAN.md) and, for closed ports, `RELAY=<this network's scan URL>`, as for verify-app above — **except** the owner check, the KMS settings, the KMS-key provenance checks (re-derived addresses, log-only keys, unrecorded keys, unchecked KMS), and the ≥0.11.1 typed `identities`/`key_commitments`, which it does not validate. So its exit 0 is not verify-app's: verify-app can still fail or warn.

```
app_id
 ├─① chain: getAppInfo → composeHash/volumesHash/imageHashes/owner
 │         getNodeList → [signerAddress...]; getNode(app,signer) → teeUrl
 └─ per node:
     ├─② get-evidence(teeUrl, app_id)            fetch evidence
     ├─③ AS verify quote sig + TCB  (CoCo-AS gRPC https://tappscan.0g.ai:50004)
     └─④ reconcile evidence ↔ chain (signer / compose / volumes / image / boot-chain)
```
Trust = chain says "app should run C/I, node signer=S at teeUrl=U" + attestation proves "U is really running C/I and its TEE identity is S".

**① Read chain** (no tapp-cli read cmds — use `cast call`):
```bash
C=0x2Ce80374318B1d7Fb3345724457a182E0ad165c9; R=https://evmrpc-testnet.0g.ai
cast call "$C" "getAppInfo(string)((bytes,bytes,bytes[],address,uint256))" "$APP_ID" --rpc-url "$R"
cast call "$C" "getNodeList(string)(address[])" "$APP_ID" --rpc-url "$R"
cast call "$C" "getNode(string,address)((string,uint256,uint256,bytes,bytes))" "$APP_ID" "$SIGNER" --rpc-url "$R"
```

**② Get evidence** from the node's on-chain `teeUrl` (`--insecure` for its self-signed `:50052` cert; the evidence authenticates itself):
```bash
tapp-cli -s <teeUrl> --insecure get-evidence --app-id <APP_ID> --nonce $(openssl rand -hex 16) \
  | grep -o 'Evidence (hex): [0-9a-f]*' | sed 's/.*: //' > ev.hex
```
- **`report_data` = `sha512(runtime_data)`** (v0.4.0+), where `runtime_data` is a small JSON object travelling as a third field of the evidence beside `quote` and `cc_eventlog`:
  ```json
  {"app_id":"app","identities":[],"key_commitments":[],"nonce":"0x…","signer":"0x…","tls_exporter":"0x…","tls_public_key":"0x…"}
  ```
  `app_id`, `identities`, and `key_commitments` are explicit, including empty values. Optional legacy fields are omitted when empty. A quote no longer names its signer on its own — the structure must accompany it, and verifiers hash the bytes **exactly as received** (never re-serialise). Fields are written in sorted order, so those bytes are also the canonical JSON CoCo-AS hashes when handed the object as `structured_runtime_data` with `sha512`. Format definition: `tapp-common/src/report_data.rs`.
- **`--nonce <hex>`** (≤64 bytes) is a challenge echoed back inside `runtime_data`. Evidence is self-authenticating but undated, so without a nonce a cached quote is indistinguishable from a fresh one. The CLI prints `challenge : echoed` / `NOT echoed`. Pre-0.4.0 servers print `ignored — this server predates the nonce field`.
- Pre-0.4.0 evidence has **no `runtime_data` field** and `report_data` is the 20-byte signer, left-aligned and zero-padded. Both readings are supported (`tapp-common/src/verify.rs`); a missing field is reported as "server predates the challenge field", not as a signer mismatch.

**③ Verify quote sig + TCB** — submit to **CoCo-AS gRPC `https://tappscan.0g.ai:50004`** (TLS; pin per `docs/TAPPSCAN.md`) `attestation.AttestationService/AttestationEvaluate`, `evidence` = `base64url(no-pad)` of the raw (hex-decoded) evidence. Returns a JWT/EAR token.
- The AS request's `runtime_data` field is separate from ours: leaving it empty means "don't check the binding yourself, just verify the quote signature chain + TCB and parse `report_data` into claims". To have the AS check the binding too, pass the evidence's runtime_data, as its base64-decoded JSON text, as `structured_runtime_data` with `runtime_data_hash_algorithm: "sha512"` (the default is sha384, and `raw_runtime_data` is compared with report_data unhashed). The verify step below does that recomputation locally either way.
- ⚠️ **Use AS `:50004`, NOT KBS `:8080`** — KBS `/kbs/v0/attest` is RCAR key-release and requires `report_data==hash(nonce,pubkey)`, so it 401s on signer-bound evidence.
- Pass: `submods.cpu0.ear.status == affirming` and `tdx.tcb_status == UpToDate`. (AS builds from late 2026 spell it `ear_status`, with the tdx claims under `ear_attester_claims.claims`; tapp-cli reads both.) `OutOfDate` TCB → `contraindicated` (quote is real but platform firmware/microcode stale — a real finding, not a verify failure).

**④ Reconcile** (read AS-parsed values from the token; do NOT hand-parse quote byte offsets):
- **signer**: read `runtime_data.signer` from the evidence and check `report_data == sha512(runtime_data bytes as received)`. That equality is what makes the field trustworthy; the signer is then compared against the on-chain `signerAddress`. On pre-0.4.0 evidence (no `runtime_data`) fall back to "first 20 bytes of `report_data` == signerAddress", searched as a substring — never treat an RTMR as the signer.
  - ⚠️ quote body offset varies by version: v4 header=48, **v5 header=54** bytes — hardcoding `quote[48:]` mis-reads report_data on v5. AS already aligns it correctly per version; just read `submods.cpu0.ear.veraison.annotated-evidence.tdx.quote.body`.
- **tls_exporter** (server ≥0.12.0; fetched over the :50052 TLS listener, or through app-tls from an app's endpoint): the TLS 1.3 exporter (`EXPERIMENTAL-0g-tapp-evidence`, 32 bytes) of the connection the evidence was requested on. Compare with your own end's exporter of that connection, `app_id` with the app you asked about, and `tls_public_key` with the key the server presented on that connection; all equal = the TEE is the other end of *your* connection, not just a key holder. verify-app direct mode and `--endpoint` print `connection : ✓ / ✗ / -` (✗ fails — another connection, another app, or a key the evidence does not attest; `-` warns = older server (not distinguishable from a newer node's plain-port evidence passed on), or for an app's evidence over :50052 a node whose boot chain could not be checked against reference values; a relayed node, or a dev or unpublished image, fails). Over the socket `GetEvidenceRequest.tls_exporter` lets app-tls name its connection (app evidence only; refused over the network).
- **tls_public_key** (if present): sha256 of the SubjectPublicKeyInfo of the app's TLS key. A client compares it against the certificate it was handed during the handshake — that is what ties the TLS endpoint to this TEE. Absent = the app has no TLS key yet (keys are derived at `start_app`).
- **identities / key_commitments** (tapp-server ≥0.11.1): verify exact app namespace, canonical scheme/material/commitment, typed algorithm/encoding/derivation, public-key/address/SPKI correspondence and matching successful replayed events. Never infer an app signer from a node signer or a generic commitment. Future `evidence.extensions` proofs require their own validation against the authenticated statement; the extensions themselves are outside the quote's RD.
- **Legacy kms_keys** (if present): sorted address/material/compressed-public-key declarations for generic secrets interpreted as secp256k1. New generic calls do not create them. For this legacy format check:
  - only evidence that holds up in full: AS-verified quote, its signer, fresh, event log replays, platform passes, a published **production** image (a dev image's operator has a shell in the TD, so its quote vouches for anything);
  - each entry in exactly that form, and each address its public key's;
  - one address per material across the app's nodes, a single node included (two = a node got a key elsewhere);
  - for each key, a `get_secret_resource` event of this app that names it (none = another app's key), with `kms_attested: true` in at least one (else the address could have been substituted on the way) and a `kms_url` of the cluster you trust (`docs/KMS.md`): the KMS is the owner's to choose.

  Other limits (shared by all nodes; as durable as the KMS cluster; an unregistered app_id can be re-registered by anyone and gets the same keys; without attested admission the owner can take the key outside a TEE, and admission does not check the compose; a registry upgrade can take any app): README "A stable identity from the KMS".
- `composeHash/volumesHash/imageHashes` == the last `result:"success"` `start_app` event in RTMR3 eventlog. Hash encoding (rebuild before compare): compose=raw 48B SHA-384; volumes=sorted `key + ':' + raw(digest) + '\n'` per entry; image=`sha256:<hex>` ascii per service.
- Boot chain MRTD/shim/grub/kernel/initrd == AS reference values (initrd may differ per host). `kernel_cmdline` matches by **OR** of two refs (new-grub `/vmlinuz...` vs old-grub `(hd0,gptN)/boot/vmlinuz...`) — both pass.
- RTMR3 `EV_EVENT_TAG` events are `<domain> <op> <value>`: `tapp.0g.com` = start_app/stop_app/... ; `cryptpilot.alibabacloud.com` = FDE (only on old aliyun images, absent on GCP).
- **`gpu_evidence`** is `null` on a CPU-only node. On a confidential-GPU node it holds one entry per GPU (`name`, `uuid`, `cc_enabled`, `driver_version`, `vbios_version`, `attestation_report`, `certificate`). Two checks, both required: `cc_enabled == true` (a GPU that is present but not in CC mode protects nothing), and the report is bound to **this** quote — the nonce at **offset 4** of the decoded `attestation_report` equals the first 32 bytes of `report_data`, i.e. `sha512(runtime_data)[:32]`. Skipping the binding lets a genuine report from another machine or another moment pass. Building/running such a node: `cvm/GPU.md`.

## Reference
- RA / evidence + AS verification (full flow, encoding rules, tested walkthrough): `docs/EVIDENCE_AND_AS_VERIFICATION.md`; runnable verifier `docs/verify_app.py` (+ `docs/attestation.proto`).
- Confidential GPUs — building a GPU image (`ENABLE_GPU=1`), the driver/Fabric Manager pinning, the data-disk labelling a GPU host needs, and the four post-boot checks: `cvm/GPU.md`.
- Full end-to-end app deploy flow + pitfalls (provider/broker: start → register → authorizeInvalidator → provider register): `docs/DEPLOY_RUNBOOK.md`.
- Contract addresses & on-chain query examples: `contract/CONTRACTS.md`.
