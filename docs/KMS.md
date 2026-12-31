# The KMS: where persistent secrets come from

Everything a TEE derives locally rotates on every boot — the common signer, every
app signer, TLS keys from the `local` source, scratch volume keys. That is by
design (nothing persists that isn't measured), but apps still need secrets that
survive a reboot and follow them across hosts: a stable TLS key behind a
certificate, the passphrase of an encrypted data volume, application-level keys.
All of those come from one place: the **KMS cluster**. This document is the
consumer side — what the KMS is, why on-chain registration is the access
credential, and how a tapp node is configured to use it. Running a cluster of
your own is the [0g-kms](https://github.com/0gfoundation/0g-kms) repository's
documentation.

## Deployed clusters

Both networks run a cluster under the **same app_id `0g-kms` — but they are two
separate clusters with two different masters**. A consumer whose `--kbs-urls`
point at the wrong network derives from the wrong master and every key comes
out different; the `group_pubkey` below is the anchor to check (any member's
`/peers` endpoint reports it, and it survives node rotations and reshares
unchanged).

### Mainnet (chain 16661)

Registered on TappRegistry `0x54874F536301c993922Dd95097e3902e7FBfe612`,
app_id `0g-kms`, **2-of-5**, owner `0xc0603224dE8c3B910a4487368E476e19dC6127cF` (a Fordefi
multisig vault). Attested admission is on: a node fetching keys must also be verified by
the mainnet scan (`https://tappscan.0g.ai`), and must run tapp-server ≥ 0.9.0 (below,
"With attested admission on").

```
group_pubkey = 80a8275b3ae9de57003773a8725539a33f82887661de3e8d81e2f07623f786fac055d67b862192a7f3ba3435854508ff
```

| node | zone | KBS endpoint (`--kbs-urls`) |
|---|---|---|
| 1 | us-central1-a | `https://136.119.59.130:9443` |
| 2 | us-east1-c | `https://34.74.119.238:9443` |
| 3 | us-east4-a | `https://34.181.206.228:9443` |
| 4 | us-west1-a | `https://136.109.175.247:9443` |
| 5 | us-east5-b | `https://136.79.131.94:9443` |

This cluster replaced, on 2026-10-14, the one with `group_pubkey 8c30fd0e…2050` (a new
master, not a reshare): every key derived from the old one is gone, and a mainnet node
still pointing at the old endpoints gets no key. Point it here with
`update-trust-anchors --kbs-urls …`.

### Testnet (0G Galileo, chain 16602)

Registered on TappRegistry `0x2Ce80374318B1d7Fb3345724457a182E0ad165c9`,
app_id `0g-kms`, **2-of-5**, owner `0x9C58F839451EBf3e7f82442bC48E4088746380Bb`.
Attested admission is on: a node fetching keys must also be verified by the testnet
scan, and must run tapp-server ≥ 0.9.0 (below, "With attested admission on").

```
group_pubkey = 80be83e5fa1110a6c4ff55db2d991db2f5a296b001f9ec63b559007875e1eae4de879f9fbb1bd4c053a0925eaa753beb
```

| node | zone | KBS endpoint (`--kbs-urls`) |
|---|---|---|
| 1 | ap-southeast-1b (Alibaba Cloud) | `https://47.236.196.87:9443` |
| 2 | us-east1-c | `https://35.185.85.8:9443` |
| 3 | us-east4-a | `https://136.90.95.17:9443` |
| 4 | us-west1-a | `https://136.86.212.43:9443` |
| 5 | us-east5-b | `https://34.162.61.63:9443` |

Node 1 moved to that address on 2026-12-30. The one it had before, `34.30.142.206`, is no
longer a KMS node: take it out of any `--kbs-urls` that still names it.

This cluster replaced, on 2026-10-11, the one with `group_pubkey 8fbb1b3f…3541` (a new
master, not a reshare): every key derived from the old one is gone, and a testnet node
still pointing at the old endpoints gets no key. Point it here with
`update-trust-anchors --kbs-urls …`.

Node signers and teeUrls live on-chain (`getNodeList("0g-kms")` /
`getNode`) and rotate with reboots — the chain, not this table, is the
authority on membership. Endpoints and the group key move rarely; when they do,
this file gets the update, the same way `contract/CONTRACTS.md` tracks the
registries.

## What it is

A threshold-BLS **DPRF** (distributed pseudo-random function) cluster of `n`
TEE nodes, of which any `t` can serve a derivation (production runs 2-of-5).
The master secret is created by a distributed key generation and **never exists
in one place** — each node holds a share, sealed to its own TEE identity, and a
derivation combines `t` partial evaluations without reconstructing the master.
Every derived key is a deterministic function of:

```
app_key = DPRF(master, app_id ‖ material)
```

so the same `(app_id, material)` yields the same 32 bytes on any boot, from any
`t` live cluster nodes, forever — which is exactly the persistence anchor the
rest of the system lacks. The KMS nodes themselves run as a tapp app inside
TDX CVMs, attested and pinned like everything else.

## Why on-chain registration is the credential

The consumer endpoint (`POST /app-key`) authenticates with a plain EIP-191
signature by the app signer — no token, no allowlist file.
The KMS recovers the signer address and answers one question against the
TappRegistry: **is this address in `getNodeList(app_id)` right now?** If yes,
it derives the key and returns it encrypted to the requester — hybrid
(secp256k1 + ML-KEM-768) when the request offers an ML-KEM key, ECIES to its
public key otherwise (see [Post-quantum transport](#post-quantum-transport));
if no, it refuses.

The signature covers the whole request (`request_signature`, tapp-server ≥ 0.12.0):

```
GetSecretResource:v2:{timestamp}:{nonce}:{version}:{material hex}:{pubkey hex}:{sha256(kem_pubkey) hex, or empty}:{app_id}
```

`nonce` is random for every request, and the KMS takes a request once: tapp-server signs every
attempt anew, retries included. The KMS node that coordinates the derivation forwards the
signed request to every node it asks for a partial, and each checks it itself — that an app
signer asked for this `(app_id, material)`, and for a version-2 key before giving a K answer —
so a node, or whoever holds a node's key, can no longer collect partials for keys no app asked
for. A node serves a request for the first coordinator that brings it only.

tapp-server also signs `GetSecretResource:{timestamp}` (`signature`) for a KMS that predates
this, which checks nothing else: whoever saw such a request could change the rest of it within
the timestamp window. The KMS refuses that form under `[auth] require_full_consumers`, and a
version-2 key needs the full signature always.

That makes the on-chain node list the entire authorization model:

- `start-app --register-onchain` (or `add-node-onchain`) is what grants a node
  access to an app's keys; `remove-node-onchain` is what revokes it.
- A node that reboots re-derives its signer, no longer matches its
  registration, and is locked out until `update-node-onchain` syncs the chain —
  KMS refusals after a reboot are this, not a network problem.
- The KMS sees the chain through a cache (~30s) and its own RPC, so a change
  that just landed — a registration, a replaced or added node — is invisible to
  it for a while — and with attested admission on, so is the verifier it asks.
  tapp-server waits that out: a key request the KMS answers with "app not found
  on-chain", "not in on-chain signer list", "not registered on-chain per
  verifier", "verifier unreachable", the exact `GetEvidence: Invalid app_id: App
  <requested-id> not found` negative cached before StartApp, or the verifier's
  "DEBUG attribute is not known … needs re-attesting" is retried for up to `[kbs.retry] onchain_wait_ms` (240s) before
  failing. So is the KMS's damped "(recently checked)" answer when it does not
  say why (older KMS builds), since it turns into the real answer within 30s; a
  damped answer that names a lasting reason fails at once. The KMS cannot tell
  "not visible yet" from "never registered", so a request for an app that was
  never registered also takes that long to fail.
- With attested admission on (0g-kms#15), the KMS also has the verifier check the
  node's evidence for the app before it answers. tapp-server serves that evidence
  while the app is still being started (≥ 0.9.0), which an encrypted app needs: its
  start waits for the volume key. Older servers refuse evidence for an app that is
  not running yet, so the start deadlocks; every node fetching keys from a gated KMS
  must run ≥ 0.9.0 before the gate is turned on (#145).
- Nobody — including the cluster operators — can mint an app's key for an
  unregistered address without `t` colluding TEEs deviating from their measured
  code.

## Derivation namespaces

`material` is opaque hex bound into the derivation alongside the app id. The
namespaces in use:

| material | consumer | what the key becomes |
|---|---|---|
| `""` (empty) | apps, via `get-secret-resource` on the socket | the app's base secret, free-form use |
| `746c73` (`"tls"`) | tapp-server, `tls-key-source = kms` | the app's stable TLS key (same cert across boots — what lets Let's Encrypt issuance survive; see [APP_TLS.md](APP_TLS.md)) |
| `70726f7669646572` (`"provider"`) | tapp-server, `GetAppSigner` | stable secp256k1 application signer; compatible with existing sandbox KMS provider addresses |
| `666465` (`"fde"`) | tapp-server, encrypted data volumes | the LUKS passphrase of the app's `data/` volume (see the README's data-modes section); the version-2 key whenever the KMS gives one ([Version-2 keys](#version-2-keys)) |

Not in this table: `scratch` volume keys and everything `local` — those derive
from the node's own signer precisely because they must **not** survive a boot.
The empty app_id (the node's common signer) is refused by `get-secret-resource`;
node-scoped material is not servable to app containers.

From tapp-server 0.11.1, fetched KMS secrets are opaque 32-byte values. tapp records
the fixed `poseidon-bn254-4-v1` commitment (`poseidon-bn254-4-v2` for a version-2 key,
tapp-server ≥0.12.0) in the SHA384 event log and in
`runtime_data.key_commitments`; it never infers a signing curve from a generic
secret. Dedicated app-signer and TLS paths additionally publish typed public keys
in `runtime_data.identities`, referencing the same commitment format. The old
`kms_keys` address declarations remain readable for compatibility.
Take each generic key once per boot: every request adds an event carried by
verification. See [APP_IDENTITY.md](APP_IDENTITY.md) and
[A stable identity from the KMS](../README.md#a-stable-identity-from-the-kms).

## Post-quantum transport

Every key the KMS hands out, and every partial and share its nodes pass each other, used to
travel ECIES-encrypted to a secp256k1 key whose public half is public. A quantum computer
recovers a private key from its public key, so all of it can be recorded today and opened
then. From tapp-server 0.12.0 and the 0g-kms build that pairs with it, it travels
**hybrid**: the encryption key comes from a secp256k1 ECDH secret and an ML-KEM-768
(FIPS 203) secret together, and reading it takes both (`tapp-common/src/hybrid_kem.rs`,
shared byte for byte with 0g-kms; format in its module docs).

- **Consumer → KMS.** tapp-server makes a fresh ML-KEM key for every request and sends it
  with the request, signed (EIP-191, `GetSecretResourceKem:{timestamp}:{sha256 of the key}`)
  by the same app signer that signs the request. A KMS that speaks hybrid answers with
  `"scheme": "hybrid-v1"`; an older one ignores the key and answers in ECIES, which
  tapp-server accepts with a `KMS_ANSWER_ECIES` warning — or refuses, with
  `[kbs] require_hybrid = true` in `config.toml`. Turn that on once every KMS node in
  `--kbs-urls` speaks hybrid.
- **KMS ↔ KMS.** A node asking a peer for a partial or a share offers an ML-KEM key made for
  that one request, signed with its node key, and drops it once the answer is open — a node
  key that leaks later does not open answers recorded before. DKG round-1 shares are pushed
  to a node that did not ask, so they go to its standing ML-KEM key, which each node signs
  and gossips. Any peer without one gets ECIES. 0g-kms's
  `[pq] require_cluster` refuses the ECIES fallback, `[pq] require_consumers` refuses
  requests without an ML-KEM key; `/peers` shows which peers are hybrid (`pq`).
- **Keys on the node.** tapp-server derives every key it holds — node and app signers, TLS
  keys, the `scratch` volume key — from one random root per process by HKDF, each under a
  purpose of its own, instead of from the node signer as before. Hash-based derivation is
  one-way: breaking one elliptic-curve key (from its public key) gives up only that key. Each
  app has a root of its own one level down, which `GetAppSecretKey` returns as `root_secret`;
  the app's signer is derived from it, and the KMS derives from it its ML-KEM key and the key
  its share is sealed with at rest (AES-256-GCM, sealed-share envelope v2) — the share was
  previously ECIES-sealed to the node signer, and those blobs are printed to the log. A
  quantum computer that recovers the signer's private key from its public key still learns
  nothing about `root_secret`, or the rest. The app's TLS key and `scratch` key stay under the
  node root: the node uses them for the app, and the app's root does not give them away.

What the transport does not cover: the master itself. The cluster's master is a BLS12-381
scalar, and the `group_pubkey` above is its public key, so a quantum computer derives the
master — and with it every app key derived from it alone, past and future — from public data,
no recording needed. That is what version-2 keys are for (below). Elliptic-curve keys an app
uses as identities (signers, TLS keys) fall to a quantum computer through their own public keys
regardless; they need post-quantum signatures, not a different derivation.

## Version-2 keys

A KMS cluster with version-2 keys (0g-kms, paired with tapp-server 0.12.0) holds a second,
symmetric master K beside the BLS one: random 32-byte sub-keys spread over the nodes so that
any threshold of them together hold all of it and fewer do not, with no public key at all
(0g-kms `docs/CLUSTER.md` §7). The cluster makes K by itself once every node runs a build that
can hold it. A **version-2 key** is `HKDF(version-1 key ‖ F_K(app_id, material))`: it needs both
masters, so a quantum computer that derives the BLS master from `group_pubkey` still lacks it.
K is never refreshed (that would change every version-2 key); the BLS shares still are.

The two versions are **different keys** of the same `(app_id, material)`, so nothing switches
by itself where the key is an identity or protects data already written:

| consumer | version |
|---|---|
| encrypted data volumes (`666465`) | **2 whenever the KMS gives it.** A new volume is made on version 2; an existing version-1 volume is moved at the app's next start — its files copied into a fresh version-2 volume (a new LUKS volume key too), the old image deleted. Without a version-2 key (a cluster without K yet, or not reachable) the volume stays, or is made, on version 1 with a warning, and a later start moves it. A volume on version 2 never goes back: without that key its start fails. |
| `get-secret-resource` / `GetSecretResource` | 1 unless the app asks for 2 (`key_version: 2`, tapp-cli `--key-version 2`). An app moves its own data: take both keys, decrypt with 1, encrypt with 2. |
| `GetAppSigner` (`70726f7669646572`), `tls-key-source = kms` (`746c73`) | 1. These are identities: their public keys are known outside, and a version-2 key would be a new address or certificate. |

How the version is kept honest on the way: the request's `version` is in its signature, but the
response's is in the clear, and a KMS that predates `request_signature` checks no signature
over the request's. So the KMS seals a version-2 key under its own context
(`0g-kms/app-key/v2`) and tapp-server opens it only under that one. Someone on the path who
strips the version from the request and writes it back into the response hands over a
version-1 key that does not open as version 2. A KMS node that predates versions answers
version 1 to anything; tapp-server skips it for the next node.

In evidence, each key taken is committed under the scheme of its version (`poseidon-bn254-4-v1`
or `poseidon-bn254-4-v2`, see [KMS_COMMITMENT.md](KMS_COMMITMENT.md)), and the rule a verifier
checks — one commitment per material — is one per material **and scheme**: an app that moves
takes both keys of a material in one boot. A tapp-cli before 0.12.0 does not know the version-2
scheme and fails such evidence as `unsupported commitment scheme`; upgrade it first.

**Rollout order.** Nothing takes a version-2 key until the KMS cluster holds K, and the cluster
makes K by itself as soon as all its nodes run a build that can. So upgrade, in this order:
the Scan (its own identity check must accept `poseidon-bn254-4-v2` and one commitment per
material *and scheme* — until then it withdraws the identities of any node that took a
version-2 key, `identities_verified: false`, though its `verified` is unaffected), tapp-cli,
tapp-server — and the KMS cluster last.

Moving does not reach what was already copied: an image someone kept from before the move still
opens with the version-1 key, and so, one day, with a quantum computer. Version 2 protects what
is written from then on.

## Configuring a node to consume the KMS

Two pieces, both usually set at claim time:

```bash
tapp-cli -s <node> -k <owner-key> claim-config \
  --kbs-urls "https://kms-1:9443,https://kms-2:9443,…" \
  --scan-url https://<verifier> --scan-pubkey 0x<sha256 of its TLS key>
```

- **`--kbs-urls`**: the cluster members, from [Deployed clusters](#deployed-clusters).
  List several — any `t` of them serve a request. **Always pass it**: CVM images
  bake no list from v0.11.1 on, because one image serves both networks and a baked list would be
  wrong for one of them (images up to v0.10.0 bake the endpoints of a testnet cluster
  since retired). A node claimed without it has no working KMS. Calls that need one
  fail with `KMS not configured`, but an app in the default `encrypted` data mode
  does **not** fail: it starts on a RAM directory instead, lost at every reboot,
  and the warning goes only to the tapp-server log. `update-trust-anchors
  --kbs-urls` adds the list later without a restart; an app already running on
  RAM stays there until it is restarted.
- **`--scan-url` / `--scan-pubkey`** — the trust anchors. KMS nodes serve
  attested self-signed TLS; the consumer verifies their identity through a
  verifier (tappscan) whose own key is pinned here. **Omitting this is the
  classic failure**: fetching a key dies with a bare `error sending request`,
  which reads like a connectivity problem but means "I don't trust that
  certificate". `update-trust-anchors` fixes it on a running node, no restart.
  The deployed verifier's URL and pin to put here are in
  [TAPPSCAN.md](TAPPSCAN.md).
  Check with `get-tapp-info` — its `KBS:` and `Verifier` sections show exactly
  what the node believes.

Bootstrap ordering matters and is the same for every KMS-derived thing: **chain
first, keys second**. Register the node on-chain, wait for the tx, then derive
(the `kms` TLS source, the FDE volume, `get-secret-resource` — all of them
refuse before registration lands, by design).

## Hosting the KMS itself on tapp: the three circularity rules

The cluster runs on tapp nodes like any app, except an app that *is* the key
source cannot consume itself:

1. **`x-tapp: {data: plain}`** in its compose — a KMS cannot fetch its own FDE
   volume key from a cluster that has not formed yet. Genesis and full-cluster
   restart would deadlock; its share is TEE-sealed and safe on plaintext disk.
   (This is why KMS must not be hosted on tapp-server 0.7.x, which has FDE but
   no opt-out.)
2. **`--tls-key-source local`** in its claim — its serving key cannot come from
   itself; consumers pin the attested key via the verifier instead.
3. **No `--kbs-urls`** in its claim — the KBS URLs would point at the very
   cluster it forms.

Cluster formation, membership changes, share recovery and the reasons
`update-node-onchain` (never remove+add) is the only safe way to rotate a KMS
node's signer are operational concerns of the cluster itself — see the 0g-kms
repository's README and SECURITY notes.
