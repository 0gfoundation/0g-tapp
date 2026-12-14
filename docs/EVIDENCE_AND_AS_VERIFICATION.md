# Verifying a tapp node by App ID (on-chain → fetch evidence → verify signature → reconcile)

> **This is now built into the CLI**: just run `tapp-cli verify-app --app-id <X> --rpc-url <RPC> --contract <Registry> --as-endpoint <AS> --as-pubkey <pin>`
> (the AS and its pin are in [TAPPSCAN.md](TAPPSCAN.md); give both explicitly — tapp-cli ≤ 0.11.1 defaults to a retired AS);
> for apps not yet registered on-chain, use direct mode `tapp-cli -s <server> verify-app --app-id <X>`. A node whose port is closed to you is reached through
> the scan of its registry; tapp-cli ≤ 0.11.1 has outdated scan URLs for that, so add `--relay <that network's scan URL>` (TAPPSCAN.md). This document describes what it does internally, plus
> the equivalent hand-rolled `cast`/`grpcurl` flow (`docs/verify_app.py` is a script reference with the same logic; the CLI implementation is in `tapp-common/src/verify.rs`).

**The verifier's only input is `app_id`.** Everything else is automatic: read the app's registration info and node list from the chain →
fetch evidence from the `teeUrl` recorded on-chain for each node → verify the quote signature/TCB → reconcile the measurements and identity in the evidence against the chain, item by item.

```
Input: app_id
  │
  ├─① on-chain getAppInfo(app_id)        → composeHash / volumesHash / imageHashes / owner
  │   on-chain getNodeList(app_id)       → [signerAddress...]  (all nodes of this app)
  │   on-chain getNode(app_id, signer)   → teeUrl              (where to fetch evidence for each node)
  │
  └─ For each node signer:
      ├─② get-evidence(teeUrl, app_id)        fetch evidence
      ├─③ verify quote signature + TCB  (CoCo-AS gRPC `:50004`, see §③)
      └─④ reconcile evidence ↔ chain:
            report_data == sha512(runtime_data as-is bytes), and runtime_data.signer == signerAddress
            start_app event compose_hash == on-chain composeHash
            start_app event volumes_hash == on-chain volumesHash
            start_app event image_hash  == on-chain imageHashes
            (+ MRTD/shim/grub/kernel/initrd/cmdline == AS reference values)
```

The trust semantics of the chain: **"the app should run composeHash=C with images=I; node signer=S is at teeUrl=U"**.
Attestation proves: **"the TEE at U is actually running C/I, and its TEE-derived identity is S"** → trust is established.

Contract (0G testnet): `TappRegistry` proxy `0x2Ce80374318B1d7Fb3345724457a182E0ad165c9`, RPC `https://evmrpc-testnet.0g.ai`.

---

## ① Reading registration info from the chain

Contract getters (`contract/src/TappRegistry.sol`). `tapp-cli` only has chain-write commands; for reads use `cast call` / ethers / web3 to do a direct eth_call:

| getter | returns | fields |
|---|---|---|
| `getAppInfo(string)` | `AppInfo` | `composeHash`, `volumesHash`, `imageHashes[]`, `owner`, `registeredAt` |
| `getNodeList(string)` | `address[]` | the **signerAddress** of every node of this app |
| `getNode(string,address)` | `NodeInfo` | `teeUrl` (evidence endpoint), `addedAt`, `stakeAmount`, `composeHash`, `volumesHash` |

By design: the **app level** stores the shared code identity (compose/volumes/image); the **node level**, keyed by signerAddress, stores each node's `teeUrl`
and may optionally override `composeHash`/`volumesHash` (used when node-level configuration differs). `getNode` returns the node's **effective values**:
its own overrides if present, otherwise resolved to the app-level defaults. `imageHashes` is always shared.

> ⚠️ `getNode` on the **current** registry has 5 fields. The old deployment (`0x95a0…511c`, deprecated) has only 3;
> using the wrong arity yields a decode error or silent truncation. Distinguish them with `cast call <proxy> "version()(string)"`:
> the current one returns `"0.2.0"`, the old one simply reverts. See `contract/CONTRACTS.md`.

```bash
C=0x2Ce80374318B1d7Fb3345724457a182E0ad165c9 ; R=https://evmrpc-testnet.0g.ai
cast call "$C" "getAppInfo(string)((bytes,bytes,bytes[],address,uint256))" "$APP_ID" --rpc-url "$R"
cast call "$C" "getNodeList(string)(address[])" "$APP_ID" --rpc-url "$R"
cast call "$C" "getNode(string,address)((string,uint256,uint256,bytes,bytes))" "$APP_ID" "$SIGNER" --rpc-url "$R"
```

### Encoding of on-chain hashes (must be reconstructed exactly like this when reconciling) — `tapp-common/src/onchain.rs` (`combine_map_hashes`)

| field | encoding |
|---|---|
| `composeHash` | raw 48-byte SHA-384 |
| `volumesHash` | sorted, then each entry `key + ':' + raw(digest) + '\n'` concatenated. The digest is **raw bytes** (not a hex string), and **each entry ends with `\n`** |
| `imageHashes[]` | array, one `sha256:<hex>` **ascii** byte string per service (no newline) |

> In the evidence's `start_app` event, `volumes_hash` is `{"key":"<hexdigest>"}`; when reconciling, rebuild it per the rule above as
> `key:` + `bytes.fromhex(hexdigest)` + `\n` and then compare against the on-chain `volumesHash`.

---

## ② Fetching evidence (using the on-chain teeUrl)

```bash
tapp-cli -s <teeUrl> --insecure get-evidence --app-id <APP_ID> --nonce $(openssl rand -hex 16) 2>&1 \
  | grep -o 'Evidence (hex): [0-9a-f]*' | sed 's/Evidence (hex): //' > ev.hex
```

- `--insecure` because a teeUrl is normally the node's `https://<host>:50052` listener, whose certificate is self-signed per boot:
  the channel only needs encryption here, since the evidence authenticates itself (§③④).
- The signer is not persisted: when the tapp server restarts, it re-derives and the address changes; use `update-node-onchain` to sync the chain.
- **Node-level evidence (≥0.8.0)**: omitting `--app-id` (empty) returns evidence for **the node itself** — the signer is the node's
  common signer (generated at every boot; all app signers are derived from it), and `runtime_data.tls_public_key`
  is the SPKI sha256 of the :50052 management-port TLS key. Purpose: after verifying the quote, use it as `--tls-pin`
  so the management channel resists an active man-in-the-middle, without requiring any out-of-band distribution. The verification flow is identical to app evidence.
  Two boundaries: it proves "a genuine TDX node", not "the node at the address you dialed" — it prevents interception, not
  redirection to the attacker's own genuine node (anchoring the common signer on-chain is future work); and the pin rotates on every reboot
  (common signer changes → TLS key changes), so an old pin fails closed and evidence must be re-fetched after a reboot.

### Structure of `report_data` (v0.4.0+)

Previously `report_data` was simply the 20-byte signer address, left-aligned and zero-padded — the quote carried the identity, but there was no room to extend
(20 bytes + a 32-byte binding + one challenge already exceeds 64 bytes). Now:

```
report_data = sha512(runtime_data)
```

`runtime_data` is a small JSON object, returned as the **third field** of the evidence alongside `quote` / `cc_eventlog`
(base64). Definition in `tapp-common/src/report_data.rs`:

```json
{"app_id":"my-app","identities":[],"key_commitments":[],
 "nonce":"0x…","signer":"0x…","tls_public_key":"0x…"}
```

| field | meaning |
|---|---|
| `app_id` | ≥0.11.1: exact application namespace; empty for the common node identity |
| `identities` | ≥0.11.1: typed node/app/TLS public keys with algorithm, encoding, source, derivation and optional KMS commitment reference |
| `key_commitments` | ≥0.11.1: canonical Poseidon commitments to opaque KMS secrets, scoped to app id and material; ≥0.12.0 also under `poseidon-bn254-4-v2`, for a version-2 KMS key |
| `kms_keys` | Legacy secp256k1 address/public-key declarations; new generic KMS retrievals do not populate this list |
| `nonce` | the caller-supplied challenge (`--nonce`, ≤64 bytes), echoed back verbatim |
| `signer` | the app's TEE-derived signer EVM address (20 bytes), i.e. the identity registered on-chain |
| `tls_exporter` | ≥0.12.0: the TLS 1.3 exporter (`EXPERIMENTAL-0g-tapp-evidence`, 32 bytes) of the connection the evidence was requested on — the node's TLS listener, or a connection app-tls terminated in front of the app — see "Bound to the connection" below |
| `tls_public_key` | sha256 of the app's TLS public key (SubjectPublicKeyInfo); absent if the app has never requested a TLS key |

**Current typed identities (≥0.11.1):** validate the app id, canonical
`poseidon-bn254-4-v1` commitment (or `poseidon-bn254-4-v2` for a version-2 KMS key,
≥0.12.0; [KMS.md](KMS.md#version-2-keys)) and material — one commitment per material and
scheme, on a node and across the app's nodes —, exact role/algorithm/derivation,
compressed public key, and matching successful `get_secret_resource` events for
KMS references. Derive the app signer's Ethereum address from its secp256k1 public
key and the TLS SPKI hash from its P-256 public key; compare node/TLS legacy fields.
The fixed commitment parameters and explicit proof extension boundary are in
[APP_IDENTITY.md](APP_IDENTITY.md). The generic secret itself has no signing curve.
Runtime data and the event log must both authenticate before using these fields.

**Legacy `kms_keys` format:** the KMS derives one key per
(app_id, material) and gives it only to signers registered on chain for the app, so the same
material yields the same address on every node of the app and across restarts, while the
`signer` above changes with every restart. A verifier that has checked the binding learns that
this TEE holds the key behind `address`, as given by the KMS that answered when it was taken. What to
check:

- believe the list only from evidence that holds up in full: the AS verified the quote, it names
  the registered signer, it echoes your challenge, the event log replays, the TD is out of debug
  mode with a TCB that is not revoked, and it runs a published production image. A dev image
  does not count: its operator has a shell in the TD, so its quote vouches for anything;
- every entry is in exactly the form above, and `address` is the address of `public_key`
  (tapp-cli drops any other entry and says so);
- every node that lists a material lists the same address for it, and no node lists two. Two
  addresses mean a node got a key from elsewhere, another KMS cluster or a substituted answer, and
  `verify-app` fails the run on it. Agreement shows the nodes share a cluster, not that it is the
  right one;
- so judge each key by its own `get_secret_resource` events (below). There must be one for this
  app: runtime_data names no app, and tapp-server lists a key only once its event is written, so a
  listed key no event of the app names is another app's. Each event records the KMS node that
  answered (`kms_url`) and whether the connection to it was checked against attestation
  (`kms_attested`: a verifier set and the node reached over TLS), as the client that made the
  request knew it. A key no event says was checked could have been substituted on the way.
  Which KMS answered is the owner's choice, so also compare `kms_url` with `docs/KMS.md` (and
  the node's current `verifier`/`kms` settings, printed by `verify-app`, with
  `docs/TAPPSCAN.md`).

The list covers the whole boot: a restarted tapp-server reads it back from this boot's
`get_secret_resource` events, and a key is listed only once its event is written. An app need
not ask again. tapp-server ≥ 0.12.0 measures a key once per boot: a later request for a key the
log already names adds no event, unless it is the first over a connection checked against
attestation or declares an identity no earlier event did. ≤ 0.11.1 adds an event for every
request, so an app there should keep the key in memory (0g-tapp#183).

Two rules that must be remembered:

1. **Hash exact received bytes.** ≥0.11.1 explicitly emits `app_id`, `identities` and `key_commitments`, including empty values. Optional legacy fields are omitted when unused. Do not reconstruct a legacy or current object to calculate its hash.
2. **The verifier hashes the bytes exactly as received and never re-serializes.**
   The `RuntimeData` struct is only for reading fields, not an encoder. The fields are written
   in sorted order, so the bytes as received are also the canonical JSON CoCo-AS computes (below).

Why sha512: TDX's `report_data` is exactly 64 bytes and sha512 fills it exactly. CoCo-AS checks the binding itself only when
handed the object as `structured_runtime_data` with `sha512` named (below); its default is sha384.

**Cost**: the quote alone can no longer state its own signer — this structure must accompany it. Evidence has always been the
`{quote, cc_eventlog}` JSON, so this is just one more field on the same object; nowhere in the system is a bare quote passed around.

**Compatibility**: evidence from before 0.4.0 has no `runtime_data` field, and `report_data` is the old 20-byte signer.
Both readings are supported (`tapp-common/src/verify.rs`); a missing field reports "server predates the challenge field"
rather than a signer mismatch.

### nonce: evidence is self-attesting, but has no notion of time

Nothing in the quote says when it was generated, so a cached quote and a fresh quote are cryptographically
indistinguishable. If the caller supplies a random value on each request, they become distinguishable:

```
$ tapp-cli -s <teeUrl> --insecure get-evidence --app-id <APP_ID> --nonce 0a1b2c3d…
  runtime_data: {"nonce":"0x0a1b2c3d…","signer":"0x…","tls_public_key":"0x…"}
  report_data : <sha512, 128 hex>
  challenge   : echoed — this quote was produced for this request
```

- It must be **random** — not a counter or a clock.
- For scenarios serving cached results to many readers (e.g. scan), don't pass a nonce — it couldn't represent any individual reader anyway.
- Older servers print `challenge : ignored — this server predates the nonce field`.

---

## ③ Verifying the quote signature + TCB (CoCo-AS gRPC `50004`)

trustee's docker-compose starts three services: **KBS `8080`**, **AS (coco-as-grpc) `50004`**, RVPS `50003`.
**The one that actually verifies evidence is the AS on `50004`, not the KBS on `8080`.** (The KBS's `/kbs/v0/attest` is RCAR key distribution;
it requires `report_data==hash(nonce,pubkey)` and returns 401 for any signer-bound evidence — **do not use it for signature verification**.)

AS service: `attestation.AttestationService/AttestationEvaluate` (proto in trustee `protos/attestation.proto`).
`evidence` = `base64url(no-pad)` of the **raw evidence bytes** (i.e. the hex-decoded `{cc_eventlog,quote,runtime_data}`).

⚠️ Be careful to distinguish two things with the same name: the `runtime_data` field **in the AS request**, and the `runtime_data` field **inside** the evidence.

- Leave the AS request's `runtime_data` **empty** → the AS does not check the binding; it only verifies the quote signature chain (PCK→Intel root) + TCB, and parses
  `report_data` into the claims. §④ recomputes `sha512` locally to verify the binding itself, so leaving it empty is sufficient.
- Alternatively, let the AS check the binding: pass the evidence's own `runtime_data`, as its
  base64-decoded JSON text, as `structured_runtime_data` with `runtime_data_hash_algorithm`
  `sha512` (the default is sha384). The AS re-serialises it as canonical
  JSON (sorted keys, no whitespace) and hashes that, and tapp-server writes the fields in that
  order, so it matches. Not as `raw_runtime_data`: the AS compares raw data with `report_data`
  directly, unhashed.
  Both paths reach the same conclusion — just don't skip it on both sides.

```python
import binascii, base64, json, subprocess
raw = binascii.unhexlify(open('ev.hex').read().strip())
req = {"verification_requests": [
        {"tee": "tdx", "evidence": base64.urlsafe_b64encode(raw).rstrip(b'=').decode()}]}
open('/tmp/as_req.json','w').write(json.dumps(req))
# requires trustee's protos/attestation.proto locally. The AS (TAPPSCAN.md) speaks TLS with a
# self-signed certificate: -insecure only encrypts — check its key against the pin in TAPPSCAN.md
# (docs/verify_app.py does, and then trusts exactly that certificate with -cacert)
subprocess.run(
  "grpcurl -insecure -import-path . -proto attestation.proto -d @ "
  "tappscan.0g.ai:50004 attestation.AttestationService/AttestationEvaluate < /tmp/as_req.json",
  shell=True)
```

Returns an `attestation_token` (JWT / EAR format). Decode the payload and look at `submods.cpu0`:

| claim | meaning |
|---|---|
| `ear.status` | overall verdict: `affirming` pass / `warning` / `contraindicated` fail |
| `ear.trustworthiness-vector` | per-dimension scores: `2`=affirming, `32–95`=warning, `≥96`=contraindicated |
| `tdx.tcb_status` | `UpToDate` / `OutOfDate` / … |
| `tdx.advisory_ids` | matched Intel security advisories (`INTEL-SA-xxxxx`) |
| `tdx.quote.report_data` / `mr_td` / `rtmr_*` | measurements parsed by the AS, directly usable for the §④ reconciliation |

> AS builds from late 2026 spell these with underscores — `ear_status`, `ear_trustworthiness_vector`
> — and carry the quote's claims (`tcb_status`, `quote`, `td_attributes`, `uefi_event_logs`) under
> `ear_attester_claims.claims` instead of `ear.veraison.annotated-evidence.tdx`. tapp-cli reads
> both; a script of your own should too, since an AS on `:latest` changes under you.
>
> Verdict essentials: only `ear.status == affirming` means the quote is trusted. An `OutOfDate` TCB drives the `hardware` dimension
> to ≥96 → `contraindicated` (the quote is genuine, but the platform firmware/microcode is outdated and the TCB needs upgrading).

---

## ④ Parsing the evidence + reconciling

Decoded evidence(hex) = `{ cc_eventlog: <base64>, gpu_evidence: null, quote: <base64>, runtime_data: <base64> }`
(`runtime_data` only exists from v0.4.0+, see §②).

`gpu_evidence` is `null` on a CPU-only node, and on a GPU node whose driver is absent or whose
GPUs are not in confidential-computing mode — it is not an error in itself, but on a node you
expect to have GPUs it means the GPU half of the attestation is missing. See
[§ GPU evidence](#gpu-evidence-confidential-gpus) below for what it holds when it is present.

### Verify the report_data binding + read the signer (v0.4.0+)

```python
rd_bytes = base64.b64decode(j["runtime_data"])          # as-is bytes, do NOT loads then dumps
assert bytes.fromhex(report_data) == hashlib.sha512(rd_bytes).digest()   # binding holds
rd = json.loads(rd_bytes)
signer_ok  = rd["signer"].lower() == onchain_signer.lower()
nonce_ok   = rd.get("nonce","").lower() == "0x" + my_nonce.hex()          # only check if a nonce was sent
tls_pubkey = rd.get("tls_public_key")                                     # may be absent
kms_keys   = rd.get("kms_keys") or []   # [{address, material, public_key}], may be absent; see §②
```

Verify the binding first, then read the fields — doing it in the reverse order amounts to trusting a piece of JSON not covered by the quote.

Old evidence (no `runtime_data`) uses the legacy reading: the first 20 bytes of `report_data` == signerAddress.

### Quote measurements / report_data — taken directly from the AS parse result in §③

**Do not hand-roll quote byte offsets to extract measurements.** The field offsets inside the TD body are fixed, but **the body's starting offset within the quote varies with the quote version**:
v4 header = 48 bytes, **v5 header = 54 bytes**. Hardcoding `q[48:]` on a v5 quote shifts everything by 6 bytes, mistaking the tail of RTMR3 for the prefix of report_data — this is a pit that has actually been fallen into.

The AS (§③) has already aligned and parsed correctly per version; just read the token's `submods.cpu0.ear.veraison.annotated-evidence.tdx.quote.body`:

```python
cpu0 = claims["submods"]["cpu0"]
tdx = cpu0.get("ear.veraison.annotated-evidence", {}).get("tdx") or cpu0["ear_attester_claims"]["claims"]
qb = tdx["quote"]["body"]
report_data = qb["report_data"]   # v0.4.0+: sha512(runtime_data); older versions: first 20 bytes = signer
mrtd        = qb["mr_td"]
rtmr3       = qb["rtmr_3"]
```

| field | meaning |
|---|---|
| MRTD (`mr_td`) | TD initial memory measurement (firmware/VM image); identical across machines with the same image |
| RTMR0/1/2 | firmware config / boot (shim·grub) / OS (grub commands·kernel·initrd) |
| RTMR3 | runtime: cryptpilot FDE (old images) + tapp operations |
| `report_data` | v0.4.0+: `sha512(runtime_data)`, signer read from `runtime_data.signer`. Older versions: signer at **offset 0** (first 20 bytes), rest zero-padded. **An RTMR (anything that isn't report_data) must never be treated as the signer** |

> The safe way to obtain the signer: first verify `report_data == sha512(runtime_data as-is bytes)` per the above, then read
> `runtime_data.signer` and compare with the on-chain `signerAddress`. Only for old evidence fall back to "take the first 20 bytes of `report_data`,
> and **search** for the on-chain `signerAddress` as a substring" — this neither hardcodes quote offsets nor loses the chain value as the anchor.
> (If you absolutely must parse offline by hand, the header length must be decided by the version in `quote[0:2]`: v4→48, v5→54, then take report_data at `body[520:584]`.)

### cc_eventlog (TCG2, SHA-384 throughout)

Read it the way the AS does, and read only what the quote vouches for. Three rules, each of
which closes a forgery that a plain walk to the end of the buffer lets through:

- **Stop at the end marker.** The attestation agent ends the log with 8 bytes of `0xFF`; the
  AS's parser stops at a header whose register index and type are all ones (or all zeros).
  Bytes after it are never read by the AS — someone on the path can append a `start_app`
  there.
- **Every RTMR3 event in the agent's form:** each event logged under register index 4 (RTMR3)
  must be `EV_EVENT_TAG`, tag id `AAEL` (`0x4141454c`), size field equal to the text's length,
  and a SHA-384 digest equal to SHA-384 of the whole tagged event data (tag ‖ size ‖ text) —
  or the log is rejected, not just the event. Skipping such an event instead would let anyone
  change one byte of a measured `start_app` or `stop_app` so it is skipped, while its digest,
  left alone, still replays.
- **Replay RTMR3.** Those events' digests, extended in order (`rtmr = sha384(rtmr ‖ digest)`
  from 48 zero bytes), must give the quote's RTMR3: `body[472:520]` behind the version's header.
  Then everything read was measured and nothing measured was left out, whatever any other parser
  makes of the bytes.

```python
def runtime_events(log_b64, quote_b64):
    log = base64.b64decode(log_b64); ALG = {4:20, 0xb:32, 0xc:48, 0xd:64}
    o = 8 + 20; ds, = struct.unpack_from('<I', log, o); o += 4 + ds          # skip SpecID
    texts, rtmr = [], bytes(48)
    while o + 12 <= len(log):
        pcr, et, cnt = struct.unpack_from('<III', log, o)
        if (pcr, et) in ((0xFFFFFFFF, 0xFFFFFFFF), (0, 0)): break             # end marker
        o += 12; d384 = None
        for _ in range(cnt):
            alg, = struct.unpack_from('<H', log, o); n = ALG.get(alg, 48)
            if alg == 0xc: d384 = log[o+2:o+2+n]
            o += 2 + n
        dl, = struct.unpack_from('<I', log, o); o += 4; data = log[o:o+dl]; o += dl
        if pcr != 4 or et == 0x3: continue                                   # RTMR3 only; EV_NO_ACTION is not extended
        if not (d384 and et == 0x6 and len(data) >= 8
                and struct.unpack_from('<I', data, 0)[0] == 0x4141454c          # AAEL
                and struct.unpack_from('<I', data, 4)[0] == len(data) - 8
                and hashlib.sha384(data).digest() == d384):
            return texts, False                                              # reject the log, not the event
        rtmr = hashlib.sha384(rtmr + d384).digest()
        texts.append(data[8:].decode('utf-8', 'replace'))                    # "<domain> <operation/key> <value>"
    q = base64.b64decode(quote_b64); hdr = {4: 48, 5: 54}[struct.unpack_from('<H', q, 0)[0]]
    return texts, q[hdr+472:hdr+520] == rtmr                                # use texts only if True
```

`docs/verify_app.py` and tapp-cli (`tapp-common/src/verify.rs`, `tcg_events` / `tapp_texts` /
`rtmr3_replays`) read it this way.

### Measurement matching rules (against AS reference values)

| field | match mode | notes |
|---|---|---|
| MRTD / shim / grub / kernel | exact | identical for the same image |
| initrd | exact | **may differ per machine**; each matches its own reference value |
| kernel_cmdline | **OR** | see below |
| report_data binding | = `sha512(runtime_data)` | verify the binding before reading fields |
| `runtime_data.signer` | = on-chain signerAddress | see above |
| `runtime_data.nonce` | = the challenge sent with this request | only checked if `--nonce` was passed |
| `runtime_data.tls_public_key` | = sha256 of the certificate public key obtained in the handshake | may be absent (app never requested a TLS key) |
| `runtime_data.identities` / `key_commitments` | exact app/role/algorithm/source/derivation, public-key/address/SPKI correspondence, canonical commitments (one per material and scheme) and matching successful replayed events | ≥0.11.1; see [APP_IDENTITY.md](APP_IDENTITY.md) |
| Legacy `runtime_data.kms_keys` | each `address` = the address of its `public_key`; one address per material across the app's nodes; each key named by a `get_secret_resource` event of the app with `kms_attested: true` and a `kms_url` you trust | legacy schema compatibility; see §② |
| compose / volumes / image hash | = corresponding on-chain field | see §① encoding rules |

**kernel_cmdline has two reference values (new/old grub); matching either one passes:**

| | kernel path spelling | example digest |
|---|---|---|
| new grub | `/vmlinuz-<ver> root=… ip=dhcp` (relative to `$root`) | `7dd3d3d1…` |
| old grub | `(hd0,gptN)/boot/vmlinuz-<ver> root=… …` (full grub device path) | `bad43ebbd…` (GCP 6.17 kernel example) |

The kernel and parameters are exactly the same in both; the only difference is the textual spelling of the kernel path → different hashes.
digest = `SHA384(cmdline string)` (with the `kernel_cmdline: ` prefix from the eventlog removed, and without the trailing null).
> Observed in practice: GCP images (new grub) only produce the `/vmlinuz` form; old Aliyun images (old grub) produce the `(hd0,gpt3)/boot/vmlinuz` form.

---

## RTMR3 runtime events (the data source for reconciliation)

RTMR3's `EV_EVENT_TAG` entries are runtime measurements in the uniform format `<domain> <key/operation> <value>`, split into two classes by domain:

### cryptpilot (old Aliyun images, full-disk encryption FDE)

domain `cryptpilot.alibabacloud.com`, produced during the initrd stage, ordered before the tapp events.
**Only old images that use cryptpilot have these**; new GCP images do not.

| key | value | meaning |
|---|---|---|
| `load_config` | `<SHA-384>` | cryptpilot configuration measurement |
| `fde_rootfs_hash` | `<hash>` | full-disk-encrypted rootfs hash |
| `initrd_switch_root` | `{}` | initrd switch-root marker |

### tapp operations

domain `tapp.0g.com`, triggered by `start_app`/`stop_app`/`start_service`/`stop_service`/`get_app_secret_key`/`get_secret_resource`/`docker_login`/`docker_logout`/
`add_to_whitelist`/`remove_from_whitelist`/`withdraw_balance`, and `claim_config`/`update_trust_anchors`/`claim_resumed`/`apps_resumed` (below)
(code: `extend_measurement()` → AA `extend_runtime_measurement`; the names are in `src/measurement_service.rs`):

```
tapp.0g.com <operation> {"app_id","operation","result","error",
  "compose_hash","volumes_hash","image_hash","deployer","timestamp"}
```

- For reconciliation, take **what the app runs now**: the state of its last `start_app` or `start_service` with `result:"success"` (each states the compose, volumes and every service's image; `start_service` may have restarted a service on another image) — nothing, if a successful `stop_app` follows — and compare that with the chain. Taking the last `start_app` whose `compose_hash` matches the chain instead would pass a node whose app was since restarted on another compose or image.
- Both success and failure are recorded (failure: `result:"failed"` + error text + empty `image_hash:{}`).
- `docker_login` records `registry/username/signer/timestamp` (no password).
- In tapp-server ≥0.11.1, successful `get_secret_resource` events carry canonical
  `material` (lowercase hex without `0x`) and a `key_commitment`. App-signing and TLS
  derivations also carry their typed `identity`. The event must be measured before
  releasing the key or publishing its metadata; a process restart restores that metadata
  from the successful events of the same boot. Each KMS derivation also records `kms_url`
  (the answering node) and `kms_attested` (whether its connection was checked against
  attestation).
- In tapp-server ≥0.12.0, `get_secret_resource` events carry only what is about the key:
  `app_id`, `operation`, `result`, `timestamp`, `material`, `kms_url`, `kms_attested`,
  `key_commitment` and, for app-signing and TLS keys, `identity`. They no longer copy the
  app's `compose_hash`, `volumes_hash`, `image_hash` and `deployer`, which made each event
  about 2 KB (0g-tapp#183). The deployment that took a key is the app's latest `start_app` /
  `start_service` / `stop_app` before the event in the log. A key the log already names is
  measured again only when the new event would say more: the first `kms_attested: true`, or
  an `identity` no earlier event declared.
- Legacy snapshots may instead carry `address` and `public_key`, matching
  `runtime_data.kms_keys`, and may preserve the caller's original material spelling.
  Legacy TLS events have no `address`; current TLS identities reference a commitment.
- Register index: the attestation agent logs its events under index 4 (RTMR3). One it writes while recovering from a crash it logs under index 1, though it extends RTMR3: such a log does not replay, at the AS or here.

### Reading key-access events with EMPTY hashes (the restart window)

This applies to `get_secret_resource` events from tapp-server ≤0.11.1, which copy the app's
hashes. From 0.12.0 they carry none, and the same bracketing below (the `stop_app` and
`start_app` around the event) tells which compose fetched the key.

In real traces, bursts of `get_app_secret_key` / `get_secret_resource` events
appear with `compose_hash`/`volumes_hash`/`image_hash` all empty. This is not
data loss and not an unattributed key grab — it is a deterministic artifact of
how the measured server code works, and its meaning can be derived from that
code rather than taken on trust:

**Mechanics.** Each event copies the server's in-memory record of the app *at
the moment of the fetch*. `stop_app` clears the recorded hashes (an empty hash
is the code's "stopped" marker), and a restart's `start_app` writes the new
ones only when the deploy completes — but `docker compose up` has already
launched the containers midway, and their init processes fetch keys
immediately. Every fetch inside that stop→start window therefore copies an
empty record. The same mechanics also mean the window cannot appear on a first
deploy: with no record at all the fetch is refused outright (`App not found`),
so empties occur only between a measured `stop_app` and a measured `start_app`.

**Why the key still went nowhere unaccounted.** Three facts, each checkable
independently, bound the recipient:

1. These RPCs are **socket-only** (`MethodPermission::LocalOnly`): the key can
   only have been handed to a container on this same measured CVM — there is no
   path to an external caller. This is in the measured server binary, so it is
   not a claim, it is part of what the quote attests.
2. Which containers can exist on the CVM is **fully enumerated by the log**:
   every deploy is a measured `start_app` carrying its compose hash.
3. The empty burst is **bracketed** by a `stop_app` (still carrying the old
   hashes) and a `start_app` (carrying the new ones) — so the fetching
   container belongs to one of exactly two composes, both of whose fingerprints
   are on the record.

Conclusion a verifier can draw: an empty-hash key access proves *that* a key
was fetched (that is the point of measuring it) by a container of either the
outgoing or the incoming compose — never by anything outside the evidence. The
event is honest ignorance of *which of the two*, not absence of accountability.

### claim_config (runtime claiming of owner+config; mandatory check for canonical images)

Canonical images do not bake in owner/kbs (one set of golden reference values network-wide, at path `<env>.json` with no owner layer),
so **the entire runtime configuration moved from static measurements into the runtime event log**:

```
tapp.0g.com claim_config {"owner":"0x<owner>","kbs_node_urls":["…"],
  "tls_key_source":"local|kms","scan_url":"…","scan_public_key":"0x…",
  "operation":"claim_config","timestamp":<ts>}
```

Reconciliation rules (add one step to §④):

1. A **`claim_config` event must exist** in the event log (none → the node is ownerless or took an unmeasured path: the owner cannot be checked; tapp-cli warns, exit 2 — reject it where the owner matters);
2. If there are multiple (e.g. config mode restarting across processes), **the `owner` of all `claim_config` events must be identical**;
3. `owner` == the owner registered on-chain for this node (mismatch → the owner was squatted or the registration does not match; reject);
4. `kbs_node_urls` / `scan_url` are for audit: which KMS cluster and which verifier the node claimed at the time. A later `update_trust_anchors` event (`update-trust-anchors`) carries the anchors in full after each change, so the newest of `claim_config` / `update_trust_anchors` is what the node uses now. (Whether a KMS key was taken over a checked connection is recorded in the key's own `get_secret_resource` event, not inferred from these.) Events from tapp-server before 0.9.0 also carry `chain_rpc_url` / `chain_contract_address`; they were a label only (nothing used them) and are no longer recorded — a node can be registered on more than one chain.

The claim event is produced by the first claim after boot (dynamic mode via the ClaimConfig RPC, or automatic claiming at startup in config.toml preset mode).
On every VM reboot the RTMRs are zeroed, the claim happens again, and it is measured again — the owner and the quote always share a lifecycle.
A tapp-server restarted within the same boot measures what it read back instead: `claim_resumed` (the owner and anchors, which must repeat the claim / update before it) and `apps_resumed` (each app's owner and hashes, which must be the state after its last `start_app`/`start_service`/`stop_app` or the one before); anything else was written by something other than tapp-server (`verify-app` checks both).

**`tapp-cli verify-app` already performs the rules in this section automatically** (v0.3.0+): in chain mode the reconcile line prints
`owner✓/✗/?` (✓ = claim_config owner == on-chain owner; ✗ = mismatch, or claim events that contradict each other,
Result ❌; ? = no claim_config event, so the owner is not checked — the owner line says ⚠️, exit 2). Since v0.9.0 it also compares the boot chain itself, locally, against the published
`verifier/reference-values/…/<env>.json` (read from the AS's signed token, as tappscan does) and names the image; on no match it
prints the measured components in the reference-value JSON format, ready to publish.

---

## GPU evidence (confidential GPUs)

On a node built with `ENABLE_GPU=1` (see [`cvm/GPU.md`](../cvm/GPU.md)) running confidential GPUs,
`gpu_evidence` carries one entry per GPU:

```json
{ "collection_time": "2026-09-24T07:38:03.993595964Z",
  "evidence_list": [ { "index": 0,
                       "name": "NVIDIA H100 80GB HBM3",
                       "uuid": "GPU-87bf5184-…",
                       "cc_enabled": true,
                       "driver_version": "580.178.04",
                       "vbios_version": "96.00.D9.00.01",
                       "attestation_report": "<base64, 8192 bytes>",
                       "certificate": "<base64>" } ] }
```

`cc_enabled: false` means the GPU is present but not in confidential-computing mode — the report
is then about a GPU that does not protect anything, so treat it as a failed check, not a warning.

### Binding the GPU report to the TDX quote

The reason this field lives inside the TDX evidence rather than being fetched separately: each
GPU report carries a nonce, and that nonce is **the first 32 bytes of the quote's `report_data`**
— which §② already showed is `sha512(runtime_data)`, and `runtime_data` carries the caller's own
challenge. So one chain runs from the challenge you sent, through the CPU quote, into every GPU
report. Without checking it, a genuine GPU report from some other machine (or some other moment)
would pass.

The nonce sits at **offset 4** of the decoded `attestation_report` (an SPDM MEASUREMENTS
response), so verify it directly:

```python
h        = hashlib.sha512(base64.b64decode(j["runtime_data"])).digest()
assert bytes.fromhex(report_data) == h                     # §④: quote binds runtime_data
for g in j["gpu_evidence"]["evidence_list"]:
    assert g["cc_enabled"] is True
    rep = base64.b64decode(g["attestation_report"])
    assert rep[4:36] == h[:32]                             # GPU report binds to THIS quote
```

Measured end to end on GCP `a3-highgpu-1g` (TDX + H100, tapp-server 0.8.0) with a random
challenge: `sha512(runtime_data)` == quote `report_data` == `06c9f5df…bc59`, and its first 32
bytes were found at offset 4 of the GPU report.

The GPU report's own signature and certificate chain are verified against NVIDIA's device
identity (NRAS or a local verifier); that step is outside this document, and skipping it means
you checked the report is *fresh and bound to this node* but not that it is *genuine*.

---

## TLS: connecting "the verified TEE" to "the endpoint I am talking to" (v0.4.0+)

What ①②③④ above prove is "this node of this on-chain app is really running the registered code inside a genuine TEE". But what a client
actually needs is "**the peer of the TLS connection I have right now** is that node" — the rope tying these together is
`runtime_data.tls_public_key`.

```
①②③④  →  this TEE is trusted, and the sha256 of its TLS public key = H
handshake →  sha256 of the public key in the peer's certificate = H'
H == H' →  the peer of this connection is that TEE
```

The app obtains `key_pem` / `cert_pem` via `get-app-tls-cert` (socket-only) and serves HTTPS directly, without doing any
cryptographic work itself. On the client side, one command computes `H'`:

```bash
openssl s_client -connect HOST:PORT </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der \
  | openssl dgst -sha256
```

`tapp-cli verify-app` prints `H` along with that command (`tls key : <sha256>`), so the reconciliation is a single eyeball step.

**Two trust layers; the second is optional:**

| | who binds what | what the client has to do |
|---|---|---|
| Layer 1 (evidence) | the evidence binds the TLS public key to a TEE — **no CA needed** | compare `H` and `H'` itself |
| Layer 2 (CA) | a CA binds a domain name to the same public key | nothing — the system trust store passes it automatically |

In layer 1, a self-signed certificate is **no weaker than a CA-signed one** — what is checked is the public key, not the issuer. The CA (`ca_url`) exists only so that
clients that don't perform this check (browsers, anything using the system trust store) also accept the same certificate.

**Whether the public key can be pinned depends on the key source** (`[server].tls_key_source` in `config.toml`, or
`claim-config --tls-key-source`):

| | derived from | same after a restart? | what the evidence says |
|---|---|---|---|
| `local` (default) | this CVM's signer | **no** — the signer is new at every boot, and every time tapp-server restarts | "this exact TEE instance" (strongest) |
| `kms` | KMS derives from `(app_id, "tls")` | yes, and identical on every node of the app | "some TEE of this app" |

If you want pinning, CT monitoring, or ACME renewal, you must use `kms` — `local` changes the public key on every restart, breaking all of those. Conversely,
`local` depends on neither the KMS nor on-chain registration and works from first boot. `local` is the default because it always works; stability is something you
opt into when you need it.

**Bound to the connection (≥0.12.0, the node's :50052 listener).** `H == H'` proves the peer
holds the TEE's key, not that the peer *is* the TEE: whoever has a copy of the key completes
the handshake too, and can relay your challenge to the genuine node and return its fresh
evidence. So the TLS listener is TLS 1.3 only and `GetEvidence` over it adds
`runtime_data.tls_exporter`, the connection's exporter, which both ends derive from that
connection's handshake and nobody else can (the key only signs the handshake). A relay holds
two connections, so the evidence names its connection to the node, not yours:

```
your exporter of this connection = E, the key the server presented on it = K
evidence fetched over this connection: runtime_data.tls_exporter = E', runtime_data.tls_public_key = K'
E == E' and K == K'  →  the TEE whose evidence this is, holding the key you connected with, is the
                         other end of this connection; send on it, do not reconnect
```

The exporter says the connection ends in the TEE that produced the evidence. The key says which
TEE that is: pin the one you mean, and the evidence has to attest that very key.
`tapp-cli --attest-connection --tls-pin <the node's pin>` does this before any command (it
refuses to run without the pin); `verify-app` direct mode shows it as `connection :`.

Asked about an app (`verify-app --app-id <app>` against tapp-server), the evidence attests the
app's key as K′, not the listener's, so K == K′ cannot hold. `verify-app` then fetches the node's
own evidence on the same connection first: E == E′, K == K′ and a quote the AS verified say which
TEE is at the other end. That TEE must also run a published tapp image that is not a dev one, on
a platform that passes, with a log that replays: the socket has evidence made for any app naming
any connection, so anything else at the other end — a dev image's operator has a shell — could
have another node make the app's evidence for this connection and pass it on. Only then must the
app's evidence, on that connection, name E (not none) and the app; otherwise `connection : ✗`.

An app's own endpoint is a connection tapp-server never sees. app-tls, terminating TLS in front
of the app, names it instead: it sends `GetEvidence` the exporter of the connection it was asked
on (`GetEvidenceRequest.tls_exporter`), which tapp-server accepts **only over the Unix socket and
only for an app** — over the network a caller could otherwise have the node vouch for any
connection, and the node's own evidence names only connections the node terminated itself.
`verify-app --endpoint https://host:port` checks an app that way, reconciled with the registry;
[APP_TLS.md](APP_TLS.md) has the four steps for a client of your own. A process on the node
that can open the socket can name any connection for any app — the socket is trusted that far
already, since it hands out every app's key — so the binding proves the connection ends in this
TEE, not in a particular container of it. Any TLS 1.3 library exposes the exporter (Go `ExportKeyingMaterial`, Node
`exportKeyingMaterial`, rustls `export_keying_material`, OpenSSL
`SSL_export_keying_material`); Python's `ssl` module does not, use pyOpenSSL. Label
`EXPERIMENTAL-0g-tapp-evidence`, no context, 32 bytes. `docs/verify_app.py` fetches through
grpcurl, which does not expose it, so it cannot make this check.

---

## Live walkthrough: `0g-agentic-id-attestor` (run end-to-end strictly per this document)

> This walkthrough ran on a node **older than 0.4.0**, so in ④ the signer was read the legacy way (first 20 bytes of `report_data`)
> and the evidence contained no `runtime_data`. On 0.4.0+ nodes, first verify the `sha512` binding then read `runtime_data.signer`;
> all other steps are unchanged.

Input `app_id = 0g-agentic-id-attestor`, fully automatic (script in the appendix §):

```
① on-chain:
   getAppInfo  → composeHash 740e9c57…2751d8 / volumesHash .env:<digest>\n / imageHashes[sha256:b7aaa6…, sha256:4b7183ac…]
   getNodeList → [0x6C30D1E9392eaF67DAB66c4962249DE821CD335f]
   getNode     → teeUrl http://47.84.230.10:50051   stake 1 0G
② fetch evidence: get-evidence @ 47.84.230.10  (old Aliyun image: MRTD 060000…, cryptpilot FDE, old grub)   ✅
③ AS verification @ 35.253.66.70:50004 (AttestationEvaluate): token returned, quote signature✅, report_data parsed = 0x6C30…335f
        but tcb_status=OutOfDate (INTEL-SA-01036 and 7 more) → ear.status=contraindicated  ⚠️ platform TCB outdated
④ reconcile:
   node signer  0x6C30…335f      == first 20 bytes of AS report_data   ✅
   composeHash  740e9c57…2751d8   == start_app(ts 1781099341).compose ✅
   volumesHash  .env:<digest>\n   == start_app.volumes_hash (rebuilt)  ✅
   imageHashes  sha256:b7aaa6…/4b7183ac… == start_app.image_hash       ✅
```

**Node verdict**: identity + code measurement reconciliation **all passed** (①②④); AS verification: **endpoint reachable, quote genuine**, but this node's
**TCB is outdated**, causing `contraindicated` (③) — a genuine security finding (platform firmware/microcode needs upgrading), not a verification failure.
①②③④ have all been run end-to-end on real hardware.

---

## Quick checklist (input = app_id)

1. Read registration info + each node's teeUrl from the chain: `getAppInfo` / `getNodeList` / `getNode`.
2. For each node: `get-evidence --app-id <id> --nonce <random hex>` at its teeUrl (`--insecure` for an `https://` teeUrl, §②).
3. Verify quote signature + TCB: submit `AttestationEvaluate` to **the CoCo-AS in [TAPPSCAN.md](TAPPSCAN.md)** over TLS, its key checked against the pin there (leave the AS request's `runtime_data` empty); check `ear.status==affirming` and `tcb_status==UpToDate` (**do not use the KBS on 8080 — that is RCAR key distribution and will 401**).
4. Reconcile:
   - first verify `report_data == sha512(evidence.runtime_data as-is bytes)`, then read `runtime_data.signer` == on-chain signerAddress (never hand-roll quote offsets; for old evidence without this field, fall back to the first-20-bytes reading);
   - if a nonce was sent, check that `runtime_data.nonce` echoes it (distinguishes a fresh quote from a cached one);
   - `runtime_data.tls_public_key` (if present) == sha256 of the certificate public key obtained in the handshake;
   - `runtime_data.kms_keys` (if present), only from evidence that verified in full, including a replaying event log, a passing platform and a published production image (not a dev one): each address is its public key's; every node that lists a material lists the same address for it, and no node lists two; each listed key is named by a `get_secret_resource` event of this app, one of which has `kms_attested: true` and a `kms_url` of the cluster you trust;
   - compose/volumes/image hash == on-chain (per the §① encoding); MRTD/boot chain == AS reference values (cmdline is OR).
5. Replay RTMR3 from the log against the quote, every RTMR3 event in the agent's form (end marker, index 4, `AAEL`, digest of the event's own bytes); then, in RTMR3, recognize cryptpilot (old images) + take what the app runs now — the state of its last successful `start_app` or `start_service` (each states every service's image; a successful `stop_app` after it means nothing runs) — for the compose/image/volumes reconciliation + reconcile the `claim_config` owner (claims naming different owners, or a `claim_resumed` with no `claim_config` before it, fail it).
