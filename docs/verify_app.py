#!/usr/bin/env python3
"""
tapp node verifier. The only input is an app_id; everything else is automatic:
read the chain, fetch evidence, verify the quote at the AS, compare the boot chain with
the published reference values, reconcile the evidence with the chain. The same logic as
`tapp-cli verify-app` (tapp-common/src/verify.rs, refvalues.rs), less the checks listed at
the end: where those apply, this script can pass a node verify-app fails or warns about.

Requires: cast (foundry), tapp-cli, grpcurl, and attestation.proto alongside this file.
Usage: python3 verify_app.py <app_id>

Environment overrides: CAST, TAPP_CLI, REGISTRY, RPC_URL, AS_ENDPOINT, AS_PUBKEY,
REFERENCE_VALUES, RELAY. AS_PUBKEY pins the AS's TLS key (current value in TAPPSCAN.md);
without it the AS is unauthenticated and the verdict says so. Exit status: 0 clean, 1 a
failure (including a dev image on mainnet, as the scan judges it), 2 passed with a warning
(unpinned AS, dev image off mainnet, lagging TCB, values unavailable). Two TappRegistry
deployments exist and an app lives on exactly one of them, so REGISTRY has to name the
right one. See contract/CONTRACTS.md.

The AS is relied on for the quote's signature chain, TCB and the event-log replay. The
boot chain is compared HERE against the published reference values
(0gfoundation/0g-tapp@dev:verifier/reference-values, or REFERENCE_VALUES=<dir>).

A node whose port is closed to you is reached through its registry's scan relay (RELAY
overrides it). Transport only: the evidence is checked exactly the same way, and the
quote must echo the random challenge sent for it.

Each node's KMS keys (runtime_data.kms_keys, the keys the app took with GetSecretResource)
are listed when its evidence can be believed, and a material with more than one key attested
fails the app. Left out here, and done by tapp-cli verify-app: the owner check (claim_config
against the on-chain owner) and printing the node's KMS settings; and for KMS keys,
re-deriving each address from its public key, reading keys only the event log names,
failing keys no event of the app names, and warning about keys whose event says the KMS was
not checked against attestation.

This script preserves legacy node/KMS verification only. It does not validate or
authorize the >=0.11.1 identities/key_commitments schema or future evidence.extensions.
Use tapp-cli >=0.11.1 (>=0.12.0 once an app takes version-2 KMS keys, committed as
poseidon-bn254-4-v2) or Scan's identities_verified result for typed app/TLS identity
discovery; absence of legacy kms_keys is not proof that no KMS key was acquired."""
import sys, os, json, base64, struct, subprocess, re, binascii, hashlib, secrets
import atexit, shlex, shutil, tempfile
import urllib.parse, urllib.request, urllib.error

APP   = sys.argv[1] if len(sys.argv) > 1 else "0g-agentic-id-attestor"
CAST  = os.environ.get("CAST", "cast")
CLI   = os.environ.get("TAPP_CLI", "tapp-cli")
C     = os.environ.get("REGISTRY", "0x2Ce80374318B1d7Fb3345724457a182E0ad165c9")  # TappRegistry (0G testnet)
R     = os.environ.get("RPC_URL", "https://evmrpc-testnet.0g.ai")
# CoCo-AS gRPC, verifies evidence. Same rule as tapp-cli: https:// = TLS, a bare
# host:port = plaintext. The TLS here is encryption without authentication unless
# AS_PUBKEY pins the AS's attested key (as tapp-cli verify-app --as-pubkey does).
# Any network's AS verifies any node: the default is the mainnet scan's (TAPPSCAN.md).
AS    = os.environ.get("AS_ENDPOINT", "https://tappscan.0g.ai:50004")
AS_PUBKEY = os.environ.get("AS_PUBKEY", "").lower().removeprefix("0x")
RELAYS = {"0x2ce80374318b1d7fb3345724457a182e0ad165c9": "https://tappscan-testnet.34-122-75-6.sslip.io",  # testnet
          "0x54874f536301c993922dd95097e3902e7fbfe612": "https://tappscan.0g.ai"}                         # mainnet
RELAY = os.environ.get("RELAY", RELAYS.get(C.lower(), "")).rstrip("/")
REFS  = os.environ.get("REFERENCE_VALUES", "")
PROTO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "attestation.proto")
# Scratch files in a directory only this user can open: at a fixed /tmp path another local
# user could pre-create a symlink, or swap the AS certificate the call below trusts.
TMP   = tempfile.mkdtemp(prefix="verify_app.")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)
ALG   = {4: 20, 0xb: 32, 0xc: 48, 0xd: 64}

def runtime_events(log_b64, quote_b64):
    """The `tapp.0g.com ...` texts the quote vouches for, and whether it does.

    Read as the AS reads the log: up to its end marker (a header of all ones or all zeros)
    or the first event that does not fit. RTMR3's events (logged index 4) must all be in the
    attestation agent's form: tagged AAEL, with SHA-384 of their own bytes as digest. And
    the log's RTMR3 events must replay to the quote's RTMR3, so that every one was measured;
    otherwise bytes the AS did not read could be read here as events."""
    log = base64.b64decode(log_b64); o = 8 + 20
    ds, = struct.unpack_from('<I', log, o); o += 4 + ds
    texts, rtmr = [], bytes(48)
    while o + 12 <= len(log):
        pcr, et, cnt = struct.unpack_from('<III', log, o)
        if (pcr, et) in ((0xFFFFFFFF, 0xFFFFFFFF), (0, 0)):
            break
        o += 12; sha384 = None
        for _ in range(cnt):
            if o + 2 > len(log):
                return texts, False
            a, = struct.unpack_from('<H', log, o); n = ALG.get(a, 48)
            if a == 0xc:
                sha384 = log[o + 2:o + 2 + n]
            o += 2 + n
        if o + 4 > len(log):
            break
        dl, = struct.unpack_from('<I', log, o); o += 4
        if o + dl > len(log):
            break
        data = log[o:o + dl]; o += dl
        if pcr != 4 or et == 0x3:      # RTMR3 by logged index, as the AS replays it
            continue
        # Every RTMR3 event must be in the agent's form, so that none can be changed to be
        # skipped below while its digest still replays.
        if not (sha384 is not None and et == 0x6 and len(data) >= 8
                and struct.unpack_from('<I', data, 0)[0] == 0x4141454c
                and struct.unpack_from('<I', data, 4)[0] == len(data) - 8
                and hashlib.sha384(data).digest() == sha384):
            return texts, False
        rtmr = hashlib.sha384(rtmr + sha384).digest()
        t = data[8:].decode('utf-8', 'replace')
        if t.startswith("tapp.0g.com "):
            texts.append(t)
    q = base64.b64decode(quote_b64)
    hdr = {4: 48, 5: 54}.get(struct.unpack_from('<H', q, 0)[0]) if len(q) >= 2 else None
    return texts, hdr is not None and q[hdr + 472:hdr + 520] == rtmr

print(f"### verifying app_id = {APP}\n")

def cast_call(sig, *args):
    out = subprocess.run([CAST, "call", C, sig, *args, "--rpc-url", R],
                         capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip())
    return out.stdout.strip()

def split_top(s):                       # split on top-level commas, respecting () and []
    parts, d, cur = [], 0, ""
    for ch in s:
        if ch in "([": d += 1
        elif ch in ")]": d -= 1
        if ch == "," and d == 0:
            parts.append(cur.strip()); cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur.strip())
    return parts

# ───────── 0. reference values: what an audited image measures ─────────
ANY_BSA = "_any_bsa"   # a UKI digest is compared against ANY boot-services application

def parse_set(raw):
    try:
        d = json.loads(raw)
    except ValueError:
        return None
    vals = {}
    for k, v in (d.items() if isinstance(d, dict) else []):
        m = re.fullmatch(r"measurement\.(.+)\.SHA-384", k)
        v = [x for x in (v if isinstance(v, list) else []) if x]
        if m and v:
            vals[ANY_BSA if m.group(1) == "uki" else m.group(1)] = v
    return vals or None

def load_refs():
    sets = {}
    if REFS:
        for root, _, files in os.walk(REFS):
            for f in files:
                if f.endswith(".json"):
                    p = os.path.join(root, f)
                    if (v := parse_set(open(p, "rb").read())):
                        sets[os.path.relpath(p, REFS)] = v
        return sets, REFS
    repo, ref, path = "0gfoundation/0g-tapp", "dev", "verifier/reference-values"
    def get(url, accept):
        req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "verify_app.py"})
        if os.environ.get("GITHUB_TOKEN"):
            req.add_header("Authorization", "Bearer " + os.environ["GITHUB_TOKEN"])
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read()
    commit = get(f"https://api.github.com/repos/{repo}/commits/{ref}", "application/vnd.github.sha").decode().strip()
    cache = os.path.join(os.path.expanduser("~/.cache"), "tapp-cli/reference-values", commit)  # shared with tapp-cli
    if not os.path.isdir(cache):
        tree = json.loads(get(f"https://api.github.com/repos/{repo}/git/trees/{commit}?recursive=1",
                              "application/vnd.github+json"))
        if tree.get("truncated"):
            raise RuntimeError("tree came back truncated")
        tmp = cache + ".tmp"
        for e in tree["tree"]:
            rel = e["path"].removeprefix(path + "/")
            if e["type"] == "blob" and e["path"].startswith(path + "/") and rel.endswith(".json"):
                raw = get(f"https://raw.githubusercontent.com/{repo}/{commit}/{e['path']}", "*/*")
                os.makedirs(os.path.dirname(os.path.join(tmp, rel)), exist_ok=True)
                open(os.path.join(tmp, rel), "wb").write(raw)
        os.rename(tmp, cache)
    for root, _, files in os.walk(cache):
        for f in files:
            p = os.path.join(root, f)
            if (v := parse_set(open(p, "rb").read())):
                sets[os.path.relpath(p, cache)] = v
    return sets, f"{repo}@{ref} ({commit[:12]}):{path}"

def boot_digests(logs):
    """Same selection rules as tapp-common/src/refvalues.rs and verifier/policy.rego."""
    m = {}
    add = lambda c, d: m.setdefault(c, set()).add(d)
    for e in logs:
        d = next((x.get("digest") for x in e.get("digests", []) if x.get("alg") == "SHA-384"), None)
        if not d:
            continue
        det = e.get("details") or {}
        if e.get("type_name") == "EV_EFI_BOOT_SERVICES_APPLICATION":
            add(ANY_BSA, d)
            paths = " ".join(x for x in det.get("device_paths", []) if isinstance(x, str)).lower()
            if "shimx64.efi" in paths: add("shim", d)
            elif "grubx64.efi" in paths: add("grub", d)
        elif e.get("type_name") == "EV_IPL":
            st = det.get("string") or ""
            if st.startswith("kernel_cmdline:"): add("kernel_cmdline", d)
            elif st.startswith("/vmlinuz"): add("kernel", d)
            elif st.startswith("/initrd"): add("initrd", d)
    return m

def identify(m, sets):
    """(matched label, closest (label, hits, of)) — exhaustive, like tapp-cli."""
    fmt = "grub" if "grub" in m else "uki"
    best = None
    for label, vals in sorted(sets.items()):
        hits = sum(1 for c, allowed in vals.items() if m.get(c, set()) & set(allowed))
        if hits == len(vals):
            return label, None
        same_fmt = ("grub" if ("grub" in vals or "shim" in vals) else "uki") == fmt
        if same_fmt and hits and (best is None or hits > best[1]):
            best = (label, hits, len(vals))
    return None, best

AS_CERT = os.path.join(TMP, "as_cert.pem")

def as_key_sha256():
    """sha256 of the AS's TLS public key (SPKI DER), as tapp-cli --as-pubkey compares it.
    The certificate is kept: the AS call below trusts exactly it, so the call is bound to
    the key checked here rather than to whatever answers a second connection."""
    hostport = AS.split("://", 1)[-1]
    pem = subprocess.run(f"openssl s_client -connect {hostport} </dev/null 2>/dev/null | openssl x509",
                         shell=True, capture_output=True, text=True, timeout=30).stdout
    if "BEGIN CERTIFICATE" not in pem:
        return "", ""
    open(AS_CERT, "w").write(pem)
    digest = subprocess.run(f"openssl x509 -in {shlex.quote(AS_CERT)} -pubkey -noout | openssl pkey -pubin -outform der"
                            " | openssl dgst -sha256", shell=True, capture_output=True, text=True).stdout
    name = subprocess.run(["openssl", "x509", "-in", AS_CERT, "-noout", "-subject", "-nameopt", "multiline"],
                          capture_output=True, text=True).stdout
    cn = re.search(r"commonName\s*=\s*(\S+)", name)
    return digest.strip().split()[-1].lower(), cn.group(1) if cn else ""

# The token is read, not signature-checked, so the channel is what makes "the AS said so"
# true. grpcurl cannot pin a key, but it can trust one certificate: the one whose key was
# just compared, so the call cannot be answered by anything else.
AS_AUTH = False
AS_TLS_ARGS = "-insecure"
if AS.startswith("https://") and AS_PUBKEY:
    seen, as_name = as_key_sha256()
    if seen != AS_PUBKEY:
        print(f"FAIL: the AS at {AS} presents key {seen or '(none)'}, not the pinned {AS_PUBKEY}")
        sys.exit(1)
    AS_AUTH = True
    AS_TLS_ARGS = f"-cacert {shlex.quote(AS_CERT)}" + (f" -servername {shlex.quote(as_name)}" if as_name else "")
else:
    print(f"WARNING: the AS at {AS} is NOT authenticated (set AS_PUBKEY; current value in "
          "docs/TAPPSCAN.md) — anyone on the path could forge the verdicts below\n")

try:
    REF_SETS, ref_src = load_refs()
    print(f"reference values: {ref_src} — {len(REF_SETS)} published image(s)\n")
except Exception as e:
    REF_SETS = None
    print(f"reference values: unavailable ({e}) — the boot chain is NOT checked\n")

def kms_entries(value):
    """The runtime_data.kms_keys entries in the one form tapp-server writes, and how many
    others there were. Matching that form also makes them safe to compare as strings and to
    print. tapp-cli additionally re-derives each address from its public key; this does not."""
    if not isinstance(value, list):
        return [], 0 if value is None else 1
    def ok(e):
        return (isinstance(e, dict)
                and isinstance(e.get("material"), str)
                and re.fullmatch(r"(?:[0-9a-f]{2}){0,256}", e["material"]) is not None
                and isinstance(e.get("address"), str)
                and re.fullmatch(r"0x[0-9a-f]{40}", e["address"]) is not None
                and isinstance(e.get("public_key"), str)
                and re.fullmatch(r"0x0[23][0-9a-f]{64}", e["public_key"]) is not None)
    good = [e for e in value if ok(e)]
    return good, len(value) - len(good)

def show_kms_keys(keys, dropped, why_not):
    if dropped:
        print(f"     note: {dropped} kms_keys entr{'y' if dropped == 1 else 'ies'} not in the "
              "form tapp-server writes, ignored")
    if not keys:
        return
    if why_not:
        print(f"     kms keys: {len(keys)} not shown — {why_not}")
        return
    for k in keys[:20]:
        label = k["material"] or "\"\" (the app's base key)"
        print(f"     kms key: {k['address']}  material {label}")
    if len(keys) > 20:
        print(f"              … and {len(keys) - 20} more")
    # A key is what the KMS that answered gave it, and which KMS that is is the owner's
    # setting. tapp-cli verify-app reads from each key's event whether that KMS was checked.
    print("              whether the KMS that gave them was checked: see tapp-cli verify-app")

# ───────── 1. read the registration off the chain ─────────
print("## 1. chain")
# On mainnet a dev image fails, as it does in the scan's verdict and so at the KMS.
# Fails closed: without the chain id a dev image on mainnet would only warn.
_cid = subprocess.run([CAST, "chain-id", "--rpc-url", R], capture_output=True, text=True)
if _cid.returncode != 0 or not _cid.stdout.strip().isdigit():
    print(f"FAIL: cannot read the chain id from {R}: {(_cid.stderr or _cid.stdout).strip()[:160]}")
    sys.exit(1)
MAINNET = _cid.stdout.strip() == "16661"
ai = cast_call("getAppInfo(string)((bytes,bytes,bytes[],address,uint256))", APP)
f = split_top(ai.strip()[1:-1])
app_compose_hex   = f[0][2:]                      # app-level shared defaults
app_volumes_bytes = bytes.fromhex(f[1][2:]) if f[1] != "0x" else b""
images            = [bytes.fromhex(x.strip()[2:]).decode("utf-8", "replace")
                     for x in f[2][1:-1].split(",") if x.strip()]
print(f"  composeHash = {app_compose_hex}  (app-level default)")
print(f"  imageHashes = {sorted(set(images))}")
nodes = re.findall(r"0x[0-9a-fA-F]{40}", cast_call("getNodeList(string)(address[])", APP))
print(f"  nodeList    = {nodes}")
if not nodes:
    print("FAIL: app is not on chain, stopping."); sys.exit(1)

all_ok = True
boot_all = None
warned = not AS_AUTH
kms_seen = {}   # material -> {address: [node signers]}, for the check across nodes
for signer in nodes:
    print(f"\n## node {signer}")
    # getNode returns this node's EFFECTIVE compose/volumes: its own per-node override if
    # it set one, otherwise the contract resolves the app-level default in. Reconcile
    # against these, not against getAppInfo's defaults — where an override exists the two
    # differ and using the app-level value reports a spurious failure.
    ni = cast_call("getNode(string,address)((string,uint256,uint256,bytes,bytes))", APP, signer)
    nf = split_top(ni.strip()[1:-1])
    teeUrl = nf[0].strip().strip('"')
    compose_hex   = nf[3][2:] if len(nf) > 3 and nf[3] != "0x" else app_compose_hex
    volumes_bytes = bytes.fromhex(nf[4][2:]) if len(nf) > 4 and nf[4] != "0x" else app_volumes_bytes
    print(f"  teeUrl = {teeUrl}")
    if compose_hex != app_compose_hex:
        print(f"  note: this node overrides composeHash: {compose_hex}")

    # ───────── 2. fetch evidence ─────────
    # A fresh nonce per node: a quote authenticates itself but is undated, so without a
    # challenge a replayed cached quote is indistinguishable from a new one. Must be
    # random — never a counter or a clock.
    nonce = secrets.token_bytes(16)
    raw = relayed = None
    try:
        # An https teeUrl is the node's :50052 listener, self-signed per boot: encryption
        # only (--insecure) is enough, since the evidence is checked below on its own.
        tls = ["--insecure"] if teeUrl.startswith("https://") else []
        ev = subprocess.run([CLI, "-s", teeUrl, *tls, "get-evidence", "--app-id", APP,
                             "--nonce", nonce.hex()],
                            capture_output=True, text=True, timeout=30)
        m = re.search(r'Evidence \(hex\): ([0-9a-f]+)', ev.stdout)
        direct_err = None if m else (ev.stdout + ev.stderr).strip()[:160]
        raw = binascii.unhexlify(m.group(1)) if m else None
    except subprocess.TimeoutExpired:
        direct_err = "no answer within 30s"
    if raw is None and RELAY:
        # The node's port may be open only to the scan. Transport only: the bytes are
        # checked below exactly as if fetched directly, challenge included.
        url = (f"{RELAY}/api/apps/{urllib.parse.quote(APP, safe='')}/nodes/{signer}/evidence"
               f"?nonce=0x{nonce.hex()}")
        try:
            with urllib.request.urlopen(url, timeout=90) as resp:
                raw = base64.b64decode(json.load(resp)["evidence"])
            relayed = RELAY
        except (urllib.error.URLError, KeyError, ValueError) as e:
            detail = e.read().decode(errors="replace").strip() if isinstance(e, urllib.error.HTTPError) else e
            direct_err = f"{direct_err}; relayed by {RELAY}: {str(detail)[:160]}"
    if raw is None:
        print(f"  2. FAIL fetching evidence: {direct_err}")
        all_ok = False; continue
    j = json.loads(raw)
    print(f"  2. ok, evidence ({len(raw)} B)"
          + (f" — the node did not answer here; relayed by {relayed} (transport only)" if relayed else ""))

    # ───────── 3. verify quote signature + TCB (CoCo-AS gRPC 50004) ─────────
    req = {"verification_requests": [
            {"tee": "tdx", "evidence": base64.urlsafe_b64encode(raw).rstrip(b'=').decode()}]}
    as_req = os.path.join(TMP, "as_req.json")
    open(as_req, "w").write(json.dumps(req))
    out = subprocess.run(
        f"grpcurl {AS_TLS_ARGS if AS.startswith('https://') else '-plaintext'} "
        f"-import-path {os.path.dirname(PROTO)} -proto {PROTO} "
        f"-d @ {AS.split('://', 1)[-1]} attestation.AttestationService/AttestationEvaluate < {shlex.quote(as_req)}",
        shell=True, capture_output=True, text=True, timeout=90)
    tm = re.search(r'"attestationToken":\s*"([^"]+)"', out.stdout)
    as_status = tcb = as_report_data = None
    boot = "not checked"; boot_ok = None; replay_ok = False; dev = False
    platform = "FAIL no AS verdict"; platform_ok = False; platform_warn = False
    if tm:
        pl = tm.group(1).split('.')[1]; pl += '=' * (-len(pl) % 4)
        claims = json.loads(base64.urlsafe_b64decode(pl))
        sm = claims.get("submods", {}).get("cpu0", {})
        # The AS's token layout changed from dotted names (ear.status,
        # ear.veraison.annotated-evidence.tdx) to underscored ones (ear_status,
        # ear_attester_claims.claims); read either, as tapp-cli does.
        as_status = sm.get("ear.status", sm.get("ear_status"))
        tdx = sm.get("ear.veraison.annotated-evidence", {}).get("tdx")
        if tdx is None:
            attester = sm.get("ear_attester_claims") or {}
            tdx = attester.get("claims", {}) if attester.get("tee", "tdx") == "tdx" else {}
        tcb = tdx.get("tcb_status"); adv = tdx.get("advisory_ids", [])
        # DEBUG opens the TD's memory to its host: a failure whatever else passes. A TCB
        # trailing Intel's latest is common on clouds: a warning. Revoked: a failure.
        debug = (tdx.get("td_attributes") or {}).get("debug")
        if debug is None:
            raw_attr = ((tdx.get("quote") or {}).get("body") or {}).get("td_attributes", "")
            debug = bool(int(raw_attr[:2], 16) & 1) if raw_attr[:2] else None
        if debug is not False:
            platform = "FAIL TD DEBUG on (or unreadable): its host can read its memory"
        elif tcb == "Revoked":
            platform = "FAIL platform TCB revoked"
        elif tcb != "UpToDate":
            platform, platform_ok, platform_warn = f"WARN TCB {tcb} (advisories {adv})", True, True
        else:
            platform, platform_ok = "ok debug off, TCB up to date", True
        qb = (tdx.get("quote", {}) or {}).get("body", {}) or {}
        as_report_data = qb.get("report_data")     # AS aligns this per quote version
        logs = tdx.get("uefi_event_logs") or []
        # Only tapp's own events must replay: a firmware event's digest is of the file it
        # loaded, so the AS's per-event flag is false there on every healthy node.
        replay_ok = not any((e.get("details") or {}).get("data", {}).get("domain") == "tapp.0g.com"
                            and e.get("digest_matches_event") is False for e in logs)
        measured = boot_digests(logs)
        if REF_SETS is not None:
            label, near = identify(measured, REF_SETS)
            boot_ok = label is not None
            dev = boot_ok and ("dev" in os.path.dirname(label).split("/")
                               or os.path.splitext(os.path.basename(label))[0] == "dev")
            boot = (f"FAIL {label.removesuffix('.json')} is a dev image, which mainnet does not accept"
                    if dev and MAINNET else
                    f"WARN {label.removesuffix('.json')} is a dev image (can carry an SSH key)" if dev else
                    f"ok {label.removesuffix('.json')}" if boot_ok else
                    "FAIL matches no published image"
                    + (f" (closest {near[0].removesuffix('.json')}, {near[1]}/{near[2]})" if near else ""))
        print(f"  3. AS: quote ok  tcb_status={tcb}  advisories={len(adv)}  "
              f"event log {'replays' if replay_ok else 'does NOT replay'}")
        print(f"     boot chain: {boot}")
        print(f"     platform: {platform}")
        if not boot_ok:
            uki = "grub" not in measured
            for c, ds in sorted(measured.items()):
                if c != ANY_BSA or uki:
                    print(f"       measurement.{'uki' if c == ANY_BSA else c}.SHA-384: {sorted(ds)}")
    else:
        print(f"  3. FAIL, no token from AS: {(out.stdout + out.stderr).strip()[:160]}")

    # ───────── 4. reconcile evidence against the chain ─────────
    # report_data always comes from the AS's parse, never from hand-computed quote offsets:
    # the header length varies with quote version and getting it wrong misreads the field.
    #
    # v0.4.0+: report_data = sha512(runtime_data), runtime_data being a third field of the
    #          evidence. Check that equality FIRST and only then read the fields out of it —
    #          the other order means trusting JSON the quote does not cover.
    # Older:   no runtime_data field, and report_data's first 20 bytes are the signer.
    fresh = tls_pubkey = kms_raw = None
    rd_b64 = j.get("runtime_data")
    if rd_b64:
        rd_bytes = base64.b64decode(rd_b64)        # bytes as received: never loads-then-dumps
        bound = bool(as_report_data) and \
            hashlib.sha512(rd_bytes).digest() == bytes.fromhex(as_report_data.removeprefix("0x"))
        rd = json.loads(rd_bytes)
        sig_ok = bound and rd.get("signer", "").lower() == signer.lower()
        fresh = bound and rd.get("nonce", "").lower() == "0x" + nonce.hex()
        tls_pubkey = rd.get("tls_public_key") if bound else None
        kms_raw = rd.get("kms_keys") if sig_ok else None
        if not bound:
            print("  4. WARNING report_data != sha512(runtime_data): binding does not hold, "
                  "every field in it is untrustworthy")
    else:
        # Old reading: anchor on the on-chain signerAddress as a substring, no fixed offset.
        sig_ok = bool(as_report_data) and signer.lower()[2:] in as_report_data.lower()
        print("  4. note: no runtime_data in evidence, node predates v0.4.0 — verifying the "
              "signer with the old report_data reading")
    # The keys the app took with GetSecretResource, each the address an app signing with the
    # secret signs as. Believed only from evidence that holds up in full: the AS verified the
    # quote, it names this node's signer and was made for this request (through a relay,
    # provably), the event log replays, the platform passes, and the image is a published
    # production one or unchecked (a dev image's operator has a shell in the TD). Counted
    # before any reconcile failure below, as tapp-cli counts them.
    kms_keys, kms_dropped = kms_entries(kms_raw)
    texts, rtmr3_ok = runtime_events(j["cc_eventlog"], j["quote"])
    kms_why_not = ("the AS did not verify the quote" if not tm else
                   "the quote does not name this node's signer" if not sig_ok else
                   "the quote is not proven to be made for this request"
                   if fresh is False or (relayed and fresh is not True) else
                   "the event log does not replay" if not (replay_ok and rtmr3_ok) else
                   "the platform fails" if not platform_ok else
                   "the image is not a published one" if boot_ok is False else
                   "a dev image, whose operator has a shell in the TD" if dev else None)
    kms_believed = kms_why_not is None
    if kms_believed:
        for k in kms_keys:
            kms_seen.setdefault(k["material"], {}).setdefault(k["address"], []).append(signer)
    # cc_eventlog -> what the app runs now: its last successful start_app or start_service
    # (each states every service's image; a stop clears it), compared with the chain below
    current = None
    # The states this boot measured for the app, and whether a restarted tapp-server took
    # over one that is neither the latest nor the one before it (a process stopped between
    # measuring a change and recording it leaves the one before): written by something else.
    fields = lambda d: [d.get(k) for k in ("deployer", "compose_hash", "volumes_hash", "image_hash")]
    states, forged = [], False
    if not rtmr3_ok:
        print("  4. FAIL: the event log does not replay to the quoted RTMR3: what it says was "
              "not all measured")
        show_kms_keys(kms_keys, kms_dropped, kms_why_not)
        all_ok = False; continue
    for t in texts:
        op = t.split(" ", 2)[1] if t.count(" ") >= 2 else ""
        if op == "apps_resumed":
            d = json.loads(t.split(" ", 2)[2])
            forged |= any(fields(a) not in states[-2:] for a in d.get("apps", []) if a.get("app_id") == APP)
        elif op in ("start_app", "start_service", "stop_app"):
            d = json.loads(t.split(" ", 2)[2])
            if d.get("app_id") == APP and d.get("result") == "success":
                # A stop keeps the owner and clears the rest.
                states.append([d.get("deployer"), "", {}, {}] if op == "stop_app" else fields(d))
                current = None if op == "stop_app" else d
    last = current if current and current.get("compose_hash") == compose_hex else None
    if not last:
        print("  4. FAIL: what the app runs now (its last successful start_app or start_service) "
              "does not match the chain's compose, or it is not running")
        show_kms_keys(kms_keys, kms_dropped, kms_why_not)
        all_ok = False; continue
    ev_vol = b"".join(k.encode() + b":" + bytes.fromhex(v) + b"\n"
                      for k, v in sorted(last["volumes_hash"].items()))
    cmp_ok = last["compose_hash"] == compose_hex
    vol_ok = ev_vol == volumes_bytes
    img_ok = sorted(set(last["image_hash"].values())) == sorted(set(images))
    ok = lambda b: "ok" if b else "FAIL"
    print(f"  4. signer={ok(sig_ok)}  compose={ok(cmp_ok)}  "
          f"volumes={ok(vol_ok)}  image={ok(img_ok)}"
          + ("" if fresh is None else f"  challenge={'echoed' if fresh else 'NOT echoed'}"))
    if forged:
        print("     FAIL: a restarted tapp-server took over state for this app that is not what "
              "this boot last measured for it — its state file was written by something else")
    if tls_pubkey:
        # This is the thread tying "the TEE I verified" to "the endpoint I am talking to":
        # compare it against the sha256 of the public key offered during the handshake.
        # Absent means the app has never asked for a TLS key, which is not a failure.
        print(f"     tls key: {tls_pubkey}  (sha256 of the public key, attested)")
        print( "              compare against the endpoint with:")
        print( "              openssl s_client -connect HOST:PORT </dev/null 2>/dev/null \\")
        print( "                | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der \\")
        print( "                | openssl dgst -sha256")
    show_kms_keys(kms_keys, kms_dropped, kms_why_not)

    # A challenge that was not echoed means this quote was not produced for this request,
    # which is as hard a failure as a measurement that does not reconcile. Through a relay
    # freshness must be PROVEN: replaying an old, genuine quote is what a relay could do.
    # And nothing read from an event log that does not replay can be believed, nor app
    # state a restarted tapp-server took over that this boot did not last measure.
    node_ok = all([sig_ok, cmp_ok, vol_ok, img_ok, replay_ok, not forged]) and fresh is not False \
        and (fresh is True or not relayed)
    all_ok &= node_ok and platform_ok
    warned = warned or platform_warn or dev or boot_ok is None
    boot_node = False if dev and MAINNET else boot_ok
    boot_all = boot_node if boot_all is None else (boot_all and boot_node if boot_node is not None else boot_all)
    print(f"  => reconcile {'PASS' if node_ok else 'FAIL'} ; boot chain {boot} ; platform {platform}")

# The KMS derives one key per app and material, so every node that took a material must name
# the same address for it. A node holding another got it from somewhere else: another KMS
# cluster, or an answer substituted on the way. Which node is the odd one is not knowable here.
conflicts = [(m, h) for m, h in sorted(kms_seen.items()) if len(h) > 1]
kms_ok = not conflicts
for material, holders in conflicts[:10]:
    label = material if material else "\"\" (the app's base key)"
    print(f"\n  FAIL kms keys: more than one key is attested for material {label}")
    for address, signers in sorted(holders.items()):
        print(f"       {address}  on {', '.join(signers)}")
if len(conflicts) > 10:
    print(f"\n  FAIL kms keys: … and {len(conflicts) - 10} more materials")

print(f"\n### verdict: reconcile {'PASS on every node' if all_ok else 'FAILED on at least one node'}"
      f" ; boot chain {'not checked' if boot_all is None else 'every node matches a published image' if boot_all else 'FAILED'}"
      + ("" if kms_ok else " ; kms keys disagree")
      + ("" if AS_AUTH else " ; AS unauthenticated"))
sys.exit(1 if not all_ok or not kms_ok or boot_all is False else 2 if warned else 0)
