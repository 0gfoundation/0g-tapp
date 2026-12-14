# Attested TLS for an application

An application running on tapp can serve HTTPS with a certificate whose public key the
attestation evidence commits to. A client that compares the key it was offered during the
handshake against that evidence learns something no certificate authority can tell it: **the
endpoint I am talking to holds a key that only this TEE, running this code, was given.** With
[`app-tls serve`](#bound-to-the-connection-app-tls-serve) in front of the app it learns more:
**this connection ends in that TEE**, which a copy of the key elsewhere cannot fake.

This document is the recipe. It works with an unmodified `nginx`, `envoy`, or anything else
that can be pointed at a key file and a certificate file — the application never learns that
tapp exists.

There are two ways to get the certificate, and they are not alternatives — the same key can
carry both, so one endpoint satisfies a verifier and a browser at once:

| | the certificate | who accepts it |
|---|---|---|
| **self-signed** (below) | issued by the node, for `<app-id>.tapp.0g.ai` | anything checking the key against the attestation — no CA needed |
| **[public CA](#a-certificate-from-a-public-ca)** | issued by Let's Encrypt or your own CA, for a name you choose | browsers and anything else driving off a trust store |

## The shape

The application does not fetch its own certificate. A sidecar does, writes two PEM files into
a shared volume, and exits; the application waits for it and then reads ordinary files.

Fetching means speaking gRPC over a Unix socket. Putting that in a sidecar keeps it out of the
application, which is why this works for software you did not write.

```yaml
services:
  # Fetches this app's attested certificate and exits.
  tls-init:
    # Pin a version, never :latest — this container hands your app its private key.
    # v0.4.0 is a floor, not a lockstep: it talks to any later tapp-server.
    image: us-central1-docker.pkg.dev/g-devops/zg-tapp/tls-init:v0.4.0
    command:
      - --server=/run/tapp/tapp.sock
      - get-app-tls-cert
      - --app-id=my-app                 # must match --app-id passed to start-app
      - --out-key=/certs/tls.key
      - --out-cert=/certs/tls.crt
    volumes:
      - /run/tapp/tapp.sock:/run/tapp/tapp.sock   # the only contact with tapp
      - /run/my-app-certs:/certs                  # /run is tmpfs — see Rules

  web:
    image: nginx:1.30.8-alpine@sha256:6437a63b5c529f0e06162b3f593c0154cff6fa2ea0f94fd7c27928cb399e022d   # unmodified
    depends_on:
      tls-init:
        condition: service_completed_successfully
    ports:
      - "8443:443"
    volumes:
      - /run/my-app-certs:/etc/nginx/certs:ro
      - ./nginx.conf:/etc/nginx/conf.d/default.conf:ro
```

```nginx
server {
    listen 443 ssl;
    ssl_certificate     /etc/nginx/certs/tls.crt;
    ssl_certificate_key /etc/nginx/certs/tls.key;
    location / { return 200 "attested\n"; }
}
```

Deploy it like any other app — `tapp-cli start-app -f docker-compose.yaml --app-id my-app`.
`./nginx.conf` is uploaded automatically because it appears in `volumes:`.

Both sides need **v0.4.0 or later**: that is the version that introduced `GetAppTlsCert`.
An older `tapp-server` answers `Unimplemented`, which is easy to misread as a broken sidecar.

### Or build the sidecar yourself

The image is `debian:bookworm-slim` with `tapp-cli` copied in — seventeen lines, at
[`docker/tls-init/Dockerfile`](../docker/tls-init/Dockerfile). It is unsigned, so for a
container that handles your private key, building it yourself is the better option:

```bash
cp target/release/tapp-cli docker/tls-init/
docker build -t tls-init:local docker/tls-init/
```

Nothing in the recipe depends on where the image comes from.

## Rules

**Share the certificate through a path under `/run`, and nowhere else.**

```yaml
      - /run/<app-id>-certs:/certs                    # in the sidecar
      - /run/<app-id>-certs:/etc/nginx/certs:ro       # in the application
```

`/run` is tmpfs, so the key stays in memory the TEE protects. A Docker named volume would put
it on disk, in the app's persistent volume, where it outlives the boot it belongs to — and under
`data: plain` is readable by anyone who can snapshot the disk, the end of the platform's guarantee
that an application's private key cannot be extracted.
A tmpfs-backed named volume (`driver_opts: {type: tmpfs}`) is not a substitute: each container
gets its own, so the application finds an empty directory.

**Keep `condition: service_completed_successfully`.** It is what makes the application wait for
the certificate instead of starting without one.

**Let the sidecar run on every start.** It re-fetches, which is required: a `local` key is
re-derived at each boot, so a cached certificate stops matching the attestation. A restart of
tapp-server alone (a crash, a manual restart) changes a `local` key too, while the app goes on
with the files it has: restart the app after it.

**Match `--app-id` to the app's real id.** The certificate is derived per app; another id
yields a key that is attested for something else.

**Open the TLS port in the cloud firewall too,** not only in `ports:`.

## How a client verifies

The certificate is self-signed and that is correct, not a compromise: what a verifier checks is
the public key against the attestation, not the issuer. A CA would only matter to clients that
will not do that check, such as browsers driving off a system trust store.

Take the key hash from the endpoint:

```bash
openssl s_client -connect HOST:PORT </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der \
  | openssl dgst -sha256
```

and compare it against the attested value, which `verify-app` prints for you:

```bash
tapp-cli -s https://HOST:50052 verify-app --app-id my-app \
  --as-endpoint https://tappscan.0g.ai:50004 --as-pubkey <its pin, TAPPSCAN.md>
#   tls key : 0xf714c426…  (sha256 of the public key, attested)
```

Equal means the endpoint holds a key attested inside the TEE whose evidence you just checked.
That needs no CA. It does not prove *this connection* ends in that TEE: anyone with a copy of
the key passes the same comparison, and can relay your challenge to the genuine app. The next
section closes that.

## Bound to the connection: `app-tls serve`

Comparing the certificate's key with the evidence proves the endpoint *holds* an attested key.
It does not prove the TEE is the other end of your connection: whoever has a copy of the key —
from a volume it was written to, from a compromised TEE — completes the handshake too, relays
your challenge to the genuine app, and hands its fresh evidence back (CVE-2026-112377 is this
flaw in another attested-TLS design).

`app-tls serve` closes that. It terminates TLS 1.3 in front of the app itself and answers
`GET /.well-known/tapp-evidence?nonce=<hex>` with the app's evidence naming the exporter of
*that* connection (`runtime_data.tls_exporter`), a value only the two ends of the connection
can derive. A client that finds its own exporter there, and keeps sending on the same
connection, is talking to this app's TEE. A relay holds two connections, and the evidence names
the wrong one.

```yaml
services:
  app-tls:
    image: <app-tls image, pinned by digest>    # see "The image" below
    command:
      - --server=/run/tapp/tapp.sock
      - serve
      - --app-id=my-app                   # must match --app-id passed to start-app
      - --listen=0.0.0.0:443
      - --upstream=http://web:8080        # the app: plain HTTP on the compose network
    volumes:
      # The directory, read-only — not the socket file on its own. tapp-server makes a new
      # socket when it restarts, and a file bind-mounted alone would stay the old, dead one.
      - /run/tapp:/run/tapp:ro
    ports:
      - "8443:443"

  web:
    image: <your app>                     # no TLS, and no ports: of its own
```

How it differs from the sidecar recipe above:

- **No key file.** app-tls fetches the key over the socket and keeps it in memory; nothing is
  written to a volume.
- **The app publishes no port.** Clients reach it through app-tls only.
- **Everything but `/.well-known/tapp-evidence` goes to the app**, with hop-by-hop headers
  removed and `X-Forwarded-For`, `X-Forwarded-Proto: https` and `X-Forwarded-Host` added.
  Clients may speak HTTP/2 or HTTP/1.1; the app is spoken to in HTTP/1.1, or in HTTP/2 without
  TLS with `--upstream-http2` (a gRPC app). WebSocket and other upgrades are not supported yet.
- **It presents the certificate tapp-server issues** (self-signed unless a CA is configured),
  fixed for the life of the process. tapp-server normally lives as long as the CVM; if it
  restarts on its own (a crash, a manual restart), a `local` key changes and the evidence
  attests the new one, so bound clients are refused until the app is restarted. A `kms` key
  does not change, but the restart gives the node a new signer, and the KMS hands the key out
  again only once that signer is on chain: an app started before `update-node-onchain` waits
  for its key (one already running keeps it). For the app's own domain names it also presents a CA's certificate,
  replaced without a restart — see [The app's own domain names](#the-apps-own-domain-names).
- **It waits at start** for the app's TLS identity (a `kms` key can take a moment) rather than
  exit, and on `docker stop` lets requests in progress finish (up to 8 s).
- **Limits**, so that one client cannot hold it:
  - a connection is closed when:
    - it has had no request in progress for 5 minutes (a bound client then attests again);
    - it has not sent a whole request head within 30 s of its handshake;
    - the client has taken none of what app-tls has to send it for 60 s. This is nginx's
      `send_timeout`. The kernel makes room in batches, about a third of its send buffer at a
      time on Linux, so a client reading slower than that per minute (a few KB/s, more once
      the buffer has grown) can look the same;
    - on HTTP/2, the client has made no room for one answer for 5 minutes, however busy the
      rest of the connection is.

    An app that is merely slow to answer or to stream is never a reason;
  - at most 4096 connections, and 100 requests at a time on one HTTP/2 connection;
  - at most 4096 requests forwarded to the app at once, each counting until its answer has
    been relayed; one more waits up to 10 s for a turn, then gets 503 with `Retry-After`.
    app-tls keeps up to 256 idle connections to the app;
  - one client may hold at most 512 of the connections and 512 of the forwarded requests;
    one more is closed, or answered 503 at once. Before that, while connections are still
    shaking hands: at most 1024 handshakes in progress, 64 of them from one client (also on
    tapp-server's attested port, 50052). A client is the IP address app-tls sees (an
    IPv6 one by its /64). Clients behind one NAT share these. So does everyone, when all
    connections arrive from one address: through a load balancer that does not keep the
    client's address, or through docker's proxy for a port published on 127.0.0.1;
  - 16 evidence requests at a time (each is a quote), at most 2 per connection and 8 per
    client (in progress or waiting, so one client never holds every turn); one more
    waits up to 5 s for a turn, then gets 503 with `Retry-After` (`BoundHttp` retries);
  - the app gets 10 s to accept a connection and 5 minutes to start answering, counting the
    upload of the request (502 and 504 otherwise); its answer may then stream as long as it
    likes.
- **The protocol is the client's ALPN choice**: `h2` or `http/1.1`. A client that offers no ALPN
  is spoken to in HTTP/1.1.
- **Forwarding headers are app-tls's own.** Whatever `Forwarded`, `X-Forwarded-*` or
  `X-Real-IP` a client sends is dropped: app-tls is the first hop that reads HTTP, so any such
  header arriving at it was written by the client.
- **tapp-server 0.12.0 or later.** An older one ignores the exporter; app-tls then answers 502
  rather than hand out evidence that cannot pass.

### Checking it

```bash
tapp-cli verify-app --app-id my-app --rpc-url <rpc> --contract 0x<registry> \
  --endpoint https://HOST:8443 --as-pubkey <AS pin, TAPPSCAN.md>
#     connection : ✓ the evidence names this TLS 1.3 connection
# Result: connection ATTESTED ✅ ; …
```

`--endpoint` (tapp-cli ≥0.12.0) fetches the evidence over one connection to the endpoint and
reconciles whatever answers with the registry: its signer must be a registered node of the
app, running the compose, volumes and images registered for it, on a published image. Not
merely some genuine tapp node — anyone can run one of those.

A client of your own does the same in four steps:

1. Connect with TLS 1.3. Pin the key of the TEE you mean when you know it; otherwise accept
   any certificate, and let the registry in step 3 say which TEE answered.
2. Take the connection's exporter: label `EXPERIMENTAL-0g-tapp-evidence`, no context, 32 bytes
   (Go `ConnectionState.ExportKeyingMaterial`, Node `tlsSocket.exportKeyingMaterial`, OpenSSL
   `SSL_export_keying_material`; Python's `ssl` has none, use pyOpenSSL).
3. On that connection, `GET /.well-known/tapp-evidence?nonce=<random hex>`. Verify the evidence
   as `verify-app` does — quote through the AS, boot chain, registry — and check that
   `runtime_data.tls_exporter` is your exporter, `runtime_data.app_id` your app, and
   `runtime_data.tls_public_key` the key the server presented on this connection (sha256 of
   its certificate's SubjectPublicKeyInfo).
4. Send everything else on that same connection. If it closes, start again from 1: an HTTP
   client's connection pool would quietly open a new connection nobody checked, so use one
   connection, not a pool.

In Rust, `tapp_common::verify::verify_app_endpoint` does all four and hands back the
connection (`tapp_common::bound_tls::http::BoundHttp`), which cannot open another. Use it only
if the verdict's `connection_attested()` holds — which requires the AS pinned (`AsCheck.pubkey`)
or on this machine (a loopback `AsCheck.endpoint`, your own AS; `AsTrust::vouches`): the AS's
verdict is what vouches for the quote, and an unpinned one elsewhere could come from anyone on
the path.

Browsers cannot do this: no web page can read a TLS exporter.

### The app's own domain names

app-tls presents a CA's certificate for names of the app's own — the ones browsers ask for —
beside the self-signed one, and replaces it without a restart. A client asking for one of the
names (SNI) gets the CA's; any other gets the self-signed one. Both carry the app's attested
key, so a client that compares the key with the evidence passes either way.

```yaml
  app-tls:
    image: <app-tls image, pinned by digest>
    command: [--server=/run/tapp/tapp.sock, serve, --app-id=my-app,
              --listen=0.0.0.0:443, --upstream=http://web:8080]
    environment:
      APP_TLS_DOMAINS: api.example.com
      APP_TLS_ACME: "true"                       # order it here; leave out to install one instead
      APP_TLS_CERT_CACHE: /var/lib/app-tls/fullchain.pem
    volumes:
      - /run/tapp:/run/tapp:ro
      - ./data/app-tls:/var/lib/app-tls          # the cache, on the app's volume
    ports:
      - "443:443"
```

| variable (flag) | |
|---|---|
| `APP_TLS_DOMAINS` (`--domain`) | the names, comma-separated; no wildcards |
| `APP_TLS_ACME` (`--acme`) | order the certificate by ACME, and renew it, itself |
| `APP_TLS_ACME_DIRECTORY` | the CA's ACME directory; default Let's Encrypt, its staging directory while testing |
| `APP_TLS_ACME_CONTACT` | an email address for the CA's notices |
| `APP_TLS_ACME_ACCOUNT_KEY` | an ACME account key of your own (PKCS#8 PEM, P-256), for an app whose TLS key is `local`; refused for `kms` — a secret: put it in `.env`, never in the compose, which is published |
| `APP_TLS_CERT_CACHE` | where the certificate presented is kept, so a restart presents it again at once instead of ordering another; beside it, `<file>.installed` records the installation last taken up, so a restart does not bring back an installed certificate replaced since. Put it on a data mode that persists (`encrypted` or `plain`): with `ram` or `scratch` both are gone after `stop-app` |
| `APP_TLS_EXTRA_ROOTS` | a PEM file of roots to trust besides the public ones, for the certificates presented and for the ACME CA's own HTTPS: a private CA (whose ACME API is usually served under its own root), or a CA's staging environment |

**Ordered by app-tls (`APP_TLS_ACME`).** Each name is validated by TLS-ALPN-01 on app-tls's own
port, so each must resolve to this node, and port 443 here must be reachable from the internet:
the CA connects to it. The first order is placed at start (unless the cache holds a good one),
the next once a third of the
certificate's lifetime is left (30 days of Let's Encrypt's 90). A failed order is retried after
5 minutes, doubling up to 6 hours — CAs limit failed validations (Let's Encrypt: 5 per name and
account an hour), and a name that does not point here yet will not by trying faster.

**Installed by the owner.** For a certificate app-tls does not order itself — one name over
several nodes, another CA, a renewal by hand:

```bash
tapp-cli -s https://<node>:50052 --tls-pin 0x<node pin> -k 0x<owner key> \
  set-app-cert --app-id my-app --cert fullchain.pem
```

tapp-server takes it only if it carries the app's attested key, and measures it
(`set_app_cert`, naming the certificate's sha256) before anything else sees it. app-tls asks for
it every minute and presents it as soon as it is valid for every one of the names and chains to a
trusted root — whatever it replaces: installing is the owner's decision, say after a revocation.
One that does not pass yet (not valid yet) is looked at again each minute; why it does not pass is
in app-tls's log. Each installation is taken up once: one that a renewal has replaced since does
not come back, not even when app-tls restarts — and installing the same certificate again is a
new installation, taken up like any other (to go back to it after a revocation, say).
tapp-server keeps it in memory only; app-tls keeps it in its cache.

**One name over several nodes** — DNS with a record per node, or a load balancer that passes
TCP through (one that terminates TLS ends the connection binding at the balancer). A `kms`
app's nodes share one key, so one certificate serves all of them: order it on one node (or with
any ACME client from `get-app-csr`), then install it on the others:

```bash
tapp-cli get-app-cert --from https://<node1>:443 --domain api.example.com --out fullchain.pem
tapp-cli -s https://<node2>:50052 … set-app-cert --app-id my-app --cert fullchain.pem
```

Ordering on every node instead fails twice over: the CA's validation reaches whichever node the
name resolves to, not necessarily the one that ordered; and Let's Encrypt issues five
certificates a week for one set of names.

**The ACME account, and CAA.** The account follows the key source:

- `kms`: derived by the KMS for the app (material `acme-account`, listed in the evidence like any
  KMS key) — the same on every node and after every restart. app-tls logs its URL at start. A
  CAA record naming it, `api.example.com. CAA 0 issue "letsencrypt.org; accounturi=<url>"`,
  leaves only this app's TEEs able to have a certificate issued for the name — even against
  someone who can answer the CA's validation for the node's address, such as a cloud provider
  on the network path. ("This app's TEEs" as for every key the KMS gives the app: whatever on
  those nodes can open the tapp socket can ask for it too — see "Bound to the connection".) With DNS validation CAA adds nothing: whoever can set the TXT record can
  set CAA too.
- `local`: there is nothing stable for CAA to name. app-tls registers a new account for each
  process, or uses yours (`APP_TLS_ACME_ACCOUNT_KEY`), which CAA can then name — protecting as
  long as you keep the key. A `kms` app refuses yours: a CAA record naming an account whose key
  sits in an operator's `.env` would no longer mean "only this app's TEEs". The KMS cluster and scan run `local` by necessity (they cannot take
  keys from the KMS), and so does an app that is not registered on chain.

**Check it.** `tapp-cli get-app-cert --from https://<host>:443 --domain api.example.com` shows
the chain a browser receives and whether a browser would trust it; `tapp-cli get-app-cert
--app-id my-app` shows the one installed.

### The image

app-tls succeeds `tls-init`: `app-tls get-app-tls-cert` takes the same flags and does the same
thing, so the sidecar recipe above works with either image. Until it is published, build it
from [`docker/app-tls/`](../docker/app-tls/Dockerfile):

```bash
cargo build --release -p app-tls
cp target/release/app-tls docker/app-tls/
docker build -t app-tls:local docker/app-tls/
```

It mounts the tapp socket, which can read every app's key material (see
[Getting the certificate some other way](#getting-the-certificate-some-other-way)); app-tls asks
for its own app's only.

What the binding does **not** stop: anything else on the same node that can open that socket.
It can take an app's key, terminate a client's connection itself, and ask for that app's
evidence naming it — tapp-server cannot tell which container is asking. The binding proves the
connection ends inside this TEE, not inside this app's container; mount the socket only into
containers you trust as much as the app.

## Choosing the key source

`tls_key_source` decides where the private key comes from, and the two options trade the same
property in opposite directions. It is set at claim time
(`claim-config --tls-key-source local|kms`) or in `config.toml`.

| | derived from | survives a restart | what the evidence then says |
|---|---|---|---|
| `local` (default) | this CVM's own signer, which never leaves it | **no** — new at every boot, and every time tapp-server restarts | "the endpoint is *this TEE instance*" — the strongest statement available |
| `kms` | `(app_id, "tls")` at the KMS cluster | yes, and identical on every node of the app | "some TEE of this app" |

Certificate pinning, Certificate Transparency monitoring and ACME renewal all need a key that
outlives a restart, so they need `kms`. `local` involves nothing external — no KMS, no on-chain
registration — so it works from first boot, which is why it is the default. Stability is what
you opt into once something needs it.

A `kms` key additionally requires the app registered on chain and the cluster reachable, and
shortly after a fresh registration the cluster may answer `401` until its own view of the chain
catches up ([0g-kms#11](https://github.com/0gfoundation/0g-kms/issues/11)).

The measure-only preflight used by `start-app --register-onchain` does not derive
TLS keys (tapp-server ≥0.11.1). It returns measurements so the CLI can register the
app before the real start attempts KMS-backed TLS derivation.

> **`local` is not merely the default for some services — it is the only option.** Deriving a
> `kms` key means reaching the KMS cluster over the network. Any service that the cluster
> itself depends on, and the cluster's own nodes, therefore cannot use `kms`: they would need
> a working connection in order to be able to serve one. `local` derives from the node's own
> in-TEE signer and touches nothing external, so it works from first boot.
>
> The cost, which such a service has to plan for: its public key changes on every restart, so
> anything pinning it must look the pin up rather than hold a configured copy.

## A certificate from a public CA

Everything above serves a self-signed certificate, which is right for a client that checks the
attested key and wrong for one that checks a trust store. Browsers are the second kind. The two
are not alternatives to choose between: **the same key can carry both**, and then one endpoint
satisfies a browser and a verifier at once.

The rule is **change the name, keep the key**. A certificate may be issued for any name you
control; the public key must not change, because that is what the attestation commits to.

`GetAppCsr` produces the signing request, and unlike `GetAppTlsCert` it is **public** — a
signing request publishes a public key, a name, and a signature proving possession of the
private half, all of which the resulting certificate publishes anyway. It works over TCP, needs
no socket, and needs no key:

```bash
tapp-cli -s https://<node>:50052 --tls-pin 0x<node pin> get-app-csr \
  --app-id my-app --domain api.example.com --out my.csr
```

(`0x<node pin>` is the `:50052` key named in the node's own evidence — `get-evidence` with no
`--app-id`, see [EVIDENCE_AND_AS_VERIFICATION.md](EVIDENCE_AND_AS_VERIFICATION.md) §②.)

Claim the node and choose its intended `--tls-key-source` before requesting a CSR. Do not
derive a CSR under the unclaimed default and then change the source: TLS identities are cached,
and claiming does not rotate an identity already derived in this process.

**With `local`, the app does not have to exist yet.** The key is derived from the app id, so a
signing request can be obtained — and a certificate issued — before anything is deployed.
With `kms`, the application container can still start later, but its node must first be
registered for the app and able to supply evidence accepted by the KMS (and the configured
Scan when attested admission is enabled); the KMS cluster must also be reachable. Prepare that
registration and evidence before requesting the CSR. The certificate can then be ready before
the container that needs it starts.

Take `my.csr` to any ACME client in CSR mode. With [lego](https://github.com/go-acme/lego):

```bash
lego --accept-tos --email you@example.com \
     --csr my.csr --http --http.port :80 run
```

Note what is *not* in the output directory: a private key. An ACME client in CSR mode signs the
request you gave it and never generates or sees a key, which is the property that lets a TEE
hold one a CA will still certify.

Then serve the issued certificate with the key the sidecar fetches:

```yaml
  web:
    volumes:
      - /run/my-app-certs:/certs:ro                       # tls.key, from the sidecar
      - ./fullchain.pem:/etc/nginx/fullchain.pem:ro       # from the CA, uploaded with the compose
```

```nginx
ssl_certificate     /etc/nginx/fullchain.pem;   # the CA's
ssl_certificate_key /certs/tls.key;             # the TEE's
```

The certificate is public, so shipping it in the compose directory is fine — `start-app`
uploads it like any other mounted file.

With `app-tls serve`, renewal needs no restart: see
[The app's own domain names](#the-apps-own-domain-names). For a TLS server that reads files, as
here, renewal is a restart. With `kms` the key does not change, so the same CSR is signed again; the
new `fullchain.pem` reaches the node only through `stop-app` and `start-app`, because no RPC
replaces a mounted file in place; and since the file's hash is measured, the app needs an
`updateApp` on chain as well. Behind a load balancer, do one node at a time. A restart for any
other reason needs no new certificate.

That nginx starts at all is itself a check: a certificate and key that did not match would be
refused outright.

### This wants `kms`

A `local` key is re-derived on every boot, so a CA-issued certificate stops matching the moment
the node restarts, and every reboot means another issuance — which Let's Encrypt's rate limits
(five per week for a set of names) will not tolerate. It is not impossible with a private CA
that can reissue unattended, but a public CA effectively requires `kms`.

### Anyone can request one, and it does not matter

`GetAppCsr` is public, so anyone can obtain a request carrying your app's public key for a
domain *they* control, and have a CA sign it. The result is useless to them: a certificate only
serves TLS in the hands of whoever holds the private key, and completing a handshake requires
signing with it.

Nor does it affect anyone reaching your domain. A certificate is presented by the server you
connected to, not looked up in a directory, so theirs never reaches a client that DNS sent to
you. The one real consequence is noise in Certificate Transparency logs — an entry binding your
key to a domain you do not run. CT is an after-the-fact record that no client consults during a
handshake, so it misleads a human reading logs and nothing else.

**One implementation warning follows from this.** Their certificate does carry your attested
key, so a "verifier" that fetches a certificate and compares its public key *without requiring
the handshake to succeed* would accept it. What stops the attack is that they cannot complete
the handshake. So the comparison must be part of a completed connection:

| how it is checked | safe |
|---|---|
| `curl --pinnedpubkey` — returns only on a completed handshake | yes |
| a rustls verifier — runs during the handshake, which also verifies the signature | yes |
| fetch a certificate, hash its key, compare, ignore whether the handshake finished | **no** |

## Getting the certificate some other way

`GetAppTlsCert` is served **only on the Unix socket** — over TCP it is refused, including from
`localhost` and from a container using `host.docker.internal`. Any process that can open the
socket can read every app's key material, so do not bind-mount it into a container you do not
trust.

If an application would rather call the RPC itself than use the sidecar, the response carries
`key_pem`, `cert_pem`, `csr_pem`, `public_key_sha256` and `key_source`; see
`proto/tapp_service.proto`.

The `csr_pem` in that response is fixed to `<app-id>.tapp.0g.ai`, which a public CA will refuse
because ACME requires the request's names to match the order. Use `GetAppCsr` for a name of your
own — it is public, so it does not drag the socket into certificate renewal.
