use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tapp_common::proto::{
    tapp_service_client::TappServiceClient, AddToWhitelistRequest, ClaimConfigRequest,
    DockerLoginRequest, DockerLogoutRequest, GetAppCertRequest, GetAppContainerStatusRequest,
    GetAppCsrRequest, GetAppInfoRequest, GetAppKeyRequest, GetAppLogsRequest,
    GetAppSecretKeyRequest, GetAppTlsCertRequest, GetEvidenceRequest, GetSecretResourceRequest,
    GetServiceLogsRequest, GetServiceStatusRequest, GetTappInfoRequest, GetTaskStatusRequest,
    ListAppsRequest, ListWhitelistRequest, MountFile, PruneImagesRequest,
    RemoveFromWhitelistRequest, SetAppCertRequest, StartAppRequest, StartServiceRequest,
    StopAppRequest, StopServiceRequest, UpdateTrustAnchorsRequest, WithdrawBalanceRequest,
};
use tonic::{metadata::MetadataValue, Request};

/// Whether --insecure was passed: https connections skip certificate validation.
/// A global because `server` is threaded through every command as a bare &str and
/// this flag travels with it everywhere.
static INSECURE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// --tls-pin, normalized to lowercase hex: the server's SPKI sha256 to require.
static TLS_PIN: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

/// --attest-connection: verify the https:// server's evidence over the connection the
/// command then uses, and refuse to send anything unless it is bound to that connection.
/// Always together with --tls-pin (checked in `run`).
static ATTEST_CONNECTION: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// The node --attest-connection attested first in this run (its signer). A command opens
/// several connections, each attested on its own; every one must reach this same node, or a
/// command could be split across different genuine nodes. The pin already says which node;
/// this also holds if a pin list ever names more than one.
static ATTESTED_NODE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// --legacy-sign: sign `Method:timestamp` instead of binding the request body.
/// Only for tapp-server < 0.9.0. Never chosen automatically — falling back on
/// failure would let anyone who can make a request fail obtain the weaker
/// signature, which is the one that can be reused with a different body.
static LEGACY_SIGN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// The peer `verify-app` connects to: the --tls-pin one if given, otherwise any — the
/// evidence fetched over the connection is what it reports on, and in chain mode the
/// registry says which signers are the app's.
fn peer_to_accept() -> tapp_common::bound_tls::Peer {
    match TLS_PIN.get().cloned().flatten() {
        Some(pin) => tapp_common::bound_tls::Peer::Pinned(vec![pin]),
        None => tapp_common::bound_tls::Peer::Any,
    }
}

/// Accept the pin as `sha256//<base64>` (what scan's /cert and curl use) or as
/// hex (with or without 0x), normalize to the lowercase hex pinned_tls expects.
fn parse_pin(raw: &str) -> Result<String, String> {
    use base64::Engine;
    let hex_pin = if let Some(b64) = raw.strip_prefix("sha256//") {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| format!("--tls-pin: bad base64 after sha256//: {e}"))?;
        hex::encode(bytes)
    } else {
        raw.trim_start_matches("0x").to_ascii_lowercase()
    };
    if hex_pin.len() != 64 || !hex_pin.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("--tls-pin must be a 32-byte SPKI sha256 (hex or sha256//base64)".into());
    }
    Ok(hex_pin)
}

/// Create a gRPC client from a server address.
/// Supports:
/// - TCP: `http://host:port` (plaintext) or `https://host:port` (TLS; the certificate
///   is validated against the system CA roots unless --insecure is given)
/// - Unix socket: `/path/to/socket` or `unix:///path/to/socket`
async fn create_client(
    server: &str,
) -> Result<TappServiceClient<tonic::transport::Channel>, Box<dyn std::error::Error>> {
    use hyper_util::rt::TokioIo;
    use tower::service_fn;

    // Detect Unix socket: absolute path or unix:// prefix
    let unix_path = if server.starts_with('/') {
        Some(server.to_string())
    } else if let Some(rest) = server.strip_prefix("unix://") {
        // unix:///path or unix://path
        let path = rest.trim_start_matches('/');
        Some(format!("/{}", path))
    } else {
        None
    };

    let attest = *ATTEST_CONNECTION.get().unwrap_or(&false);
    if attest && !server.starts_with("https://") {
        return Err(
            "--attest-connection needs an https:// server: only the TLS listener \
                    binds its evidence to a connection"
                .into(),
        );
    }

    let client = if attest {
        // The pin says which node; the evidence, that it is a genuine TEE holding that key.
        let pin = TLS_PIN.get().cloned().flatten().ok_or(ATTEST_NEEDS_PIN)?;
        let bound = tapp_common::bound_tls::grpc::bound_grpc_channel(
            server,
            tapp_common::bound_tls::Peer::Pinned(vec![pin]),
        )
        .await
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        attest_connection(&bound, server).await?;
        TappServiceClient::new(bound.channel)
    } else if let Some(path) = unix_path {
        let channel = tonic::transport::Endpoint::from_static("http://[::]:50051")
            .connect_with_connector(service_fn(move |_: http::Uri| {
                let path = path.clone();
                async move {
                    let stream = tokio::net::UnixStream::connect(&path).await?;
                    Ok::<_, std::io::Error>(TokioIo::new(stream))
                }
            }))
            .await?;
        TappServiceClient::new(channel)
    } else if server.starts_with("https://") && TLS_PIN.get().map(|p| p.is_some()).unwrap_or(false)
    {
        // Pinned: the peer must hold the key whose SPKI sha256 was given. This is
        // what defeats an ACTIVE on-path attacker — --insecure below only defeats
        // passive observers.
        let pin = TLS_PIN.get().unwrap().clone().unwrap();
        let channel = tapp_common::pinned_tls::grpc_channel(server, vec![pin])
            .await
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        TappServiceClient::new(channel)
    } else if server.starts_with("https://") && *INSECURE.get().unwrap_or(&false) {
        // Encryption without authentication: any certificate is accepted (same
        // channel verify-app uses toward an AS it has no pin for). Defeats
        // passive sniffing only — an active man-in-the-middle can terminate and
        // relay. Use --tls-pin or a CA-issued certificate when that matters.
        let channel = tapp_common::pinned_tls::grpc_channel(server, Vec::new())
            .await
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        TappServiceClient::new(channel)
    } else {
        // http:// stays plaintext; https:// gets TLS with system-CA validation
        // (tonic's tls-roots feature keys off the URL scheme).
        TappServiceClient::connect(server.to_string()).await?
    };

    // Best-effort interface-version check: warn (never fail) if the server's
    // gRPC interface looks incompatible with what this CLI was built for.
    warn_if_incompatible(client.clone()).await;

    Ok(client)
}

/// Why --attest-connection is refused without --tls-pin.
const ATTEST_NEEDS_PIN: &str = "--attest-connection needs --tls-pin <the node's pin>: the \
     evidence proves a genuine TEE holding that key is at the other end, the pin says which \
     TEE — anyone can run a genuine one";

/// Why --attest-connection is refused with --insecure.
const ATTEST_NOT_INSECURE: &str = "--attest-connection cannot be combined with --insecure: \
     it checks the node's key itself, against --tls-pin";

/// What an unpinned AS the caller named in place of the default is trusted for: said, not
/// refused, since naming it was their decision — for looking only.
fn chosen_as_reminder(endpoint: &str) -> String {
    format!(
        "⚠️  The AS at {endpoint} is not pinned: its verdict is shown because you named it — an \
         AS you trust, your own perhaps. That trusts the network path to it too, where anyone \
         could forge the verdict, unless you reach it through a tunnel or over https:// with \
         --as-pubkey / TAPP_AS_PUBKEY. Nothing is sent on it: --attest-connection refuses it, \
         and --endpoint does not call a connection ATTESTED through it."
    )
}

/// Verify, over `bound` itself, that the other end of it is a TEE running a published image,
/// and refuse otherwise. On success every request on `bound.channel` reaches that TEE.
async fn attest_connection(
    bound: &tapp_common::bound_tls::grpc::BoundChannel,
    server: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use tapp_common::refvalues;
    use tapp_common::verify::{AsTrust, DEFAULT_AS_ENDPOINT};
    let as_endpoint = std::env::var("TAPP_AS_ENDPOINT")
        .ok()
        .filter(|e| !e.is_empty())
        .unwrap_or_else(|| DEFAULT_AS_ENDPOINT.to_string());
    let as_pubkey = std::env::var("TAPP_AS_PUBKEY")
        .ok()
        .filter(|k| !k.is_empty());
    // Unpinned, the AS's verdict could come from whoever is on the path to the AS, and this
    // check would be only as good as that path. A check that can be forged is refused rather
    // than reported with a warning nobody reads before sending their secrets — even for an AS
    // the caller named, which a tunnel puts on this machine.
    if !AsTrust::of(&as_endpoint, as_pubkey.as_deref()).vouches() {
        return Err(format!(
            "--attest-connection sends on the AS's word, so it needs the AS pinned or on this \
             machine, and {as_endpoint} is neither: set TAPP_AS_PUBKEY to its pin (the default \
             AS's is in docs/TAPPSCAN.md), or run an AS of your own (0g-tapp-verifier \
             tdx-boot-chain/) and set TAPP_AS_ENDPOINT=127.0.0.1:50004 — through an SSH tunnel \
             if it runs elsewhere"
        )
        .into());
    }
    let loaded = refvalues::from_github(
        refvalues::DEFAULT_REPO,
        refvalues::DEFAULT_REF,
        refvalues::DEFAULT_PATH,
    )
    .await
    .map_err(|e| format!("--attest-connection: reference values unavailable: {e}"))?;
    // The node's own evidence (empty app id): its common signer and :50052 key.
    let d = tapp_common::verify::attest_connection(
        bound,
        server,
        "",
        tapp_common::verify::AsCheck {
            endpoint: &as_endpoint,
            pubkey: as_pubkey.as_deref(),
            policy_ids: &[],
            refs: Some(loaded.sets.as_slice()),
        },
    )
    .await?;
    if let Some(why) = d.connection_unattested() {
        return Err(format!("--attest-connection: refusing to use {server}: {why}").into());
    }
    {
        let mut first = ATTESTED_NODE.lock().unwrap_or_else(|e| e.into_inner());
        match first.as_deref() {
            None => *first = Some(d.signer.clone()),
            Some(s) if s.eq_ignore_ascii_case(&d.signer) => return Ok(()),
            Some(s) => {
                return Err(format!(
                    "--attest-connection: {server} answered as node {} on this connection, but \
                     as node {s} on an earlier one — refusing to split one command across \
                     two nodes",
                    d.signer
                )
                .into())
            }
        }
    }
    eprintln!(
        "🔗 {server}: the TEE at the other end of this connection is attested — node signer {}, \
         image {}",
        d.signer,
        boot_chain_summary([&d.boot_chain], false)
    );
    Ok(())
}

/// gRPC interface version this CLI was built against — the tapp-server
/// `MAJOR.MINOR` (see `docs/VERSIONING.md`), stamped by `build.rs` from the
/// workspace root `Cargo.toml`.
const EXPECTED_SERVER_VERSION: &str = env!("TAPP_EXPECTED_SERVER_VERSION");

/// Read the server version via `GetTappInfo` (a public RPC) and print a warning
/// to stderr if its interface `MAJOR.MINOR` looks incompatible with this CLI.
/// Any failure is ignored — the invoked command surfaces real connection errors.
async fn warn_if_incompatible(mut client: TappServiceClient<tonic::transport::Channel>) {
    if let Ok(resp) = client
        .get_tapp_info(Request::new(GetTappInfoRequest {}))
        .await
    {
        if let Some(warning) =
            tapp_common::compat::interface_warning(&resp.get_ref().version, EXPECTED_SERVER_VERSION)
        {
            eprintln!("⚠️  {warning}");
        }
    }
}

#[derive(Parser)]
#[command(name = "tapp-cli")]
#[command(about = "TAPP Service CLI - Interact with TAPP gRPC server", long_about = None)]
#[command(version)]
struct Cli {
    /// gRPC server address (TCP: http://host:port or https://host:port, Unix: /path/to/socket or unix:///path)
    #[arg(short, long, default_value = "http://127.0.0.1:50051", global = true)]
    server: String,

    /// Skip TLS certificate validation on https:// servers (encrypted but
    /// unauthenticated, like curl -k). Defeats passive observers only — an
    /// active on-path attacker can still intercept. Use --tls-pin when that
    /// matters. For self-signed certificates.
    #[arg(long, global = true)]
    insecure: bool,

    /// Require the https:// server's TLS key to match this SPKI sha256
    /// (hex or sha256//base64, like curl --pinnedpubkey). Pins the peer:
    /// defeats active man-in-the-middle, no CA involved.
    #[arg(long, global = true)]
    tls_pin: Option<String>,

    /// Before sending anything to the https:// server, verify its evidence over the very
    /// connection the command then uses, and refuse unless that evidence names this
    /// connection and attests the key it was made with (tapp-server >= 0.12.0, TLS 1.3).
    /// Needs --tls-pin <the node's pin>: the pin says which node, this proves it is that node
    /// itself, a TEE running a published tapp image — a copy of the key on another machine
    /// cannot pass it. Not with --insecure. Every connection a command opens is attested, and
    /// all must reach the same node. Needs the AS pinned — TAPP_AS_ENDPOINT (default
    /// https://tappscan.0g.ai:50004) and TAPP_AS_PUBKEY (docs/TAPPSCAN.md) — or on this machine
    /// (TAPP_AS_ENDPOINT=127.0.0.1:50004, no pin; an AS of your own elsewhere through an SSH
    /// tunnel). Checks the boot chain against the published reference values. One AS call per
    /// connection (start-app makes several).
    #[arg(long, global = true)]
    attest_connection: bool,

    /// Sign the legacy `Method:timestamp` message instead of binding the request
    /// body. Only needed for tapp-server < 0.9.0, which rejects body-bound
    /// signatures as "Insufficient permission". The legacy signature authorises
    /// the method with any body, so prefer upgrading the server.
    #[arg(long, global = true)]
    legacy_sign: bool,

    /// Private key for authentication (can also use TAPP_PRIVATE_KEY env var)
    #[arg(short = 'k', long, global = true)]
    private_key: Option<String>,

    /// Sign with a key that is not on this machine — a hardware wallet, or an MPC or
    /// multisig custodian such as Fordefi — given its address, instead of -k. Each
    /// signature is shown as text to sign as a message (personal_sign) and the signature
    /// pasted back; each on-chain call is shown as a transaction to send and its hash
    /// pasted back. Both are checked before the command goes on. A request signature has
    /// to come back within the server's ±10 min window. --ledger or --fordefi replace the
    /// pasting.
    #[arg(
        long,
        global = true,
        env = "TAPP_EXTERNAL_SIGNER",
        conflicts_with = "private_key"
    )]
    external_signer: Option<String>,

    /// With --external-signer: sign on a Ledger connected to this machine instead of pasting.
    /// The account is found by that address. The device shows each message, and each
    /// transaction, which it signs only; the transaction is checked and broadcast from here.
    /// A contract call needs Blind signing enabled in the device's Ethereum app. Built in on
    /// macOS; elsewhere build with --features ledger.
    #[arg(
        long,
        global = true,
        requires = "external_signer",
        conflicts_with = "fordefi"
    )]
    ledger: bool,

    /// With --external-signer: sign with a Fordefi vault through the 0g-fordefi-signer
    /// service, instead of pasting. The vault signs each message, and each transaction, once
    /// the service's policy allows it for this caller, Fordefi's policy has approved it and
    /// the organisation's API Signer has taken part; a transaction is signed only, then
    /// checked and broadcast from here. Reads
    /// FORDEFI_SIGNER_URL (https, or http to this machine) and FORDEFI_SIGNER_TOKEN (this
    /// caller's token for the service); the Fordefi credentials stay with the service.
    #[arg(long, global = true, requires = "external_signer")]
    fordefi: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start an application with Docker Compose
    ///
    /// This command automatically extracts and uploads local files referenced
    /// in the compose file's volumes section (e.g., ./config.toml:/app/config.toml).
    StartApp {
        /// Path to Docker Compose file
        #[arg(short = 'f', long)]
        compose_file: PathBuf,

        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// Bring the chain in line with this deployment BEFORE it starts — one
        /// command for first deploy, restart, machine replacement and upgrade.
        /// Images are pulled and measured first; containers only start after the
        /// transactions are confirmed.
        ///
        /// Each node's record says what that node runs: this deployment rewrites
        /// only this node's compose and mount files (as overrides where they differ
        /// from the app default), never another node's. The app declaration follows
        /// only in a single-node app; otherwise it moves with update-onchain.
        /// The signer is matched against the node list:
        ///   not registered                    -> registerApp
        ///   this node's signer already a node -> fix its record if needed
        ///   signer absent, one other node     -> updateNode, replacing it
        ///   signer absent, several others     -> addNode (which one died is not
        ///                                       knowable here; say so with --old-signer)
        ///
        /// The replace case is the common one: a restart re-derives the signer, so
        /// the address on chain belongs to an instance that no longer exists. To
        /// grow a one-node app to two, pass --add-node.
        #[arg(long, verbatim_doc_comment, requires_all = ["rpc_url", "contract"])]
        register_onchain: bool,

        /// Ethereum RPC URL (with --register-onchain)
        #[arg(long)]
        rpc_url: Option<String>,

        /// TappRegistry contract address 0x... (with --register-onchain)
        #[arg(long)]
        contract: Option<String>,

        /// Stake in wei for registerApp/addNode, >= minStakeAmount (with --register-onchain).
        /// Needed only when this run registers the app or adds a node; updates take none
        #[arg(long)]
        stake_wei: Option<u128>,

        /// The on-chain signer this node replaces, for an app with several nodes where
        /// it cannot be inferred. Errors if the address is not currently a node — an
        /// explicit choice that misses is a mistake worth stopping for, not a reason to
        /// quietly add a node the operator never asked for.
        #[arg(long, requires = "register_onchain")]
        old_signer: Option<String>,

        /// Add this node alongside the existing ones instead of replacing one —
        /// scaling out. Without it, a one-node app treats a new signer as that
        /// node's replacement.
        #[arg(long, requires = "register_onchain", conflicts_with = "old_signer")]
        add_node: bool,

        /// Where this node's evidence is fetched from, recorded on chain as its teeUrl
        /// (with --register-onchain). A node already on chain — or the one this replaces —
        /// keeps its recorded teeUrl; only the legacy http://<host>:50051 form moves, to
        /// https://<host>:50052. A new record gets --server if https, else the node's TLS
        /// listener https://<host>:50052. Give one to change it: a DNS name, a TLS front,
        /// or a private address only the scan can reach.
        #[arg(long, requires = "register_onchain")]
        tee_url: Option<String>,
    },

    /// Stop a running application
    StopApp {
        /// Application ID to stop
        #[arg(short, long)]
        app_id: String,
    },

    /// Get task status
    GetTaskStatus {
        /// Task ID
        #[arg(short, long)]
        task_id: String,
    },

    /// Get application information
    GetAppInfo {
        /// Application ID
        #[arg(short, long)]
        app_id: String,
    },

    /// Verify an app. Chain mode (with --contract + --rpc-url): discover nodes on-chain,
    /// fetch each node's evidence, verify the quote via CoCo-AS, and reconcile against the
    /// chain. Direct mode (no --contract, uses --server): verify one node's evidence + quote
    /// and show what it attests, without on-chain reconciliation (for un-registered apps).
    /// The boot chain is compared here against the published reference values (GitHub, or
    /// --reference-values); the AS is relied on for the quote, TCB and event-log replay.
    /// A node whose port is closed to you is reached through its registry's scan relay —
    /// transport only, everything is still checked here.
    /// Each node's KMS keys (the keys the app took with GetSecretResource this boot) are
    /// listed when its evidence verified, and a material with more than one key attested
    /// fails the run. Keys taken while the node did not check the KMS against attestation
    /// make it end with a warning.
    VerifyApp {
        /// Application ID
        #[arg(long)]
        app_id: String,
        /// EVM RPC URL (chain mode)
        #[arg(long)]
        rpc_url: Option<String>,
        /// TappRegistry contract address 0x… (chain mode)
        #[arg(long)]
        contract: Option<String>,
        /// CoCo Attestation Service gRPC endpoint (https://host:port; a bare host:port is
        /// plaintext). Default: the mainnet scan's AS, which verifies quotes from either
        /// network. An AS you name here, your own perhaps (0g-tapp-verifier
        /// tdx-boot-chain/), is taken without --as-pubkey: see there
        #[arg(
            long,
            env = "TAPP_AS_ENDPOINT",
            default_value = tapp_common::verify::DEFAULT_AS_ENDPOINT
        )]
        as_endpoint: String,

        /// sha256 of the AS's TLS public key (`0x…`). The current value for the default AS
        /// is in docs/TAPPSCAN.md; it changes when that TEE restarts.
        ///
        /// The AS is a TEE serving a self-signed certificate, so this REPLACES
        /// certificate-authority validation rather than adding to it. Without it the
        /// connection is encrypted but unauthenticated — anyone on the path can return any
        /// verdict. For the default AS the output then warns and the result is never better
        /// than ⚠️. An AS you named with --as-endpoint is shown without it, since you chose
        /// it, with a reminder that this trusts the path to it as well — but nothing is sent
        /// on it: --endpoint says ATTESTED, and --attest-connection proceeds, only with the AS
        /// pinned or on this machine (a tunnel to it counts). Not needed for an AS on this
        /// machine.
        #[arg(long, env = "TAPP_AS_PUBKEY")]
        as_pubkey: Option<String>,
        /// AS policy id to enforce (enables boot-chain check). Empty = AS default
        /// policy (no boot-chain check). E.g. --policy-ids 0g-tapp-v0.1.0-dev
        #[arg(long)]
        policy_ids: Vec<String>,
        /// Reference values to compare the boot chain against: a directory of
        /// `<cloud>/<boot_format>/<version>/<env>.json` files. Default: the published ones,
        /// 0gfoundation/0g-tapp@dev:verifier/reference-values (cached per commit).
        #[arg(long)]
        reference_values: Option<String>,
        /// Relay for nodes that do not answer directly. Default: the scan of the registry
        /// (known registries only). Transport only: nothing it returns is trusted.
        #[arg(long, hide = true, requires = "contract")]
        relay: Option<String>,
        /// Verify the app through its own endpoint (`https://host:port`, with app-tls in
        /// front of the app) rather than its nodes' teeUrls: over one TLS 1.3 connection,
        /// whose evidence must name that connection, attest the key it was made with, and
        /// reconcile with a registered node of the app. This checks what the app's clients
        /// reach, which a teeUrl does not. Chain mode only (--rpc-url, --contract); --tls-pin
        /// applies, but is not needed: the registry says which nodes are the app's.
        #[arg(long, requires = "contract")]
        endpoint: Option<String>,
    },
    /// List all apps currently on the server
    ListApps,

    /// Get application logs
    GetAppLogs {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// Number of lines to retrieve (default: 100)
        #[arg(short = 'n', long, default_value = "100")]
        lines: i32,

        /// Specific service name
        #[arg(long)]
        service: Option<String>,
    },

    /// Get application container status
    GetAppContainerStatus {
        /// Application ID
        #[arg(short, long)]
        app_id: String,
    },

    /// Get attestation evidence for an application
    GetEvidence {
        /// Application ID. Omit (server ≥0.8.0) for the NODE's own evidence:
        /// the common signer plus the :50052 TLS key hash — fetch it, verify the
        /// quote, and the tls_public_key inside is a trustworthy --tls-pin.
        #[arg(short, long, default_value = "")]
        app_id: String,

        /// Challenge, hex, up to 64 bytes. The server echoes it into report_data, which
        /// is what distinguishes a quote made for this request from a cached one.
        #[arg(long)]
        nonce: Option<String>,
    },

    /// Get application public key
    GetAppKey {
        /// Application ID
        #[arg(short, long)]
        app_id: String,
    },

    /// A certificate signing request for a name you choose, to hand to a CA.
    ///
    /// Public: a signing request publishes a public key and a name, both of which the
    /// resulting certificate would publish anyway. Unlike get-app-tls-cert it hands over
    /// no private key, so it works over TCP and needs no socket.
    ///
    /// The key is the one the app already serves and the attestation already commits to, so
    /// a certificate issued from this satisfies both checks: a browser matches the name the
    /// CA vouched for, a verifier matches the attested key.
    GetAppCsr {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// The name to request, e.g. api.example.com
        #[arg(long)]
        domain: String,

        /// Write the request here instead of printing it
        #[arg(long)]
        out: Option<String>,
    },

    /// Install a certificate a CA issued for the app's own domain names, for app-tls to
    /// present — no restart. Owner only.
    ///
    /// For a certificate app-tls does not get by itself: one domain over several nodes (get
    /// it on one with get-app-cert --from, install it on the others), another CA, a renewal
    /// by hand. It must carry the app's attested TLS key (issue it from get-app-csr); app-tls
    /// checks its names, chain and dates before presenting it.
    SetAppCert {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// The chain, leaf first (fullchain.pem)
        #[arg(long)]
        cert: String,
    },

    /// Show the certificate installed for the app's own domain names (set-app-cert) — or,
    /// with --from, the one an endpoint presents, e.g. to install it on another node.
    GetAppCert {
        /// Application ID: ask the node at --server
        #[arg(short, long, required_unless_present = "from")]
        app_id: Option<String>,

        /// Read the chain an endpoint (https://host:port) presents instead, as a browser
        /// receives it
        #[arg(long, requires = "domain", conflicts_with = "app_id")]
        from: Option<String>,

        /// The name to ask the endpoint for (with --from)
        #[arg(long)]
        domain: Option<String>,

        /// Write the chain here (PEM)
        #[arg(long)]
        out: Option<String>,
    },

    /// Get the app's TLS key and certificate (local access only)
    GetAppTlsCert {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// Write the private key here instead of printing it
        #[arg(long)]
        out_key: Option<String>,

        /// Write the certificate here instead of printing it
        #[arg(long)]
        out_cert: Option<String>,
    },

    /// Get application secret key (local access only)
    GetAppSecretKey {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// Output in JSON format
        #[arg(long)]
        json: bool,
    },

    /// Get secret resource from KMS (local access only)
    GetSecretResource {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// Optional hex-encoded derivation material, forwarded verbatim to KMS
        /// (e.g. AgenticID: chainId || contractAddress || sealId)
        #[arg(short, long, default_value = "")]
        material: String,

        /// Which key of the material: 1 (the KMS's BLS master alone, as always) or 2 (the BLS
        /// master and the KMS's symmetric master K together; a different key; tapp-server >= 0.12.0
        /// and a KMS cluster with version-2 keys)
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=2))]
        key_version: u32,
    },

    /// Start a specific service within an app
    StartService {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// Service name
        #[arg(long)]
        service_name: String,

        /// Pull latest image before starting
        #[arg(long)]
        pull: bool,
    },

    /// Stop a specific service within an app
    StopService {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// Service name
        #[arg(long)]
        service_name: String,
    },

    /// Claim this tapp: set owner + runtime config in one measured step.
    ///
    /// The signer becomes the tapp owner. Optionally supply the KMS cluster, TLS key
    /// source and verifier (dynamic mode: image ships empty, first ClaimConfig call
    /// configures everything). Succeeds exactly once per boot; the full config
    /// is extended into the runtime measurement so verifiers see it.
    ///
    /// There is no chain to claim: a node is not tied to one registry. Registration is
    /// done per command (`--rpc-url/--contract`), so one node can be on several chains.
    ClaimConfig {
        /// KMS cluster node URLs, comma-separated (optional)
        /// e.g. "http://kms-1:9091,http://kms-2:9091"
        #[arg(long)]
        kbs_urls: Option<String>,

        /// Where app TLS keys come from: "local" (default) or "kms".
        ///
        /// local  — derived from the app signer, never leaves this CVM, so an attested
        ///          key proves you reached *this* instance. Changes on every restart,
        ///          so it cannot be pinned.
        /// kms    — stable across restarts and shared by every node of the app, which
        ///          pinning and certificate renewal need. Requires the app registered
        ///          on chain and the cluster reachable.
        #[arg(long)]
        tls_key_source: Option<String>,

        /// Verifier to believe about KMS node identity, e.g. https://scan.example:9090.
        /// Must be https and must come with --scan-pubkey. Changeable later with
        /// update-trust-anchors.
        #[arg(long)]
        scan_url: Option<String>,

        /// sha256 of that verifier's own TLS public key (`0x…`, 32 bytes) — the pin that
        /// makes the channel to it worth anything. Read it off `verify-app`'s "tls key"
        /// line for the verifier's app.
        #[arg(long)]
        scan_pubkey: Option<String>,
    },

    /// Change which KMS cluster this tapp fetches key material from, and which verifier
    /// it believes about that cluster's identity.
    ///
    /// Owner only. Every call is extended into the runtime measurement carrying the
    /// resulting anchors in full, so where a node was ever pointed cannot be hidden —
    /// which is what makes these safe to change at runtime at all.
    ///
    /// Omitted values are left alone; there is no way to clear one.
    UpdateTrustAnchors {
        /// Replacement KMS cluster, comma-separated. Replaces the set wholesale.
        #[arg(long)]
        kbs_urls: Option<String>,

        /// Verifier URL (https). Must be given together with --scan-pubkey.
        #[arg(long)]
        scan_url: Option<String>,

        /// sha256 of the verifier's TLS public key (`0x…`).
        #[arg(long)]
        scan_pubkey: Option<String>,
    },

    AddToWhitelist {
        /// EVM address to add
        #[arg(short, long)]
        address: String,
    },

    /// Remove address from whitelist (owner only)
    RemoveFromWhitelist {
        /// EVM address to remove
        #[arg(short, long)]
        address: String,
    },

    /// List all whitelisted addresses
    ListWhitelist,

    /// Login to Docker registry
    DockerLogin {
        /// Registry URL (default: docker.io)
        #[arg(short, long)]
        registry: Option<String>,

        /// Username
        #[arg(short, long)]
        username: String,

        /// Password, or set DOCKER_PASSWORD, which keeps it out of the shell history and
        /// the process list
        #[arg(short, long, env = "DOCKER_PASSWORD", hide_env_values = true)]
        password: String,
    },

    /// Logout from Docker registry
    DockerLogout {
        /// Registry URL (default: the one registry the node is logged in to; docker.io
        /// when it is logged in to none; refused when it is logged in to several)
        #[arg(short, long)]
        registry: Option<String>,
    },

    /// Prune unused Docker images
    PruneImages {
        /// Remove all unused images, not just dangling ones
        #[arg(long)]
        all: bool,
    },

    /// Get TAPP service information
    GetTappInfo,

    /// Get service status and health information
    GetServiceStatus {
        /// Number of recent log lines from journalctl
        #[arg(short = 'n', long, default_value = "50")]
        log_lines: i32,
    },

    /// Get service logs
    GetServiceLogs {
        /// Log file name (leave empty to list all files)
        #[arg(short = 'f', long)]
        file_name: Option<String>,

        /// Number of lines to retrieve
        #[arg(short = 'n', long, default_value = "100")]
        lines: i32,

        /// Download full file content
        #[arg(long)]
        download_full: bool,
    },

    /// Withdraw balance from app to owner
    WithdrawBalance {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// Ethereum RPC URL
        #[arg(short, long)]
        rpc_url: String,

        /// Chain ID
        #[arg(long)]
        chain_id: u64,

        /// Custom recipient address (defaults to tapp owner)
        #[arg(long)]
        recipient: Option<String>,
    },

    /// Sign a message using a private key
    SignMessage {
        /// Private key (32 bytes hex)
        #[arg(short = 'k', long)]
        private_key: String,

        /// Message to sign (will be treated as UTF-8 string)
        #[arg(short, long)]
        message: String,
    },

    /// Verify a signature using a public key
    VerifySignature {
        /// Public key (64 bytes hex)
        #[arg(short = 'p', long)]
        public_key: String,

        /// Message that was signed
        #[arg(short, long)]
        message: String,

        /// Signature (hex)
        #[arg(long)]
        signature: String,
    },

    /// Register app on-chain after starting it.
    /// Fetches compose/volume/image hashes and signerAddress from --server, registers them.
    /// The node's evidence URL (teeUrl) is --tee-url, or derived from --server (see start-app).
    RegisterOnchain {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// Ethereum RPC URL
        #[arg(short, long)]
        rpc_url: String,

        /// TappRegistry contract address (0x...)
        #[arg(short, long)]
        contract: String,

        /// Stake amount in wei (must be >= minStakeAmount)
        #[arg(long)]
        stake_wei: u128,

        /// Where this node's evidence is fetched from (teeUrl). Default: --server if
        /// https, else https://<host>:50052.
        #[arg(long)]
        tee_url: Option<String>,
    },

    /// Update app hashes on-chain after redeployment (fetches updated hashes from --server)
    UpdateOnchain {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// Ethereum RPC URL
        #[arg(short, long)]
        rpc_url: String,

        /// TappRegistry contract address (0x...)
        #[arg(short, long)]
        contract: String,
    },

    /// Add a node to an existing on-chain app.
    /// Connect to the new node via --server to fetch its signerAddress automatically.
    /// The node's evidence URL (teeUrl) is --tee-url, or derived from --server (see start-app).
    AddNodeOnchain {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// Ethereum RPC URL
        #[arg(short, long)]
        rpc_url: String,

        /// TappRegistry contract address (0x...)
        #[arg(short, long)]
        contract: String,

        /// Stake amount in wei (must be >= minStakeAmount)
        #[arg(long)]
        stake_wei: u128,

        /// Signer address of the new node (optional; fetched from --server if not set)
        #[arg(long)]
        signer_address: Option<String>,

        /// Where the new node's evidence is fetched from (teeUrl). Default: --server if
        /// https, else https://<host>:50052
        #[arg(long)]
        tee_url: Option<String>,
    },

    /// Remove a node from an on-chain app (starts the stake lock period).
    /// Connect to the node via --server to fetch its signerAddress automatically.
    RemoveNodeOnchain {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// Ethereum RPC URL
        #[arg(short, long)]
        rpc_url: String,

        /// TappRegistry contract address (0x...)
        #[arg(short, long)]
        contract: String,

        /// Signer address to remove (skips fetching from --server; useful when node is unreachable)
        #[arg(long)]
        signer_address: Option<String>,
    },

    /// Update a node: replace old signer with new signer atomically (transfers stake).
    /// New signer is fetched from --server unless --new-signer is specified.
    UpdateNodeOnchain {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// Ethereum RPC URL
        #[arg(short, long)]
        rpc_url: String,

        /// TappRegistry contract address (0x...)
        #[arg(short, long)]
        contract: String,

        /// Old signer address to replace (optional; fetched from --server if not set)
        #[arg(long)]
        old_signer: Option<String>,

        /// New signer address (optional; fetched from --server if not set)
        #[arg(long)]
        new_signer: Option<String>,

        /// TEE URL for the new node (optional; defaults to --server URL)
        #[arg(long)]
        tee_url: Option<String>,
    },

    /// Withdraw a removed node's stake after the lock period elapses.
    /// Requires --signer-address because the node may already be stopped.
    /// Withdraw all matured locked stake entries for the caller.
    Withdraw {
        /// Ethereum RPC URL
        #[arg(short, long)]
        rpc_url: String,

        /// TappRegistry contract address (0x...)
        #[arg(short, long)]
        contract: String,
    },

    /// Authorize a sibling contract to call invalidateAcks for this app.
    /// Only the app owner may authorize. Idempotent: re-authorizing has no effect.
    AuthorizeInvalidatorOnchain {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// Ethereum RPC URL
        #[arg(short, long)]
        rpc_url: String,

        /// TappRegistry contract address (0x...)
        #[arg(short, long)]
        contract: String,

        /// Invalidator address to authorize (0x...; typically a sibling contract)
        #[arg(short, long)]
        invalidator: String,
    },

    /// Revoke a previously-authorized invalidator for this app.
    /// Only the app owner may revoke. Idempotent: revoking a non-authorized address is a no-op.
    RevokeInvalidatorOnchain {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// Ethereum RPC URL
        #[arg(short, long)]
        rpc_url: String,

        /// TappRegistry contract address (0x...)
        #[arg(short, long)]
        contract: String,

        /// Invalidator address to revoke (0x...)
        #[arg(short, long)]
        invalidator: String,
    },

    /// Nominate a new on-chain owner for an app (app owner only; registry >= 0.2.0).
    /// Nothing changes until the nominee runs accept-app-ownership. Live nodes'
    /// stake travels with the app; stake already locked by earlier removeNode
    /// calls stays with you. Machines are not transferred: the new owner then
    /// replaces each node with one of its own (start-app --register-onchain on
    /// its machine updates the node in place), which is what cuts the previous
    /// owner off from the app's KMS keys.
    TransferAppOwnership {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// Ethereum RPC URL
        #[arg(short, long)]
        rpc_url: String,

        /// TappRegistry contract address (0x...)
        #[arg(short, long)]
        contract: String,

        /// Address to nominate (0x...)
        #[arg(long, required_unless_present = "cancel")]
        new_owner: Option<String>,

        /// Withdraw a pending nomination
        #[arg(long, conflicts_with = "new_owner")]
        cancel: bool,
    },

    /// Accept an on-chain ownership nomination. Sign with the NOMINATED key.
    AcceptAppOwnership {
        /// Application ID
        #[arg(short, long)]
        app_id: String,

        /// Ethereum RPC URL
        #[arg(short, long)]
        rpc_url: String,

        /// TappRegistry contract address (0x...)
        #[arg(short, long)]
        contract: String,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let result = run().await;
    // A pre-0.9.0 server verifies the legacy message, recovers an unrelated
    // address from a body-bound signature, and reports that as a permission
    // problem — which says nothing about the actual cause.
    if let Err(e) = &result {
        if let Some(status) = e.downcast_ref::<tonic::Status>() {
            if status.code() == tonic::Code::PermissionDenied
                && status.message() == "Insufficient permission for this operation"
                && !*LEGACY_SIGN.get().unwrap_or(&false)
            {
                eprintln!(
                    "hint: if this tapp-server is older than 0.9.0 it cannot read body-bound \
                     signatures — retry with --legacy-sign (or upgrade the server)."
                );
            }
        }
    }
    result
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut cli = Cli::parse();
    let _ = INSECURE.set(cli.insecure);
    let _ = LEGACY_SIGN.set(cli.legacy_sign);
    let pin = match cli.tls_pin.as_deref().map(parse_pin).transpose() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    if cli.attest_connection {
        let refused = if pin.is_none() {
            Some(ATTEST_NEEDS_PIN)
        } else if cli.insecure {
            Some(ATTEST_NOT_INSECURE)
        } else {
            None
        };
        if let Some(why) = refused {
            eprintln!("✗ {why}");
            std::process::exit(2);
        }
    }
    let _ = TLS_PIN.set(pin);
    let _ = ATTEST_CONNECTION.set(cli.attest_connection);

    if cli.ledger {
        if let Err(e) =
            tapp_common::external_signer::use_backend(tapp_common::external_signer::Backend::Ledger)
        {
            eprintln!("✗ --ledger: {e}");
            std::process::exit(2);
        }
    }
    if cli.fordefi {
        if let Err(e) = tapp_common::external_signer::use_backend(
            tapp_common::external_signer::Backend::Fordefi,
        ) {
            eprintln!("✗ --fordefi: {e}");
            std::process::exit(2);
        }
    }
    // An external signer stands in for the private key everywhere one is taken.
    if let Some(addr) = &cli.external_signer {
        match addr.trim().parse::<ethers::types::Address>() {
            Ok(a) => cli.private_key = Some(tapp_common::external_signer::as_key_value(&a)),
            Err(_) => {
                eprintln!("✗ --external-signer {:?} is not a 0x… address", addr);
                std::process::exit(2);
            }
        }
    }
    // Handle environment variables for private_key if not provided
    if cli.private_key.is_none() {
        if let Ok(env_key) = std::env::var("TAPP_PRIVATE_KEY") {
            cli.private_key = Some(env_key);
        }
    }

    match cli.command {
        Commands::StartApp {
            compose_file,
            app_id,
            register_onchain,
            rpc_url,
            contract,
            stake_wei,
            old_signer,
            add_node,
            tee_url,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            let mut signed = None;
            if register_onchain {
                // requires_all guarantees these are present
                signed = ensure_registered_onchain(
                    &cli.server,
                    &compose_file,
                    &app_id,
                    rpc_url.unwrap(),
                    contract.unwrap(),
                    stake_wei,
                    &private_key,
                    old_signer.as_deref(),
                    add_node,
                    tee_url.as_deref(),
                )
                .await?;
            }
            start_app(&cli.server, compose_file, app_id, private_key, signed).await?;
        }
        Commands::StopApp { app_id } => {
            let private_key = require_private_key(&cli.private_key)?;
            stop_app(&cli.server, app_id, private_key).await?;
        }
        Commands::GetTaskStatus { task_id } => {
            get_task_status(&cli.server, task_id).await?;
        }
        Commands::GetAppInfo { app_id } => {
            get_app_info(&cli.server, app_id).await?;
        }
        Commands::VerifyApp {
            app_id,
            rpc_url,
            contract,
            as_endpoint,
            as_pubkey,
            policy_ids,
            reference_values,
            relay,
            endpoint,
        } => {
            verify_app_cmd(
                &cli.server,
                &app_id,
                rpc_url,
                contract,
                &as_endpoint,
                as_pubkey.as_deref(),
                &policy_ids,
                relay.as_deref(),
                reference_values.as_deref(),
                endpoint.as_deref(),
            )
            .await?;
        }
        Commands::ListApps => {
            list_apps(&cli.server).await?;
        }
        Commands::GetAppLogs {
            app_id,
            lines,
            service,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            get_app_logs(&cli.server, app_id, lines, service, private_key).await?;
        }
        Commands::GetAppContainerStatus { app_id } => {
            let private_key = require_private_key(&cli.private_key)?;
            get_app_container_status(&cli.server, app_id, private_key).await?;
        }
        Commands::GetEvidence { app_id, nonce } => {
            get_evidence(&cli.server, app_id, nonce).await?;
        }
        Commands::GetAppKey { app_id } => {
            get_app_key(&cli.server, app_id).await?;
        }
        Commands::GetAppCsr {
            app_id,
            domain,
            out,
        } => {
            get_app_csr(&cli.server, app_id, domain, out).await?;
        }
        Commands::SetAppCert { app_id, cert } => {
            let private_key = require_private_key(&cli.private_key)?;
            set_app_cert(&cli.server, app_id, cert, private_key).await?;
        }
        Commands::GetAppCert {
            app_id,
            from,
            domain,
            out,
        } => {
            get_app_cert(&cli.server, app_id, from, domain, out).await?;
        }
        Commands::GetAppTlsCert {
            app_id,
            out_key,
            out_cert,
        } => {
            get_app_tls_cert(&cli.server, app_id, out_key, out_cert).await?;
        }
        Commands::GetAppSecretKey { app_id, json } => {
            get_app_secret_key(&cli.server, app_id, json).await?;
        }
        Commands::GetSecretResource {
            app_id,
            material,
            key_version,
        } => {
            get_secret_resource(&cli.server, app_id, material, key_version).await?;
        }
        Commands::StartService {
            app_id,
            service_name,
            pull,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            start_service(&cli.server, app_id, service_name, pull, private_key).await?;
        }
        Commands::StopService {
            app_id,
            service_name,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            stop_service(&cli.server, app_id, service_name, private_key).await?;
        }
        Commands::ClaimConfig {
            kbs_urls,
            tls_key_source,
            scan_url,
            scan_pubkey,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            claim_config(
                &cli.server,
                private_key,
                split_urls(kbs_urls),
                tls_key_source,
                scan_url.unwrap_or_default(),
                scan_pubkey.unwrap_or_default(),
            )
            .await?;
        }
        Commands::UpdateTrustAnchors {
            kbs_urls,
            scan_url,
            scan_pubkey,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            update_trust_anchors(
                &cli.server,
                private_key,
                split_urls(kbs_urls),
                scan_url.unwrap_or_default(),
                scan_pubkey.unwrap_or_default(),
            )
            .await?;
        }
        Commands::AddToWhitelist { address } => {
            let private_key = require_private_key(&cli.private_key)?;
            add_to_whitelist(&cli.server, address, private_key).await?;
        }
        Commands::RemoveFromWhitelist { address } => {
            let private_key = require_private_key(&cli.private_key)?;
            remove_from_whitelist(&cli.server, address, private_key).await?;
        }
        Commands::ListWhitelist => {
            let private_key = require_private_key(&cli.private_key)?;
            list_whitelist(&cli.server, private_key).await?;
        }
        Commands::DockerLogin {
            registry,
            username,
            password,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            docker_login(&cli.server, registry, username, password, private_key).await?;
        }
        Commands::DockerLogout { registry } => {
            let private_key = require_private_key(&cli.private_key)?;
            docker_logout(&cli.server, registry, private_key).await?;
        }
        Commands::PruneImages { all } => {
            let private_key = require_private_key(&cli.private_key)?;
            prune_images(&cli.server, all, private_key).await?;
        }
        Commands::GetTappInfo => {
            get_tapp_info(&cli.server).await?;
        }
        Commands::GetServiceStatus { log_lines } => {
            get_service_status(&cli.server, log_lines).await?;
        }
        Commands::GetServiceLogs {
            file_name,
            lines,
            download_full,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            get_service_logs(&cli.server, file_name, lines, download_full, private_key).await?;
        }
        Commands::WithdrawBalance {
            app_id,
            rpc_url,
            chain_id,
            recipient,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            withdraw_balance(
                &cli.server,
                app_id,
                rpc_url,
                chain_id,
                recipient,
                private_key,
            )
            .await?;
        }
        Commands::SignMessage {
            private_key,
            message,
        } => {
            sign_message(private_key, message)?;
        }
        Commands::VerifySignature {
            public_key,
            message,
            signature,
        } => {
            verify_signature(public_key, message, signature)?;
        }
        Commands::RegisterOnchain {
            app_id,
            rpc_url,
            contract,
            stake_wei,
            tee_url,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            register_onchain(
                &cli.server,
                app_id,
                rpc_url,
                contract,
                stake_wei,
                private_key,
                tee_url.as_deref(),
            )
            .await?;
        }
        Commands::UpdateOnchain {
            app_id,
            rpc_url,
            contract,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            update_onchain(&cli.server, app_id, rpc_url, contract, private_key).await?;
        }
        Commands::AddNodeOnchain {
            app_id,
            rpc_url,
            contract,
            stake_wei,
            signer_address,
            tee_url,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            add_node_onchain(
                &cli.server,
                app_id,
                rpc_url,
                contract,
                stake_wei,
                private_key,
                signer_address,
                tee_url,
            )
            .await?;
        }
        Commands::RemoveNodeOnchain {
            app_id,
            rpc_url,
            contract,
            signer_address,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            remove_node_onchain(
                &cli.server,
                app_id,
                rpc_url,
                contract,
                private_key,
                signer_address,
            )
            .await?;
        }
        Commands::UpdateNodeOnchain {
            app_id,
            rpc_url,
            contract,
            old_signer,
            new_signer,
            tee_url,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            update_node_onchain(
                &cli.server,
                app_id,
                rpc_url,
                contract,
                private_key,
                old_signer,
                new_signer,
                tee_url,
            )
            .await?;
        }

        Commands::Withdraw { rpc_url, contract } => {
            let private_key = require_private_key(&cli.private_key)?;
            withdraw_onchain(rpc_url, contract, private_key).await?;
        }
        Commands::AuthorizeInvalidatorOnchain {
            app_id,
            rpc_url,
            contract,
            invalidator,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            authorize_invalidator_onchain(app_id, rpc_url, contract, invalidator, private_key)
                .await?;
        }
        Commands::RevokeInvalidatorOnchain {
            app_id,
            rpc_url,
            contract,
            invalidator,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            revoke_invalidator_onchain(app_id, rpc_url, contract, invalidator, private_key).await?;
        }
        Commands::TransferAppOwnership {
            app_id,
            rpc_url,
            contract,
            new_owner,
            cancel,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            let new_owner = if cancel { None } else { new_owner };
            transfer_app_ownership_onchain(app_id, rpc_url, contract, new_owner, private_key)
                .await?;
        }
        Commands::AcceptAppOwnership {
            app_id,
            rpc_url,
            contract,
        } => {
            let private_key = require_private_key(&cli.private_key)?;
            accept_app_ownership_onchain(app_id, rpc_url, contract, private_key).await?;
        }
    }

    Ok(())
}

fn require_private_key(key: &Option<String>) -> Result<String, Box<dyn std::error::Error>> {
    key.clone().ok_or_else(|| {
        "A signer is required: --private-key / TAPP_PRIVATE_KEY, or --external-signer 0x<address> \
         / TAPP_EXTERNAL_SIGNER for a key held elsewhere"
            .into()
    })
}

/// Recursively collect all files under a directory into MountFile entries.
/// `dir` is the directory to walk, `base_dir` is the root of the mount source
/// (so relative paths are computed from base_dir's parent), and `source_prefix`
/// is the original source path string from the compose file (e.g. `./nginx/ssl`).
fn collect_dir_files(
    dir: &std::path::Path,
    base_dir: &std::path::Path,
    source_prefix: &str,
    files: &mut Vec<MountFile>,
) -> Result<(), Box<dyn std::error::Error>> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() {
            let rel = path
                .strip_prefix(base_dir)
                .map_err(|e| format!("strip_prefix error: {}", e))?;
            let file_source_path = format!(
                "{}/{}",
                source_prefix.trim_end_matches('/'),
                rel.to_string_lossy()
            );
            let content = std::fs::read(&path)
                .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
            println!("    ✓ Found: {}", file_source_path);
            files.push(MountFile {
                source_path: file_source_path,
                content,
                mode: "0644".to_string(),
            });
        } else if path.is_dir() {
            collect_dir_files(&path, base_dir, source_prefix, files)?;
        }
    }
    Ok(())
}

/// Extract local volume mounts from docker-compose.yml content
fn extract_volume_mounts(
    compose_file: &PathBuf,
    compose_content: &str,
) -> Result<Vec<MountFile>, Box<dyn std::error::Error>> {
    use serde_yaml::Value;

    let mut mount_files = Vec::new();

    // Parse YAML
    let yaml: Value = serde_yaml::from_str(compose_content)
        .map_err(|e| format!("Failed to parse compose file: {}", e))?;

    // Get compose file's parent directory
    let compose_dir = compose_file
        .parent()
        .ok_or("Cannot determine compose file directory")?;

    // Navigate to services
    let services = yaml
        .get("services")
        .and_then(|v| v.as_mapping())
        .ok_or("No services found in compose file")?;

    println!("Scanning for local files to upload...");

    // Iterate through each service
    for (service_name, service_config) in services {
        let service_name_str = service_name.as_str().unwrap_or("unknown");

        // Get volumes array
        if let Some(volumes) = service_config.get("volumes").and_then(|v| v.as_sequence()) {
            for volume in volumes {
                // Volume can be a string like "./config.toml:/app/config.toml" or "./config.toml:/app/config.toml:ro"
                if let Some(volume_str) = volume.as_str() {
                    // Parse volume string
                    let parts: Vec<&str> = volume_str.split(':').collect();
                    if parts.is_empty() {
                        continue;
                    }

                    let source_path = parts[0].trim();

                    // Only process relative local paths starting with ./
                    // ../ paths are not supported: on the server each app is isolated under its
                    // own directory (/var/lib/tapp/apps/<app_id>/). A ../ source path would
                    // resolve outside that boundary, which the server rejects for security
                    // reasons. Copy the file into the compose directory and use a ./ path instead.
                    if source_path.starts_with("../") {
                        println!(
                            "  ✗ Unsupported: {} — ../ paths are not allowed. \
                            Copy the file into the compose directory and use a ./ path.",
                            source_path
                        );
                        continue;
                    }
                    if !source_path.starts_with("./") {
                        continue;
                    }

                    // Build absolute path
                    let local_file = compose_dir.join(source_path);

                    // Check if path exists as file or directory
                    if local_file.exists() && local_file.is_file() {
                        println!("  ✓ Found: {} -> {}", source_path, local_file.display());

                        // Read file content
                        let content = std::fs::read(&local_file).map_err(|e| {
                            format!("Failed to read {}: {}", local_file.display(), e)
                        })?;

                        mount_files.push(MountFile {
                            source_path: source_path.to_string(),
                            content,
                            mode: "0644".to_string(),
                        });
                    } else if local_file.exists() && local_file.is_dir() {
                        println!("  ✓ Dir:   {} -> {}", source_path, local_file.display());
                        collect_dir_files(&local_file, &local_file, source_path, &mut mount_files)?;
                    } else {
                        println!(
                            "  ⊘ Skipped: {} (not found at {})",
                            source_path,
                            local_file.display()
                        );
                    }
                }
            }
        }
    }

    if mount_files.is_empty() {
        println!("  ⚠️  No local files found to upload");
    } else {
        println!("Files to upload: {}", mount_files.len());
    }
    println!();

    Ok(mount_files)
}

/// Send a StartApp request (optionally measure-only) and return the task id.
async fn send_start_app(
    server: &str,
    compose_file: &PathBuf,
    app_id: &str,
    private_key: &str,
    measure_only: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;
    let request = signed_start_app(server, compose_file, app_id, private_key, measure_only)?;
    submit_start_app(&mut client, request).await
}

/// A StartApp request, signed and not yet sent.
fn signed_start_app(
    server: &str,
    compose_file: &PathBuf,
    app_id: &str,
    private_key: &str,
    measure_only: bool,
) -> Result<Request<StartAppRequest>, Box<dyn std::error::Error>> {
    // Read compose file
    let compose_content = std::fs::read_to_string(compose_file)?;

    // Auto-extract volume mounts from compose file
    let mount_files = extract_volume_mounts(compose_file, &compose_content)?;

    // Create authenticated request with signature
    let mut request = Request::new(StartAppRequest {
        compose_content,
        app_id: app_id.to_owned(),
        mount_files,
        measure_only,
    });

    // Add signature metadata
    let subject = if measure_only {
        format!("app {app_id} (measure only)")
    } else {
        format!("app {app_id}")
    };
    add_signature_metadata(
        &mut request,
        private_key,
        "StartApp",
        &about(server, &subject),
    )?;
    Ok(request)
}

/// Whether a request signed at `x-timestamp` still has `margin` seconds of the server's
/// ±600 s window left.
fn signature_still_fresh<T>(request: &Request<T>, margin: i64) -> bool {
    request
        .metadata()
        .get("x-timestamp")
        .and_then(|v| v.to_str().ok())
        .and_then(|t| t.parse::<i64>().ok())
        .is_some_and(|t| chrono::Utc::now().timestamp() < t + 600 - margin)
}

/// Send a signed StartApp request and return the task id.
async fn submit_start_app(
    client: &mut TappServiceClient<tonic::transport::Channel>,
    request: Request<StartAppRequest>,
) -> Result<String, Box<dyn std::error::Error>> {
    let response = client.start_app(request).await?;
    let result = response.into_inner();
    if !result.success {
        return Err(format!("StartApp request failed: {}", result.message).into());
    }

    // Data-placement and privilege warnings from the server's compose lint.
    // The app still starts — but this is the one moment the compose author is
    // listening, so say it here rather than only in a server log they never see.
    if !result.compose_warnings.is_empty() {
        eprintln!("\n⚠ compose warnings (app starts anyway):");
        for w in &result.compose_warnings {
            eprintln!("  - {w}");
        }
        eprintln!(
            "  To persist data encrypted: use a named volume (auto-redirected into the\n\
             \x20 app's encrypted volume) or a bind mount under ./data/. Everything else\n\
             \x20 is gone after a reboot: other relative paths live in RAM, absolute /data\n\
             \x20 paths on a volume re-created every boot (tapp-server >= 0.10.0).\n"
        );
    }
    Ok(result.task_id)
}

/// Start the app. `signed` is a StartApp signed earlier (see [`ensure_registered_onchain`]),
/// sent as it is while the server's window still has room for it.
async fn start_app(
    server: &str,
    compose_file: PathBuf,
    app_id: String,
    private_key: String,
    signed: Option<Request<StartAppRequest>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let task_id = match signed {
        Some(request) if signature_still_fresh(&request, 30) => {
            let mut client = create_client(server).await?;
            submit_start_app(&mut client, request).await?
        }
        Some(_) => {
            eprintln!("  the StartApp signed before the registry call has run out of time; signing it again");
            send_start_app(server, &compose_file, &app_id, &private_key, false).await?
        }
        None => send_start_app(server, &compose_file, &app_id, &private_key, false).await?,
    };

    println!("✓ Application start requested");
    println!("  App ID: {}", app_id);
    println!("  Task ID: {}", task_id);

    // Show command to check progress with server parameter if not using default
    let check_command = if server == "http://127.0.0.1:50051" {
        format!("tapp-cli get-task-status --task-id {}", task_id)
    } else {
        format!(
            "tapp-cli --server {} get-task-status --task-id {}",
            server, task_id
        )
    };
    println!("\nUse '{}' to check progress", check_command);

    Ok(())
}

/// Poll a task until it completes (returning its result) or fails.
async fn wait_for_task(
    server: &str,
    task_id: &str,
    timeout_secs: u64,
) -> Result<tapp_common::proto::TaskResult, Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);

    loop {
        let resp = client
            .get_task_status(Request::new(GetTaskStatusRequest {
                task_id: task_id.to_owned(),
            }))
            .await?
            .into_inner();
        // Note: resp.success is true ONLY for completed tasks; pending/running
        // also report success=false, so branch on status instead.
        if resp.created_at == 0 {
            return Err(format!("GetTaskStatus failed: {}", resp.message).into());
        }
        match resp.status {
            2 => return Ok(resp.result.unwrap_or_default()), // Completed
            3 => {
                let error = resp.result.map(|r| r.error).unwrap_or_default();
                return Err(format!("Task {} failed: {}", task_id, error).into());
            }
            _ => {
                if std::time::Instant::now() > deadline {
                    return Err(format!(
                        "Timed out after {}s waiting for task {}",
                        timeout_secs, task_id
                    )
                    .into());
                }
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            }
        }
    }
}

/// Where a node's evidence is fetched from, as recorded on chain (its teeUrl).
///
/// An explicit `--tee-url` wins: a DNS name, a TLS front, or a private address only the
/// scan can reach. Otherwise it follows `--server`. An https URL is used as given — it is
/// the encrypted endpoint already, or a front for it. A plaintext one becomes the node's
/// own TLS listener, `https://<host>:50052`: `:50051` is meant to be open to nobody but
/// the node itself (#141), and what is recorded is what the scan will call. A node older
/// than that listener keeps the plaintext URL. `--server` naming this machine (a socket,
/// localhost) is refused: that address means nothing to anyone reading the chain.
fn evidence_url_for(
    server: &str,
    explicit: Option<&str>,
    version: Option<&str>,
) -> Result<String, String> {
    if let Some(u) = explicit {
        let u = u.trim().trim_end_matches('/');
        if !(u.starts_with("https://") || u.starts_with("http://")) {
            return Err(format!("--tee-url must be an http(s) URL, got {:?}", u));
        }
        return Ok(u.to_string());
    }
    let s = server.trim().trim_end_matches('/');
    let local = || {
        format!(
            "--server {} is reached locally; the chain needs the address others reach this \
             node at — pass --tee-url",
            s
        )
    };
    let (scheme, rest) = s.split_once("://").ok_or_else(local)?;
    let authority = rest.split('/').next().unwrap_or(rest);
    let host = if authority.starts_with('[') {
        authority.split_inclusive(']').next().unwrap_or(authority)
    } else {
        authority
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(authority)
    };
    if scheme == "unix" || host == "localhost" || host.starts_with("127.") || host == "[::1]" {
        return Err(local());
    }
    match scheme {
        "https" => Ok(s.to_string()),
        "http" if version.is_some_and(serves_tls_listener) => Ok(format!("https://{}:50052", host)),
        "http" => Ok(s.to_string()),
        other => Err(format!("--server scheme {:?} is not http(s)", other)),
    }
}

/// tapp-server 0.8.0 added the TLS listener on :50052.
fn serves_tls_listener(version: &str) -> bool {
    let mut parts = version.trim().trim_start_matches('v').split('.');
    let major: u64 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor: u64 = parts
        .next()
        .and_then(|p| p.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|p| p.parse().ok())
        .unwrap_or(0);
    major > 0 || minor >= 8
}

/// A recorded teeUrl in the legacy plaintext form, `http://<host>:50051`, moved to that
/// same host's TLS listener. `None` for anything else: a recorded URL that is not the
/// legacy form was someone's choice, and is kept.
fn migrate_legacy_tee_url(recorded: &str) -> Option<String> {
    let rest = recorded
        .trim()
        .trim_end_matches('/')
        .strip_prefix("http://")?;
    let host = rest.strip_suffix(":50051")?;
    (!host.is_empty() && !host.contains('/')).then(|| format!("https://{}:50052", host))
}

/// The teeUrl a NEW record of this node would get, and whether the node serves the TLS
/// listener (which a legacy record may only be migrated to when it does).
///
/// A bad `--tee-url` fails here. A `--server` that cannot be derived from (this machine)
/// comes back as `Err` inside the tuple instead: it only matters if a new record is
/// actually written, and redeploying an app already on chain from the node itself, over
/// 127.0.0.1, must keep working.
async fn node_evidence_url(
    server: &str,
    explicit: Option<&str>,
) -> Result<(Result<String, String>, bool), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;
    let version = client
        .get_tapp_info(Request::new(GetTappInfoRequest {}))
        .await?
        .into_inner()
        .version;
    let url = evidence_url_for(server, explicit, Some(&version));
    if explicit.is_some() {
        url.clone()?;
    }
    Ok((url, serves_tls_listener(&version)))
}

/// What answers at a teeUrl when asked for an app's signer.
#[derive(Debug, Clone, Copy, PartialEq)]
enum AtUrl {
    /// A tapp-server naming a signer. GetAppKey creates a key for an app it has not seen
    /// (in memory, unused unless the app starts there), so any tapp-server names one.
    Signer(ethers::types::Address),
    /// Something answered, but not with a signer: an error, `success=false`, something that
    /// is not a tapp-server. Whatever it is, it is not this node.
    NotThisNode,
    /// Nothing within the timeout: closed to us, private, or down. Not evidence either way.
    NoAnswer,
}

/// Ask a teeUrl for `app_id`'s signer. Any certificate is accepted: this only asks "is that
/// this node?", and what it learns is compared against a signer already in hand.
async fn signer_reached_at(url: &str, app_id: &str) -> AtUrl {
    let ask = async {
        let channel = if url.starts_with("https://") {
            tapp_common::pinned_tls::grpc_channel(url, Vec::new())
                .await
                .map_err(|_| AtUrl::NoAnswer)?
        } else {
            tonic::transport::Endpoint::from_shared(url.to_string())
                .map_err(|_| AtUrl::NotThisNode)?
                .connect()
                .await
                .map_err(|_| AtUrl::NoAnswer)?
        };
        let resp = TappServiceClient::new(channel)
            .get_app_key(Request::new(GetAppKeyRequest {
                app_id: app_id.to_owned(),
                additional_data: vec![],
                kbs_resource_uri: String::new(),
            }))
            .await
            .map_err(|s| match s.code() {
                // The connection broke rather than anything answering.
                tonic::Code::Unavailable | tonic::Code::DeadlineExceeded => AtUrl::NoAnswer,
                _ => AtUrl::NotThisNode,
            })?
            .into_inner();
        if resp.success && resp.eth_address.len() == 20 {
            Ok(AtUrl::Signer(ethers::types::Address::from_slice(
                &resp.eth_address,
            )))
        } else {
            Err(AtUrl::NotThisNode)
        }
    };
    match tokio::time::timeout(std::time::Duration::from_secs(8), ask).await {
        Ok(Ok(at)) | Ok(Err(at)) => at,
        Err(_) => AtUrl::NoAnswer,
    }
}

/// The teeUrl for a node that REPLACES another, decided by who answers at the slot's record
/// (see `replacement_tee_url`).
async fn tee_url_for_replacement(
    kept: String,
    derived: &Result<String, String>,
    explicit: bool,
    app_id: &str,
    signer: ethers::types::Address,
) -> Result<String, String> {
    if explicit || derived.as_ref() == Ok(&kept) {
        return Ok(kept);
    }
    let at = signer_reached_at(&kept, app_id).await;
    let (url, note) = replacement_tee_url(kept, derived, at, signer);
    if let Some(note) = note {
        println!("  {}", note);
    }
    url
}

/// The decision behind `tee_url_for_replacement`, and what to tell the operator:
///
/// - this node's signer: a restart (same machine, new signer). Kept.
/// - another signer, or an answer that is not a signer at all: not this node. Keeping it
///   would point verifiers, and the KMS's admission, at the machine replaced, so the URL
///   derived from `--server` is recorded instead, and printed.
/// - no answer: unknown. The record may be private to the scan's network (a VPC address)
///   and this command run from outside it, which is the common restart case, so it is kept
///   and the operator told how to move it. Replacing a machine that cannot be reached from
///   here — a dead one, or one behind #141's allowlist on a hand-over — needs `--tee-url`.
fn replacement_tee_url(
    kept: String,
    derived: &Result<String, String>,
    at: AtUrl,
    signer: ethers::types::Address,
) -> (Result<String, String>, Option<String>) {
    let answered = match at {
        AtUrl::Signer(s) if s == signer => return (Ok(kept), None),
        AtUrl::Signer(other) => format!("answers as 0x{:x}", other),
        AtUrl::NotThisNode => "answers, but not as a tapp-server naming this node".to_string(),
        AtUrl::NoAnswer => {
            let to = match derived {
                Ok(d) => format!("--tee-url {}", d),
                Err(_) => "--tee-url".to_string(),
            };
            let note = format!(
                "⚠ teeUrl {} (the replaced node's) did not answer from here; keeping it. If \
                 this node is on another machine, rerun with {}",
                kept, to
            );
            return (Ok(kept), Some(note));
        }
    };
    match derived {
        Ok(d) => (
            Ok(d.clone()),
            Some(format!(
                "teeUrl {} (the replaced node's) {}, another machine; recording {} — \
                 --tee-url to choose another",
                kept, answered, d
            )),
        ),
        Err(e) => (
            Err(format!(
                "the replaced node's teeUrl {} {}, another machine, and {}",
                kept, answered, e
            )),
            None,
        ),
    }
}

/// What to record for a node that already has a record, when `--tee-url` was not given:
/// what is there. A DNS name, a front or a private address was chosen by someone, and a
/// run from wherever the operator happens to be must not silently move it. The legacy
/// plaintext form is the one exception, moved to the same host's :50052 when served.
fn kept_tee_url(recorded: &str, tls_listener: bool) -> String {
    if tls_listener {
        if let Some(migrated) = migrate_legacy_tee_url(recorded) {
            return migrated;
        }
    }
    recorded.to_string()
}

/// Bring the chain in line with this deployment BEFORE the app starts, so a node
/// whose volume key comes from the KMS is already on the node list when it asks.
///
/// Each node's record says what that node runs; a deployment rewrites only its
/// own (see [`plan_chain_sync`]). The signer not on the node list replaces a node
/// (a restart re-derives it), or is added with --add-node.
///
/// "Measure" = a measure_only StartApp: the server pulls images and computes the
/// hashes without starting containers.
///
/// Returns the StartApp to send next, signed before the last registry call, or `None`
/// when the chain needed nothing.
#[allow(clippy::too_many_arguments)]
async fn ensure_registered_onchain(
    server: &str,
    compose_file: &PathBuf,
    app_id: &str,
    rpc_url: String,
    contract: String,
    stake_wei: Option<u128>,
    private_key: &str,
    old_signer: Option<&str>,
    add_node: bool,
    tee_url: Option<&str>,
) -> Result<Option<Request<StartAppRequest>>, Box<dyn std::error::Error>> {
    use ethers::types::{Address, U256};
    use tapp_common::onchain::{self, OnchainParams};

    // Before anything is measured or sent: a --server that names this machine fails here.
    let explicit_tee_url = tee_url.is_some();
    let (tee_url, tls_listener) = node_evidence_url(server, tee_url).await?;
    let signer = fetch_signer_address(server, app_id).await?;
    let owner = onchain::get_app_owner(&rpc_url, &contract, app_id).await?;
    let registered = owner != Address::zero();
    if registered {
        let me = wallet_address(private_key)?;
        if owner != me {
            return Err(format!(
                "App {} is owned by 0x{:x} on-chain, but the provided key is 0x{:x}",
                app_id, owner, me
            )
            .into());
        }
    } else if stake_wei.is_none() {
        // Said now rather than after measuring, which can take minutes of image pulls.
        return Err(STAKE_NEEDED.into());
    }
    let stated_old = match old_signer {
        Some(s) => Some(
            s.parse::<Address>()
                .map_err(|e| format!("--old-signer is not an address: {}", e))?,
        ),
        None => None,
    };

    // Measure without starting: pull images, compute hashes
    println!("⏳ Measuring app before on-chain sync (pulling images)...");
    let task_id = send_start_app(server, compose_file, app_id, private_key, true).await?;
    let measured = wait_for_task(server, &task_id, 900).await?;

    // An old server ignores measure_only (unknown proto field) and returns no
    // measurements — registering empty hashes would be silently wrong.
    if measured.compose_hash.is_empty() {
        return Err(
            "Server did not return measurements: it likely predates measure_only support. \
             Upgrade tapp-server or register with the standalone register-onchain command."
                .into(),
        );
    }
    let deployed = Deployed {
        compose: onchain::hex_to_bytes(&measured.compose_hash)?,
        volumes: onchain::combine_map_hashes(&measured.volumes_hash),
        images: onchain::map_to_bytes_array(&measured.image_hash),
        tee_url,
        explicit_tee_url,
        tls_listener,
    };

    let chain = if registered {
        let (app_compose, app_volumes) =
            onchain::get_app_default_hashes(&rpc_url, &contract, app_id).await?;
        let app_images = onchain::get_app_image_hashes(&rpc_url, &contract, app_id).await?;
        let nodes = onchain::get_node_list(&rpc_url, &contract, app_id).await?;
        let mut this_node = None;
        let mut tee_urls = std::collections::HashMap::new();
        for n in &nodes {
            let (tee_url, compose, volumes) =
                onchain::get_node(&rpc_url, &contract, app_id, *n).await?;
            if *n == signer {
                this_node = Some(NodeOnChain {
                    tee_url: tee_url.clone(),
                    compose,
                    volumes,
                });
            }
            tee_urls.insert(*n, tee_url);
        }
        Some(ChainApp {
            app_compose,
            app_volumes,
            app_images,
            nodes,
            this_node,
            tee_urls,
        })
    } else {
        None
    };

    let steps = plan_chain_sync(
        chain.as_ref(),
        &deployed,
        signer,
        stated_old,
        add_node,
        app_id,
    )?;
    if steps.is_empty() {
        println!("✓ On-chain registration already matches this deployment");
        return Ok(None);
    }
    // Only registerApp and addNode take a stake; the updates do not.
    let stake_wei = match stake_wei {
        Some(wei) => wei,
        None if steps.iter().any(SyncStep::takes_stake) => return Err(STAKE_NEEDED.into()),
        None => 0,
    };

    let params = OnchainParams {
        rpc_url: rpc_url.clone(),
        contract: contract.clone(),
        private_key: private_key.to_owned(),
    };
    // The scan checks the node once the registry names it. Before the StartApp arrives the
    // node has no evidence for the app, and the scan keeps that answer for about a minute —
    // long enough for the KMS to refuse the app its volume key. So the StartApp is signed
    // before the last registry call and sent the moment that call is mined, not after another
    // round with a signer who may take minutes.
    let last_call = steps
        .iter()
        .rposition(|s| !matches!(s, SyncStep::ImagesDifferFromApp));
    let mut start = None;
    for (i, step) in steps.into_iter().enumerate() {
        if Some(i) == last_call {
            start = Some(signed_start_app(
                server,
                compose_file,
                app_id,
                private_key,
                false,
            )?);
        }
        match step {
            SyncStep::RegisterApp { tee_url } => {
                let tx = onchain::register_app(
                    &params,
                    app_id,
                    deployed.compose.clone(),
                    deployed.volumes.clone(),
                    deployed.images.clone(),
                    signer,
                    &tee_url,
                    U256::from(stake_wei),
                )
                .await?;
                println!("✓ App registered on-chain");
                println!("  Signer Address: 0x{:x}", signer);
                println!("  TEE URL: {}", tee_url);
                println!("  Tx Hash: 0x{:x}", tx);
            }
            SyncStep::UpdateAppCode { keep_volumes } => {
                let before = chain
                    .as_ref()
                    .map(|c| c.app_compose.clone())
                    .unwrap_or_default();
                let tx = onchain::update_app(
                    &params,
                    app_id,
                    deployed.compose.clone(),
                    keep_volumes,
                    deployed.images.clone(),
                )
                .await?;
                println!("✓ App code declaration updated on-chain (single-node app: it is this node's code)");
                println!(
                    "  Compose: 0x{} -> 0x{}",
                    short_hex(&before),
                    short_hex(&deployed.compose)
                );
                println!("  Tx Hash: 0x{:x}", tx);
            }
            SyncStep::ReplaceNode {
                old,
                tee_url,
                compose_override,
                volumes_override,
            } => {
                let before = chain.as_ref().and_then(|c| c.tee_urls.get(&old).cloned());
                let tee_url = tee_url_for_replacement(
                    tee_url,
                    &deployed.tee_url,
                    deployed.explicit_tee_url,
                    app_id,
                    signer,
                )
                .await?;
                let tx = onchain::update_node(
                    &params,
                    app_id,
                    old,
                    signer,
                    tee_url.clone(),
                    compose_override,
                    volumes_override,
                )
                .await?;
                println!("✓ Node signer replaced on-chain (stake and slot preserved)");
                println!("  Old Signer: 0x{:x}", old);
                println!("  New Signer: 0x{:x}", signer);
                match before {
                    Some(b) if b != tee_url => println!("  teeUrl: {} -> {}", b, tee_url),
                    _ => println!(
                        "  teeUrl: {} (kept from the node replaced; --tee-url if this one is reached elsewhere)",
                        tee_url
                    ),
                }
                println!("  Tx Hash: 0x{:x}", tx);
            }
            SyncStep::AddNode {
                tee_url,
                compose_override,
                volumes_override,
            } => {
                let tx = onchain::add_node(
                    &params,
                    app_id,
                    signer,
                    &tee_url,
                    compose_override,
                    volumes_override,
                    U256::from(stake_wei),
                )
                .await?;
                println!("✓ Node added on-chain");
                println!("  Signer Address: 0x{:x}", signer);
                println!("  TEE URL: {}", tee_url);
                println!("  Tx Hash: 0x{:x}", tx);
            }
            SyncStep::RefreshNode {
                tee_url,
                compose_override,
                volumes_override,
            } => {
                let before = chain
                    .as_ref()
                    .and_then(|c| c.this_node.as_ref())
                    .map(|n| n.tee_url.clone());
                let tx = onchain::update_node(
                    &params,
                    app_id,
                    signer,
                    signer,
                    tee_url.clone(),
                    compose_override,
                    volumes_override,
                )
                .await?;
                println!("✓ This node's on-chain record updated to what it now runs");
                if let Some(before) = before.filter(|b| *b != tee_url) {
                    println!("  teeUrl: {} -> {}", before, tee_url);
                }
                println!("  Tx Hash: 0x{:x}", tx);
            }
            SyncStep::ImagesDifferFromApp => {
                println!(
                    "⚠️  This deployment's images differ from the app's on-chain image list. The \
                     registry keeps images per app, not per node, so they were not recorded \
                     here; once every node runs them, run update-onchain. (Pinning images by \
                     digest in the compose file makes each node's compose hash cover them.)"
                );
            }
        }
    }
    Ok(start)
}

/// What this deployment measured, in the registry's encoding, and where its evidence is.
struct Deployed {
    compose: Vec<u8>,
    volumes: Vec<u8>,
    images: Vec<Vec<u8>>,
    /// `--tee-url`, or derived from `--server` — what a NEW record gets. `Err` when it
    /// cannot be derived (a --server on this machine), which only fails a new record.
    tee_url: Result<String, String>,
    /// `--tee-url` was given: it then replaces whatever is recorded.
    explicit_tee_url: bool,
    /// The node serves the :50052 TLS listener, so a legacy record may move there.
    tls_listener: bool,
}

impl Deployed {
    /// The teeUrl for a slot that already has `recorded`.
    fn tee_url_over(&self, recorded: &str) -> String {
        match &self.tee_url {
            Ok(u) if self.explicit_tee_url => u.clone(),
            _ => kept_tee_url(recorded, self.tls_listener),
        }
    }
}

/// A node's record as getNode returns it: EFFECTIVE values (override or app default).
struct NodeOnChain {
    tee_url: String,
    compose: Vec<u8>,
    volumes: Vec<u8>,
}

/// The parts of a registered app the sync decides on.
struct ChainApp {
    app_compose: Vec<u8>,
    app_volumes: Vec<u8>,
    app_images: Vec<Vec<u8>>,
    nodes: Vec<ethers::types::Address>,
    /// Present when this node's signer is already on the node list.
    this_node: Option<NodeOnChain>,
    /// Every current node's recorded teeUrl — a replacement keeps the one it replaces.
    tee_urls: std::collections::HashMap<ethers::types::Address, String>,
}

#[derive(Debug, PartialEq)]
enum SyncStep {
    RegisterApp {
        tee_url: String,
    },
    /// The app's declaration becomes this deployment's code (single-node apps
    /// only); the app-level mount-file default is passed back unchanged.
    UpdateAppCode {
        keep_volumes: Vec<u8>,
    },
    ReplaceNode {
        old: ethers::types::Address,
        tee_url: String,
        compose_override: Vec<u8>,
        volumes_override: Vec<u8>,
    },
    AddNode {
        tee_url: String,
        compose_override: Vec<u8>,
        volumes_override: Vec<u8>,
    },
    /// Same signer, record rewritten to what this node now runs.
    RefreshNode {
        tee_url: String,
        compose_override: Vec<u8>,
        volumes_override: Vec<u8>,
    },
    /// Images differ from the app's list in a multi-node app. The registry keeps
    /// images per app only, so this node's cannot be recorded without changing
    /// every other node's declaration — reported, not written.
    ImagesDifferFromApp,
}

impl SyncStep {
    /// registerApp and addNode send a stake; the update calls do not.
    fn takes_stake(&self) -> bool {
        matches!(
            self,
            SyncStep::RegisterApp { .. } | SyncStep::AddNode { .. }
        )
    }
}

const STAKE_NEEDED: &str = "--stake-wei is required: this run registers the app or adds a \
                            node, and both take a stake (>= minStakeAmount)";

/// Decide what the chain needs, from what it says and what was deployed. Pure, so
/// every case is testable without a node or a chain.
///
/// Each node's record says what THAT node runs: a deployment rewrites its own
/// compose and mount files (as an override when they differ from the app
/// default) and never touches another node's. That keeps every node checkable
/// against its own record, including mid-way through a rolling upgrade. The
/// app-level declaration is the default for new nodes; it follows the
/// deployment only when the app has a single node, where the two are the same
/// thing — anywhere else it moves by an explicit update-onchain.
fn plan_chain_sync(
    chain: Option<&ChainApp>,
    deployed: &Deployed,
    signer: ethers::types::Address,
    stated_old: Option<ethers::types::Address>,
    add_node: bool,
    app_id: &str,
) -> Result<Vec<SyncStep>, String> {
    let Some(chain) = chain else {
        return Ok(vec![SyncStep::RegisterApp {
            tee_url: deployed.tee_url.clone()?,
        }]);
    };

    enum Target<'a> {
        Existing(&'a NodeOnChain),
        Replace(ethers::types::Address),
        Add,
    }
    let target = match &chain.this_node {
        Some(node) => Target::Existing(node),
        None if add_node => Target::Add,
        None => match pick_replaced_node(&chain.nodes, signer, app_id, stated_old) {
            Ok(Some(old)) => Target::Replace(old),
            Ok(None) => Target::Add,
            // "You told me which, and it was not one" is the operator's instruction
            // failing; carrying on would create a node they were trying not to.
            Err(e) if stated_old.is_some() => return Err(e),
            Err(e) => {
                println!("ℹ️  {}", e);
                println!("   Adding this node instead; pass --old-signer to replace one instead.");
                Target::Add
            }
        },
    };
    // Whether the app has exactly one node once this deployment is recorded.
    let single = match target {
        Target::Existing(_) | Target::Replace(_) => chain.nodes.len() == 1,
        Target::Add => false,
    };

    // Image order on chain follows service names, but compare as sets so an app
    // registered by other tooling is not "changed" just for being sorted differently.
    let sorted = |v: &[Vec<u8>]| {
        let mut v = v.to_vec();
        v.sort();
        v
    };
    let images_differ = sorted(&deployed.images) != sorted(&chain.app_images);
    let code_differs = deployed.compose != chain.app_compose || images_differ;

    let mut steps = Vec::new();
    let mut app_compose = chain.app_compose.clone();
    let app_moves = single && code_differs;
    if app_moves {
        steps.push(SyncStep::UpdateAppCode {
            keep_volumes: chain.app_volumes.clone(),
        });
        app_compose = deployed.compose.clone();
    }

    let override_of = |deployed: &[u8], default: &[u8]| {
        if deployed == default {
            Vec::new()
        } else {
            deployed.to_vec()
        }
    };
    let compose_override = override_of(&deployed.compose, &app_compose);
    let volumes_override = override_of(&deployed.volumes, &chain.app_volumes);

    match target {
        Target::Existing(node) => {
            // getNode returns EFFECTIVE values: a compose that differs from the
            // current default is the node's own override, which an app update does
            // not move; otherwise the node follows the (possibly updated) default.
            let has_compose_override = node.compose != chain.app_compose;
            let compose_after = if has_compose_override {
                node.compose.clone()
            } else {
                app_compose.clone()
            };
            // When the app declaration moves, the node's record is always rewritten
            // too. getNode cannot show a raw override that happens to equal the
            // current default (after update-onchain moved the default onto it, say),
            // yet that override would keep pinning the node to the old code once
            // the default moves on. One extra transaction, only on upgrades.
            // The teeUrl is part of the record too — the scan fetches evidence from it —
            // but only an explicit --tee-url or the legacy-form migration moves it.
            let tee_url = deployed.tee_url_over(&node.tee_url);
            if app_moves
                || compose_after != deployed.compose
                || node.volumes != deployed.volumes
                || node.tee_url != tee_url
            {
                steps.push(SyncStep::RefreshNode {
                    tee_url,
                    compose_override,
                    volumes_override,
                });
            }
        }
        Target::Replace(old) => {
            let tee_url = match chain.tee_urls.get(&old) {
                Some(recorded) => deployed.tee_url_over(recorded),
                None => deployed.tee_url.clone()?,
            };
            steps.push(SyncStep::ReplaceNode {
                old,
                tee_url,
                compose_override,
                volumes_override,
            })
        }
        Target::Add => steps.push(SyncStep::AddNode {
            tee_url: deployed.tee_url.clone()?,
            compose_override,
            volumes_override,
        }),
    }

    if !single && images_differ {
        steps.push(SyncStep::ImagesDifferFromApp);
    }
    Ok(steps)
}

fn short_hex(b: &[u8]) -> String {
    let h = hex::encode(b);
    if h.len() > 16 {
        format!("{}…", &h[..16])
    } else {
        h
    }
}

async fn stop_app(
    server: &str,
    app_id: String,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let mut request = Request::new(StopAppRequest {
        app_id: app_id.clone(),
    });

    add_signature_metadata(
        &mut request,
        &private_key,
        "StopApp",
        &about(server, &format!("app {app_id}")),
    )?;

    let response = client.stop_app(request).await?;
    let result = response.into_inner();

    if result.success {
        println!("✓ Application stopped successfully");
        println!("  App ID: {}", app_id);
        println!("  Message: {}", result.message);
    } else {
        eprintln!("✗ Failed to stop application");
        eprintln!("  Message: {}", result.message);
        std::process::exit(1);
    }

    Ok(())
}

/// Convert TaskStatus enum to human-readable string
fn task_status_to_string(status: i32) -> String {
    match status {
        0 => "Pending".to_string(),
        1 => "Running".to_string(),
        2 => "Completed".to_string(),
        3 => "Failed".to_string(),
        _ => format!("Unknown ({})", status),
    }
}

/// Format Unix timestamp to human-readable datetime
fn format_timestamp(timestamp: i64) -> String {
    use chrono::{DateTime, Utc};
    let dt = DateTime::<Utc>::from_timestamp(timestamp, 0).unwrap_or_else(|| Utc::now());
    dt.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

async fn get_task_status(server: &str, task_id: String) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let request = Request::new(GetTaskStatusRequest {
        task_id: task_id.clone(),
    });

    let response = client.get_task_status(request).await?;
    let result = response.into_inner();

    if !result.success {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    let status_str = task_status_to_string(result.status);
    let status_icon = match result.status {
        0 => "⏳", // Pending
        1 => "🔄", // Running
        2 => "✓",  // Completed
        3 => "✗",  // Failed
        _ => "?",
    };

    println!("Task Status");
    println!("  Task ID: {}", task_id);
    println!("  Status: {} {}", status_icon, status_str);
    println!("  Created: {}", format_timestamp(result.created_at));
    println!("  Updated: {}", format_timestamp(result.updated_at));

    if let Some(task_result) = result.result {
        if !task_result.app_id.is_empty() {
            println!("  App ID: {}", task_result.app_id);
            println!("  Deployer: {}", task_result.deployer);
        }
        if !task_result.error.is_empty() {
            println!("  Error: {}", task_result.error);
        }
    }

    Ok(())
}

async fn get_app_info(server: &str, app_id: String) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let request = Request::new(GetAppInfoRequest {
        app_id: app_id.clone(),
    });

    let response = client.get_app_info(request).await?;
    let result = response.into_inner();

    if !result.success {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    println!("Application Information");
    println!("  App ID: {}", result.app_id);
    println!("  Owner: {}", result.owner);
    println!("  Compose Hash: {}", result.compose_hash);
    println!("  Volumes Hash: {:?}", result.volumes_hash);
    println!("  Image Hash: {:?}", result.image_hash);

    Ok(())
}

/// Render the boot-chain result line from the AS `executables` claim.
/// Returns None when no policy was selected (`show=false`) — the AS default policy's
/// executables claim is not our boot-chain check, so we don't show it. The caller adds
/// section-appropriate indentation.
/// What the quote vouches for about the app's TLS key.
///
/// Printed as something to compare rather than as a pass/fail, because this command never
/// touches the app's service port — it cannot know which key is actually being served. The
/// comparison is the reader's to make, and it is one command: connect, take the public key
/// out of the certificate, hash it.
///
/// An empty value means the app has no TLS key yet, which is not a failure — most apps
/// have never asked for one.
/// Which KMS cluster the node draws key material from, and which verifier it believes
/// about that cluster's identity.
///
/// Reported, never judged: choosing a verifier is the operator's call. What the reader is
/// owed is that the choice is visible and that its history is not hidden — so a node that
/// has been re-pointed says so, and a node with no verifier says *that* rather than
/// staying silent, because "cannot check KMS node identity" reads far too much like
/// "checked and fine" when it is simply absent from the output.
///
/// Nothing printed at all means the event log has no config event, which is a third state
/// again: a pre-0.4 image, or a node that was never claimed.
/// The trust-anchor findings printed as warnings: a restart that could not carry the claimed
/// config over, or could not read it, or took over different anchors earlier this boot.
fn anchors_warn(anchors: Option<&tapp_common::verify::TrustAnchors>) -> bool {
    anchors.is_some_and(|a| a.config_unreadable || a.not_carried_over || a.ever_resumed_differently)
}

fn print_trust_anchors(
    anchors: Option<&tapp_common::verify::TrustAnchors>,
    indent: &str,
    label_width: usize,
) {
    let Some(a) = anchors else { return };
    let pad = " ".repeat(label_width + 2);

    if a.scan_url.is_empty() {
        println!(
            "{}{:<w$}: none — KMS node identity is not checked on this node",
            indent,
            "verifier",
            w = label_width
        );
    } else {
        println!(
            "{}{:<w$}: {}",
            indent,
            "verifier",
            a.scan_url,
            w = label_width
        );
        println!("{}{}pinned {}", indent, pad, a.scan_public_key);
    }
    // The cluster this node draws key material from. Parsed all along and never shown,
    // which left an operator able to read back WHICH VERIFIER a node trusts but not which
    // KMS it takes keys from — and a wrong cluster there is silent: keys still arrive,
    // just from somewhere else.
    if a.kbs_node_urls.is_empty() {
        println!("{}{:<w$}: none configured", indent, "kms", w = label_width);
    } else {
        println!(
            "{}{:<w$}: {}",
            indent,
            "kms",
            a.kbs_node_urls[0],
            w = label_width
        );
        for u in &a.kbs_node_urls[1..] {
            println!("{}{}{}", indent, pad, u);
        }
        // Plaintext here means the node cannot check which KMS answered, whatever pin it
        // holds — there is no handshake to bind one to. Worth saying where it is read.
        if a.kbs_node_urls
            .iter()
            .any(|u| u.trim().to_ascii_lowercase().starts_with("http://"))
        {
            println!(
                "{}{}⚠️  plaintext — KMS node identity cannot be checked on those",
                indent, pad
            );
        }
    }
    if a.resumed_differently {
        println!(
            "{}{}✗ a restarted tapp-server took over DIFFERENT anchors than the claim or last \
             update set — its state file was changed in between",
            indent, pad
        );
    } else if a.ever_resumed_differently {
        println!(
            "{}{}⚠️  earlier this boot a restart took over different anchors than were set; \
             update-trust-anchors has re-set them since",
            indent, pad
        );
    }
    if a.config_unreadable {
        println!(
            "{}{}⚠️  a restart found the claimed config but could not read it (damaged, or not \
             written by tapp-server): these are config.toml's values",
            indent, pad
        );
    }
    if a.not_carried_over {
        println!(
            "{}{}⚠️  a restart found no claimed config to take over (e.g. the tapp-server before \
             it kept only the owner): these are config.toml's values",
            indent, pad
        );
    }
    if a.revisions > 0 {
        println!(
            "{}{}revised {} time{} since the claim — every change is in the event log above",
            indent,
            pad,
            a.revisions,
            if a.revisions == 1 { "" } else { "s" }
        );
    }
}

/// Whether the evidence names the connection it was fetched over. Silent where nothing was
/// checked (plaintext); a node that predates the binding is said so but not held against it.
fn print_connection_binding(
    c: tapp_common::verify::ConnectionBinding,
    indent: &str,
    label_width: usize,
) {
    use tapp_common::verify::ConnectionBinding;
    let line = match (c, c.problem()) {
        (ConnectionBinding::NotChecked, _) => return,
        (_, None) => "✓ the evidence names this TLS 1.3 connection".to_string(),
        // Older servers, or a node whose boot chain could not be checked: not a failure, but
        // nothing more than the TLS key ties the TEE to the endpoint.
        (ConnectionBinding::Absent | ConnectionBinding::NodeUnchecked, Some(why)) => {
            format!("- {why}")
        }
        (_, Some(why)) => format!("✗ {why}"),
    };
    println!("{}{:<w$}: {}", indent, "connection", line, w = label_width);
}

fn print_tls_binding(tls_public_key: &str, indent: &str, label_width: usize) {
    if tls_public_key.is_empty() {
        return;
    }
    // The two modes indent differently and label differently, so the width comes from
    // the caller rather than being guessed — getting it wrong leaves one line visibly
    // out of step with every other line around it.
    let pad = " ".repeat(label_width + 2);
    println!(
        "{}{:<w$}: {}  (sha256 of the public key, attested)",
        indent,
        "tls key",
        tls_public_key,
        w = label_width
    );
    println!("{}{}compare against the endpoint with:", indent, pad);
    println!(
        "{}{}openssl s_client -connect HOST:PORT </dev/null 2>/dev/null \\",
        indent, pad
    );
    println!(
        "{}{}  | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der \\",
        indent, pad
    );
    println!("{}{}  | openssl dgst -sha256", indent, pad);
}

/// What `material` is called in output: the empty one is the app's base key.
fn material_label(material: &str) -> String {
    if material.is_empty() {
        "\"\" (the app's base key)".to_string()
    } else {
        material.to_string()
    }
}

/// The KMS keys a node lists for the app, one line each: the address an app signing with
/// the key signs as, and the material it took the key under. Shown only when the node's
/// evidence can be believed about them; otherwise one line says why not.
///
/// `logged_only` counts keys the event log names that runtime_data does not list,
/// `unchecked` the keys taken while the node did not check the KMS against attestation, and
/// `unrecorded` listed keys no event of the app names. Returns (warned, failed): a warning
/// for unchecked keys, a failure for unrecorded ones.
/// Show typed metadata without promoting unverified keys to an authenticated identity.
fn print_typed_identity(
    identity: &tapp_common::identity_verify::IdentityVerification,
    unattested: Option<&str>,
    indent: &str,
    width: usize,
) -> (bool, bool) {
    if !identity.present {
        return (false, false);
    }
    if let Some(error) = &identity.error {
        println!(
            "{}{:<width$}: ✗ invalid typed identity metadata: {}",
            indent, "identities", error
        );
        return (false, true);
    }
    match unattested {
        Some(reason) => println!(
            "{}{:<width$}: ? metadata is NOT authenticated: {}",
            indent, "identities", reason
        ),
        None => println!(
            "{}{:<width$}: ✓ authenticated by this node's verified evidence",
            indent, "identities"
        ),
    }
    for key in &identity.identities {
        println!(
            "{}  role={} algorithm={} source={} derivation={}",
            indent, key.role, key.algorithm, key.key_source, key.derivation
        );
        println!(
            "{}    public_key={} encoding={}",
            indent, key.public_key, key.public_key_encoding
        );
        if let Some(reference) = &key.key_ref {
            println!(
                "{}    key_ref: material={} scheme={} C={}",
                indent, reference.material, reference.scheme, reference.commitment
            );
        }
    }
    for c in &identity.key_commitments {
        println!(
            "{}  commitment: material={} scheme={} C={}",
            indent, c.material, c.scheme, c.commitment
        );
    }
    if identity.unchecked > 0 {
        println!(
            "{}  ⚠️ {} commitment(s) lack a measured acquisition from an attested KMS connection",
            indent, identity.unchecked
        );
    }
    (identity.unchecked > 0 || unattested.is_some(), false)
}

/// Only callers whose node-level acceptance gate passed are compared. Local keys
/// legitimately differ between nodes; shared KMS purposes must agree.
fn typed_identity_conflicts<'a>(
    accepted: impl IntoIterator<Item = &'a tapp_common::identity_verify::IdentityVerification>,
) -> Vec<String> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut commitments: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
    let mut roles: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for metadata in accepted {
        if !metadata.present || metadata.error.is_some() {
            continue;
        }
        for c in &metadata.key_commitments {
            commitments
                .entry((&c.material, &c.scheme))
                .or_default()
                .insert(&c.commitment);
        }
        for id in &metadata.identities {
            if id.key_source == "kms" {
                roles
                    .entry(&id.role)
                    .or_default()
                    .insert(serde_json::to_string(id).unwrap_or_default());
            }
        }
    }
    let mut conflicts = Vec::new();
    for ((material, scheme), values) in commitments {
        if values.len() > 1 {
            conflicts.push(format!(
                "material={material} scheme={scheme}: {} commitments disagree",
                values.len()
            ));
        }
    }
    for (role, values) in roles {
        if values.len() > 1 {
            conflicts.push(format!(
                "KMS role={role}: {} typed identities disagree",
                values.len()
            ));
        }
    }
    conflicts
}

fn print_typed_identity_conflicts(conflicts: &[String]) {
    for conflict in conflicts {
        println!("  identities : ✗ {conflict}");
    }
}

fn print_kms_keys(
    keys: &[tapp_common::report_data::KmsKey],
    logged_only: usize,
    unattested: Option<&str>,
    unchecked: usize,
    unrecorded: usize,
    indent: &str,
    label_width: usize,
) -> (bool, bool) {
    // An app that takes a key per user or per agent can hold thousands. All of them are in
    // the evidence, and get-evidence prints runtime_data whole.
    const SHOWN: usize = 20;
    let total = keys.len() + logged_only;
    if total == 0 {
        return (false, false);
    }
    let pad = " ".repeat(label_width + 2);
    if let Some(why) = unattested {
        println!(
            "{}{:<w$}: {} not shown — {}",
            indent,
            "kms keys",
            total,
            why,
            w = label_width
        );
        return (false, false);
    }
    for k in keys.iter().take(SHOWN) {
        println!(
            "{}{:<w$}: {}  material {}",
            indent,
            "kms key",
            k.address,
            material_label(&k.material),
            w = label_width
        );
    }
    if keys.len() > SHOWN {
        println!(
            "{}{}… and {} more; get-evidence prints them all",
            indent,
            pad,
            keys.len() - SHOWN
        );
    }
    if logged_only > 0 {
        println!(
            "{}{}+ {} more taken this boot that only the event log names",
            indent, pad, logged_only
        );
    }
    // tapp-server lists a key only once its event is written, and runtime_data names no app:
    // a listed key no event of this app names is another app's.
    let failed = unrecorded > 0;
    if failed {
        println!(
            "{}{}✗ {} of these named by no get_secret_resource event of this app: another \
             app's keys",
            indent, pad, unrecorded
        );
    }
    // A key is only what the KMS that answered gave it. Each event records whether the
    // connection to that KMS was checked against attestation; which cluster it was is the
    // owner's setting either way.
    if unchecked > 0 {
        println!(
            "{}{}⚠️ {} of these taken while this node did not check the KMS against attestation \
             (no verifier, or a KMS node reached over plain http): they could have been \
             substituted",
            indent, pad, unchecked
        );
        (true, failed)
    } else {
        println!(
            "{}{}taken over connections checked against attestation; which KMS cluster that \
             was is the owner's setting (see the event log, and verifier and kms)",
            indent, pad
        );
        (false, failed)
    }
}

/// The materials with more than one key attested, capped: an app with a key per user, one
/// of whose nodes uses another cluster, disagrees on all of them.
fn print_kms_key_conflicts(conflicts: &[tapp_common::verify::KmsKeyConflict]) {
    const MATERIALS_SHOWN: usize = 10;
    const ADDRESSES_SHOWN: usize = 5;
    for c in conflicts.iter().take(MATERIALS_SHOWN) {
        println!(
            "\n  ✗ kms keys : more than one key is attested for material {}",
            material_label(&c.material)
        );
        for (address, signers) in c.addresses.iter().take(ADDRESSES_SHOWN) {
            println!(
                "               {}  on node{} {}",
                address,
                if signers.len() == 1 { "" } else { "s" },
                signers.join(", ")
            );
        }
        if c.addresses.len() > ADDRESSES_SHOWN {
            println!(
                "               … and {} more addresses",
                c.addresses.len() - ADDRESSES_SHOWN
            );
        }
    }
    if conflicts.len() > MATERIALS_SHOWN {
        println!(
            "\n  ✗ kms keys : … and {} more materials",
            conflicts.len() - MATERIALS_SHOWN
        );
    }
    if !conflicts.is_empty() {
        println!(
            "               The KMS derives one key per app and material: a node holding another \
             got it from somewhere else, such as another KMS cluster or a substituted answer."
        );
    }
}

fn boot_chain_line(executables: Option<i64>, show: bool) -> Option<String> {
    use tapp_common::verify::EXECUTABLES_MATCHED;
    if !show {
        return None;
    }
    Some(match executables {
        Some(n) if n == EXECUTABLES_MATCHED => {
            format!(
                "boot-chain : ✓ (executables={}, matches policy reference)",
                n
            )
        }
        Some(n) => format!("boot-chain : ✗ (executables={}, no policy match)", n),
        None => "boot-chain : ? (policy set no executables claim)".to_string(),
    })
}

/// Print boot-chain component digests as reference-value JSON (same shape as
/// verifier/reference-values/.../<env>.json) so the output can be diffed/copied.
fn print_boot_measurements(measurements: &[(String, String)], indent: &str) {
    let mut grouped: serde_json::Map<String, serde_json::Value> = Default::default();
    for (component, hash) in measurements {
        let key = format!("measurement.{}.SHA-384", component);
        let arr = grouped.entry(key).or_insert_with(|| serde_json::json!([]));
        if let Some(a) = arr.as_array_mut() {
            let v = serde_json::json!(hash);
            if !a.contains(&v) {
                a.push(v);
            }
        }
    }
    println!("{}boot-chain (no policy — reference-value format):", indent);
    let json =
        serde_json::to_string_pretty(&serde_json::Value::Object(grouped)).unwrap_or_default();
    for line in json.lines() {
        println!("{}  {}", indent, line);
    }
}

async fn verify_app_cmd(
    server: &str,
    app_id: &str,
    rpc_url: Option<String>,
    contract: Option<String>,
    as_endpoint: &str,
    as_pubkey: Option<&str>,
    policy_ids: &[String],
    relay: Option<&str>,
    reference_values: Option<&str>,
    endpoint: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    use tapp_common::refvalues;
    // With --policy-ids the AS also judges the boot chain, against whatever is registered
    // on it; that verdict is shown beside the one reached here from the published values.
    let show_policy = !policy_ids.is_empty();

    // The token is read, not signature-checked: the pinned channel is the only thing that
    // makes "the AS said so" true. Unpinned, every verdict below could come from whoever
    // sits on the path. For the default AS, which nobody chose, that is said up front and the
    // result is capped at ⚠️; an AS the caller named is their choice, and they are reminded
    // what it trusts.
    use tapp_common::verify::AsTrust;
    let as_trust = AsTrust::of(as_endpoint, as_pubkey);
    let as_trusted = as_trust.shown();
    match as_trust {
        AsTrust::Authenticated => {}
        AsTrust::Chosen => println!("{}\n", chosen_as_reminder(as_endpoint)),
        AsTrust::Unauthenticated => println!(
            "⚠️  The AS at {} is NOT authenticated (no --as-pubkey / TAPP_AS_PUBKEY): anyone on \
             the path could forge the quote and boot-chain verdicts below. The current pin for \
             the default AS is in docs/TAPPSCAN.md; an AS you name with --as-endpoint, your own \
             perhaps, is taken without one.\n",
            as_endpoint
        ),
    }

    let loaded = match reference_values {
        Some(dir) => refvalues::from_dir(std::path::Path::new(dir)),
        None => {
            refvalues::from_github(
                refvalues::DEFAULT_REPO,
                refvalues::DEFAULT_REF,
                refvalues::DEFAULT_PATH,
            )
            .await
        }
    };
    let refs = match &loaded {
        Ok(l) => {
            println!(
                "Reference values: {} — {} published image(s)\n",
                l.source,
                l.sets.len()
            );
            Some(l.sets.as_slice())
        }
        Err(e) => {
            println!(
                "Reference values: unavailable ({}) — the boot chain is NOT checked\n",
                e
            );
            None
        }
    };

    if let Some(endpoint) = endpoint {
        let (Some(rpc_url), Some(contract)) = (rpc_url.as_deref(), contract.as_deref()) else {
            return Err(
                "--endpoint reconciles what answers with the app's on-chain \
                        registration: give --rpc-url and --contract"
                    .into(),
            );
        };
        let check = tapp_common::verify::AsCheck {
            endpoint: as_endpoint,
            pubkey: as_pubkey,
            policy_ids,
            refs,
        };
        let (n, _bound) = tapp_common::verify::verify_app_endpoint(
            endpoint,
            peer_to_accept(),
            rpc_url,
            contract,
            app_id,
            check,
        )
        .await?;
        let mainnet = tapp_common::onchain::chain_id(rpc_url).await?
            == tapp_common::onchain::MAINNET_CHAIN_ID;
        println!(
            "Verifying app: {}  through its endpoint {}",
            app_id, endpoint
        );
        let printed = print_node_verdict(&n, show_policy, mainnet);
        let conflicts = n.kms_key_conflicts();
        print_kms_key_conflicts(&conflicts);
        let identity_conflicts = typed_identity_conflicts(
            std::iter::once(&n.identity).filter(|_| n.identity_attested()),
        );
        print_typed_identity_conflicts(&identity_conflicts);
        let unattested = n.connection_unattested();
        let platform = n.platform();
        println!(
            "\nResult: connection {} ; boot chain {} ; platform {}{}{}",
            match unattested {
                None => "ATTESTED ✅".to_string(),
                Some(why) => format!("NOT attested ❌ ({why})"),
            },
            boot_chain_summary([&n.boot_chain], mainnet),
            platform_word(&platform),
            if printed.kms_unchecked {
                " ; kms keys from an unchecked KMS ⚠️"
            } else {
                ""
            },
            if as_trusted {
                ""
            } else {
                " ; AS unauthenticated ⚠️"
            }
        );
        // connection_unattested covers the binding, the registry, the platform and the
        // image; what printing failed covers the rest (keys, typed identities, owner).
        let failed = !printed.ok
            || unattested.is_some()
            || !conflicts.is_empty()
            || !identity_conflicts.is_empty();
        let warned = printed.identity_warned
            || printed.warned
            || !as_trusted
            || printed.kms_unchecked
            || boot_chain_warns(&n.boot_chain)
            || matches!(platform, tapp_common::verify::Platform::Warn(_));
        std::process::exit(exit_status(failed, warned));
    }

    // Direct mode: no --contract → verify the single --server node without chain reconciliation.
    if contract.is_none() {
        let d = tapp_common::verify::verify_node_direct(
            server,
            peer_to_accept(),
            app_id,
            as_endpoint,
            as_pubkey,
            policy_ids,
            refs,
        )
        .await?;
        println!(
            "Verifying app: {}  (direct mode — no on-chain reconciliation)",
            app_id
        );
        println!("  server      : {}", d.server);
        println!("  signer      : {}  (attested in report_data)", d.signer);
        print_tls_binding(&d.tls_public_key, "  ", 12);
        print_connection_binding(d.connection, "  ", 12);
        let (identity_warned, identity_failed) =
            print_typed_identity(&d.identity, d.identity_unattested(), "  ", 12);
        let identity_conflicts = typed_identity_conflicts(
            std::iter::once(&d.identity).filter(|_| d.identity_attested()),
        );
        print_typed_identity_conflicts(&identity_conflicts);
        let (kms_unchecked, kms_unrecorded) = print_kms_keys(
            &d.kms_keys,
            d.kms_keys_logged_only.len(),
            d.kms_keys_unattested(),
            d.kms_keys_unchecked,
            d.kms_keys_unrecorded,
            "  ",
            12,
        );
        let kms_freshness_failed = d.fresh != Some(true)
            && (!d.kms_keys.is_empty() || !d.kms_keys_logged_only.is_empty());
        if kms_freshness_failed {
            println!("  kms keys    : ✗ the quote does not prove this request's challenge");
        }
        print_as_line(&d.tcb_status, d.advisories, d.replay_ok, "  ", 12);
        print_platform(&d.platform(), "  ", 12);
        if show_policy {
            println!("  AS policy   : ear.status={}", d.ear_status);
            if let Some(l) = boot_chain_line(d.boot_executables, true) {
                println!("  {}", l);
            }
        }
        print_boot_chain(&d.boot_chain, &d.boot_measurements, false, "  ", 12);
        if let Some(why) = &d.owner_conflict {
            println!("  owner       : ✗ {why}");
        } else if let Some(owner) = &d.claimed_owner {
            println!(
                "  owner       : {}  (from claim_config event; no chain comparison in direct mode)",
                owner
            );
        }
        print_trust_anchors(d.trust_anchors.as_ref(), "  ", 12);
        if d.app_resumed_differently {
            println!(
                "  resumed     : ✗ a restarted tapp-server took over state for this app that is \
                 not what this boot last measured for it — its state file was written by \
                 something else"
            );
        }
        if !d.compose_hash.is_empty() {
            println!("  compose     : {}", d.compose_hash);
        }
        if !d.images.is_empty() {
            println!("  images      : {:?}", d.images);
        }
        if !d.note.is_empty() {
            println!("  note        : {}", d.note);
        }
        // A quote made for some other request proves nothing about this one, in this mode as
        // in chain mode.
        if d.fresh == Some(false) {
            println!("  fresh       : ✗ the quote echoes a different challenge — not produced for this request");
        }
        let conflicts = d.kms_key_conflicts();
        print_kms_key_conflicts(&conflicts);
        let platform = d.platform();
        println!(
            "\nBoot chain {} ; platform {}{}{}{}{}",
            boot_chain_summary([&d.boot_chain], false),
            platform_word(&platform),
            if conflicts.is_empty() {
                ""
            } else {
                " ; kms keys disagree ❌"
            },
            if kms_unchecked {
                " ; kms keys from an unchecked KMS ⚠️"
            } else {
                ""
            },
            if as_trusted {
                ""
            } else {
                " ; AS unauthenticated ⚠️"
            },
            if identity_conflicts.is_empty() {
                ""
            } else {
                " ; typed identities disagree ❌"
            }
        );
        println!("(direct mode shows what the node attests; register on-chain + use --contract to reconcile)");
        let failed = identity_failed
            || !identity_conflicts.is_empty()
            || !d.replay_ok
            || d.fresh == Some(false)
            || matches!(
                d.connection,
                tapp_common::verify::ConnectionBinding::Mismatch
                    | tapp_common::verify::ConnectionBinding::OtherApp
                    | tapp_common::verify::ConnectionBinding::OtherKey
                    | tapp_common::verify::ConnectionBinding::NodeUnattested
            )
            || !conflicts.is_empty()
            || d.owner_conflict.is_some()
            || d.app_resumed_differently
            || d.trust_anchors
                .as_ref()
                .is_some_and(|a| a.resumed_differently)
            || kms_unrecorded
            || kms_freshness_failed
            || matches!(d.boot_chain, refvalues::BootChain::Unknown { .. })
            || matches!(platform, tapp_common::verify::Platform::Fail(_));
        // Unknown, not contradicted, so a warning: a node that names this connection but whose
        // boot chain could not be checked; and evidence naming no connection over TLS — a
        // server before 0.12.0, or a newer one's evidence fetched on its plain port and passed
        // on by whatever answered here, which nothing can tell apart.
        let warned = identity_warned
            || !as_trusted
            || kms_unchecked
            || anchors_warn(d.trust_anchors.as_ref())
            || matches!(
                d.connection,
                tapp_common::verify::ConnectionBinding::NodeUnchecked
                    | tapp_common::verify::ConnectionBinding::Absent
            )
            || boot_chain_warns(&d.boot_chain)
            || matches!(platform, tapp_common::verify::Platform::Warn(_));
        std::process::exit(exit_status(failed, warned));
    }

    // Chain mode.
    let rpc_url =
        rpc_url.ok_or("chain mode requires --rpc-url (or omit --contract for direct mode)")?;
    let contract = contract.unwrap();
    let verdict = tapp_common::verify::verify_app(
        &rpc_url,
        &contract,
        app_id,
        as_endpoint,
        as_pubkey,
        policy_ids,
        relay,
        refs,
    )
    .await?;
    // On mainnet a dev image fails, as it does in the scan's verdict and so at the KMS.
    let mainnet =
        tapp_common::onchain::chain_id(&rpc_url).await? == tapp_common::onchain::MAINNET_CHAIN_ID;

    println!(
        "Verifying app: {}  ({} node(s))",
        verdict.app_id,
        verdict.nodes.len()
    );
    let mut all_ok = true;
    let mut kms_unchecked = false;
    let mut identity_warned = false;
    let mut node_warned = false;
    for n in &verdict.nodes {
        let printed = print_node_verdict(n, show_policy, mainnet);
        all_ok &= printed.ok;
        kms_unchecked |= printed.kms_unchecked;
        identity_warned |= printed.identity_warned;
        node_warned |= printed.warned;
    }
    // One key per app and material is the KMS's whole promise, so a material with two keys
    // fails the app, whichever node holds the odd one.
    let conflicts = verdict.kms_key_conflicts();
    print_kms_key_conflicts(&conflicts);
    let identity_conflicts = typed_identity_conflicts(
        verdict
            .nodes
            .iter()
            .filter(|n| n.identity_attested())
            .map(|n| &n.identity),
    );
    print_typed_identity_conflicts(&identity_conflicts);
    all_ok &= identity_conflicts.is_empty();
    let reached: Vec<_> = verdict.nodes.iter().filter(|n| n.reachable).collect();
    let chains: Vec<_> = reached.iter().map(|n| &n.boot_chain).collect();
    let platforms: Vec<_> = reached.iter().map(|n| n.platform()).collect();
    let platform_summary = if platforms.is_empty() {
        "not checked (no node reached) ❌"
    } else if platforms
        .iter()
        .any(|p| matches!(p, tapp_common::verify::Platform::Fail(_)))
    {
        "has failures ❌"
    } else if platforms
        .iter()
        .any(|p| matches!(p, tapp_common::verify::Platform::Warn(_)))
    {
        "TCB advisories outstanding ⚠️"
    } else {
        "debug off, TCB up to date ✅"
    };
    println!(
        "\nResult: reconciliation {} ; boot chain {} ; platform {}{}{}{}",
        if all_ok {
            "ALL PASS ✅"
        } else {
            "has failures ❌"
        },
        boot_chain_summary(chains.iter().copied(), mainnet),
        platform_summary,
        if conflicts.is_empty() {
            ""
        } else {
            " ; kms keys disagree ❌"
        },
        if kms_unchecked {
            " ; kms keys from an unchecked KMS ⚠️"
        } else {
            ""
        },
        if as_trusted {
            ""
        } else {
            " ; AS unauthenticated ⚠️"
        }
    );
    let failed = !all_ok
        || !conflicts.is_empty()
        || chains
            .iter()
            .any(|c| matches!(c, refvalues::BootChain::Unknown { .. }))
        || (mainnet && chains.iter().any(|c| is_dev(c)))
        || platforms
            .iter()
            .any(|p| matches!(p, tapp_common::verify::Platform::Fail(_)));
    let warned = identity_warned
        || node_warned
        || !as_trusted
        || kms_unchecked
        || chains.iter().any(|c| boot_chain_warns(c))
        || platforms
            .iter()
            .any(|p| matches!(p, tapp_common::verify::Platform::Warn(_)));
    std::process::exit(exit_status(failed, warned));
}

/// What printing one node found, for the summary.
struct NodePrinted {
    /// Reconciled, and nothing printed failed it.
    ok: bool,
    kms_unchecked: bool,
    identity_warned: bool,
    /// Something printed as a warning that the rest does not count: no claim event to check
    /// the owner against, or trust anchors a restart could not carry over.
    warned: bool,
}

/// One node of a chain-mode verdict, as `verify-app` prints it.
fn print_node_verdict(
    n: &tapp_common::verify::NodeVerdict,
    show_policy: bool,
    mainnet: bool,
) -> NodePrinted {
    let yn = |b: bool| if b { "✓" } else { "✗" };
    let reconciled = n.reconciled();
    let mut out = NodePrinted {
        ok: reconciled,
        kms_unchecked: false,
        identity_warned: false,
        warned: false,
    };
    println!("\n  node {}", n.signer);
    println!("    teeUrl     : {}", n.tee_url);
    if let Some(r) = &n.relayed_by {
        println!(
            "    evidence   : the node did not answer here; relayed by {}",
            r
        );
        println!("                 (transport only — everything below is checked here, and the");
        println!("                 quote must echo the challenge sent for it)");
    }
    if !n.reachable {
        println!("    ✗ unreachable / {}", n.note);
        out.ok = false;
        return out;
    }
    print_as_line(&n.tcb_status, n.advisories, n.replay_ok, "    ", 11);
    print_platform(&n.platform(), "    ", 11);
    if show_policy {
        println!("    AS policy  : ear.status={}", n.ear_status);
        if let Some(l) = boot_chain_line(n.boot_executables, true) {
            println!("    {}", l);
        }
    }
    print_boot_chain(&n.boot_chain, &n.boot_measurements, mainnet, "    ", 11);
    let owner_str = match &n.owner_claim {
        Some(Ok(_)) => "✓",
        Some(Err(_)) => "✗",
        None => "?",
    };
    println!(
        "    reconcile  : signer{} compose{} volumes{} image{} owner{}",
        yn(n.signer_ok),
        yn(n.compose_ok),
        yn(n.volumes_ok),
        yn(n.image_ok),
        owner_str
    );
    println!(
        "    fresh      : {}",
        match n.fresh {
            Some(true) => "✓ the quote echoes the challenge sent for it",
            Some(false) =>
                "✗ the quote echoes a different challenge — not produced for this request",
            None if n.relayed_by.is_some() =>
                "✗ unproven (server predates challenges) — a relay could be replaying it",
            None =>
                "⚠️  unproven (server predates challenges) — an older capture could be replayed",
        }
    );
    // Not a failure for a server that cannot answer a challenge, but not clean either.
    out.warned |= n.fresh.is_none();
    print_tls_binding(&n.tls_public_key, "    ", 11);
    print_connection_binding(n.connection, "    ", 11);
    let (warned, failed) = print_typed_identity(&n.identity, n.identity_unattested(), "    ", 11);
    out.identity_warned |= warned;
    out.ok &= !failed;
    let (warned, failed) = print_kms_keys(
        &n.kms_keys,
        n.kms_keys_logged_only.len(),
        n.kms_keys_unattested(),
        n.kms_keys_unchecked,
        n.kms_keys_unrecorded,
        "    ",
        11,
    );
    out.kms_unchecked |= warned;
    out.ok &= !failed;
    if let Some(Err(claimed)) = &n.owner_claim {
        println!(
            "    owner      : ✗ claim_config says {} but on-chain owner differs",
            claimed
        );
        out.ok = false;
    } else if let Some(Ok(claimed)) = &n.owner_claim {
        println!("    owner      : ✓ {}", claimed);
    } else {
        println!(
            "    owner      : ⚠️  no claim_config event in eventlog: the owner is not checked"
        );
        out.warned = true;
    }
    print_trust_anchors(n.trust_anchors.as_ref(), "    ", 11);
    out.warned |= anchors_warn(n.trust_anchors.as_ref());
    if n.trust_anchors
        .as_ref()
        .is_some_and(|a| a.resumed_differently)
    {
        out.ok = false;
    }
    if n.app_resumed_differently {
        println!(
            "    resumed    : ✗ a restarted tapp-server took over state for this app that is not \
             what this boot last measured for it — its state file was written by something else"
        );
    }
    if !n.note.is_empty() {
        println!("    note       : {}", n.note);
    }
    println!(
        "    => reconcile {} ; boot chain {} ; platform {}",
        if reconciled { "PASS" } else { "FAIL" },
        boot_chain_word(&n.boot_chain, mainnet),
        platform_word(&n.platform())
    );
    out
}

/// What the AS is relied on for: the quote's signature chain (a token at all), platform
/// TCB, and that the event log replays against the signed RTMRs.
fn print_as_line(tcb_status: &str, advisories: usize, replay_ok: bool, indent: &str, width: usize) {
    if tcb_status == "-" {
        println!(
            "{}{:<width$}: ✗ no verdict from the AS (see note)",
            indent, "AS"
        );
        return;
    }
    println!(
        "{}{:<width$}: quote ✓ ; tcb_status={} advisories={} ; event log {}",
        indent,
        "AS",
        tcb_status,
        advisories,
        if replay_ok {
            "replays ✓"
        } else {
            "does NOT replay ✗"
        }
    );
}

/// TD debug and TCB, from the token — what a policy used to enforce.
fn print_platform(p: &tapp_common::verify::Platform, indent: &str, width: usize) {
    use tapp_common::verify::Platform;
    let label = format!("{}{:<width$}", indent, "platform");
    match p {
        Platform::Ok => println!("{}: ✓ debug off, TCB up to date", label),
        Platform::Warn(w) => println!(
            "{}: ⚠️ debug off, {} — an Intel advisory is outstanding",
            label, w
        ),
        Platform::Fail(f) => println!("{}: ✗ {}", label, f),
    }
}

/// How a run ends, for scripts: 0 everything checked and clean, 1 a definite failure,
/// 2 passed but with something a careful caller wants to know (unpinned AS, dev image off
/// mainnet, a lagging TCB, a boot chain that could not be compared).
fn exit_status(failed: bool, warned: bool) -> i32 {
    if failed {
        1
    } else if warned {
        2
    } else {
        0
    }
}

/// The boot chain against the published reference values, with the measured digests
/// whenever it does not match — so a new image's values can be published from here.
fn print_boot_chain(
    chain: &tapp_common::refvalues::BootChain,
    measured: &[(String, String)],
    mainnet: bool,
    indent: &str,
    width: usize,
) {
    use tapp_common::refvalues::BootChain;
    let label = format!("{}{:<width$}", indent, "boot chain");
    match chain {
        BootChain::Matched(image) if mainnet && is_dev(chain) => println!(
            "{}: ✗ {} — a dev image, which mainnet does not accept (can carry an SSH key into the TD)",
            label,
            image.trim_end_matches(".json")
        ),
        BootChain::Matched(image) if is_dev(chain) => println!(
            "{}: ⚠️ {} — a dev image (can carry an SSH key into the TD)",
            label,
            image.trim_end_matches(".json")
        ),
        BootChain::Matched(image) => println!("{}: ✓ {}", label, image.trim_end_matches(".json")),
        BootChain::Unknown { closest } => {
            println!("{}: ✗ matches no published image", label);
            if let Some((c, hits, of)) = closest {
                println!(
                    "{}{:<width$}  closest: {} ({}/{} components)",
                    indent, "", c.trim_end_matches(".json"), hits, of
                );
            }
        }
        BootChain::NotChecked => println!("{}: ? not checked", label),
    }
    if !matches!(chain, BootChain::Matched(_)) && !measured.is_empty() {
        print_boot_measurements(measured, indent);
    }
}

fn platform_word(p: &tapp_common::verify::Platform) -> String {
    use tapp_common::verify::Platform;
    match p {
        Platform::Ok => "✓".to_string(),
        Platform::Warn(w) => format!("⚠️ {}", w),
        Platform::Fail(f) => format!("✗ {}", f),
    }
}

fn is_dev(chain: &tapp_common::refvalues::BootChain) -> bool {
    matches!(chain, tapp_common::refvalues::BootChain::Matched(l) if tapp_common::refvalues::is_dev_image(l))
}

/// A boot chain that passed with a caveat: a dev image, or nothing to compare against.
fn boot_chain_warns(chain: &tapp_common::refvalues::BootChain) -> bool {
    use tapp_common::refvalues::BootChain;
    match chain {
        BootChain::NotChecked => true,
        BootChain::Matched(l) => tapp_common::refvalues::is_dev_image(l),
        BootChain::Unknown { .. } => false,
    }
}

fn boot_chain_word(chain: &tapp_common::refvalues::BootChain, mainnet: bool) -> String {
    use tapp_common::refvalues::BootChain;
    match chain {
        BootChain::Matched(image) if mainnet && is_dev(chain) => {
            format!(
                "✗ dev image {} (not accepted on mainnet)",
                image.trim_end_matches(".json")
            )
        }
        BootChain::Matched(image) if is_dev(chain) => {
            format!("⚠️ dev image {}", image.trim_end_matches(".json"))
        }
        BootChain::Matched(image) => format!("✓ {}", image.trim_end_matches(".json")),
        BootChain::Unknown { .. } => "✗ unpublished image".to_string(),
        BootChain::NotChecked => "? not checked".to_string(),
    }
}

fn boot_chain_summary<'a>(
    chains: impl IntoIterator<Item = &'a tapp_common::refvalues::BootChain>,
    mainnet: bool,
) -> &'static str {
    use tapp_common::refvalues::BootChain;
    let chains: Vec<_> = chains.into_iter().collect();
    // "Matches a published image's boot-chain digests", deliberately not "runs a published
    // image": firmware (MRTD/RTMR0) is not compared, and an extra boot-services
    // application ahead of a published UKI would still match.
    if chains
        .iter()
        .any(|c| matches!(c, BootChain::Unknown { .. }))
    {
        "has nodes matching no published image ❌"
    } else if chains.is_empty() || chains.iter().any(|c| matches!(c, BootChain::NotChecked)) {
        "not checked ⚠️"
    } else if mainnet && chains.iter().any(|c| is_dev(c)) {
        "has nodes on a dev image, which mainnet does not accept ❌"
    } else if chains.iter().any(|c| is_dev(c)) {
        "matches published digests, but of a dev image ⚠️"
    } else {
        "every node matches a published image's boot-chain digests ✅"
    }
}

async fn list_apps(server: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let response = client.list_apps(Request::new(ListAppsRequest {})).await?;
    let result = response.into_inner();

    if result.apps.is_empty() {
        println!("No apps on this server.");
        return Ok(());
    }

    println!("Apps ({}):", result.apps.len());
    for a in &result.apps {
        let compose = if a.compose_hash.len() > 16 {
            format!("{}…", &a.compose_hash[..16])
        } else {
            a.compose_hash.clone()
        };
        println!(
            "  {}\n    owner={}  compose={}  images={}",
            a.app_id, a.owner, compose, a.image_count
        );
    }

    Ok(())
}

async fn get_app_logs(
    server: &str,
    app_id: String,
    lines: i32,
    service: Option<String>,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let mut request = Request::new(GetAppLogsRequest {
        app_id,
        lines,
        service_name: service.unwrap_or_default(),
    });

    let label = about(server, &format!("app {}", request.get_ref().app_id));
    add_signature_metadata(&mut request, &private_key, "GetAppLogs", &label)?;

    let response = client.get_app_logs(request).await?;
    let result = response.into_inner();

    if !result.success {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    println!("{}", result.content);

    Ok(())
}

async fn get_app_container_status(
    server: &str,
    app_id: String,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let mut request = Request::new(GetAppContainerStatusRequest {
        app_id: app_id.clone(),
    });

    add_signature_metadata(
        &mut request,
        &private_key,
        "GetAppContainerStatus",
        &about(server, &format!("app {app_id}")),
    )?;

    let response = client.get_app_container_status(request).await?;
    let result = response.into_inner();

    if !result.success {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    println!("Container Status for: {}", app_id);
    println!("  Running: {}", result.running);
    println!("  Container Count: {}", result.container_count);

    for container in result.containers {
        println!("\n  Container: {}", container.name);
        println!("    State: {}", container.state);
        if !container.health.is_empty() {
            println!("    Health: {}", container.health);
        }
        if !container.ports.is_empty() {
            println!("    Ports: {}", container.ports.join(", "));
        }
    }

    Ok(())
}

async fn get_evidence(
    server: &str,
    app_id: String,
    nonce_hex: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    // A busy node's evidence passes tonic's default 4 MiB; accept what verify-app does.
    let mut client = create_client(server)
        .await?
        .max_decoding_message_size(tapp_common::verify::MAX_EVIDENCE_LEN);

    let nonce = match nonce_hex.as_deref() {
        Some(h) => hex::decode(h.trim_start_matches("0x"))
            .map_err(|e| format!("--nonce must be hex: {}", e))?,
        None => Vec::new(),
    };

    let request = Request::new(GetEvidenceRequest {
        app_id,
        nonce: nonce.clone(),
        tls_exporter: Vec::new(),
    });

    let response = client.get_evidence(request).await?;
    let result = response.into_inner();

    println!("✓ Evidence generated successfully");
    println!("  TEE Type: {}", result.tee_type);

    // Show what report_data committed to, so the challenge can be checked by eye rather
    // than only by verify-app. A server that predates the field says so plainly here
    // instead of looking like a failure.
    match serde_json::from_slice::<serde_json::Value>(&result.evidence) {
        Ok(j) => match j[tapp_common::report_data::EVIDENCE_FIELD].as_str() {
            Some(b64) => match base64::decode(b64) {
                Ok(bytes) => {
                    println!("  runtime_data: {}", String::from_utf8_lossy(&bytes));
                    println!(
                        "  report_data : {}",
                        hex::encode(tapp_common::report_data::report_data_of(&bytes))
                    );
                    if !nonce.is_empty() {
                        let parsed: tapp_common::report_data::RuntimeData =
                            serde_json::from_slice(&bytes)?;
                        let echoed = tapp_common::report_data::strip_hex(&parsed.nonce)
                            .eq_ignore_ascii_case(&hex::encode(&nonce));
                        println!(
                            "  challenge   : {}",
                            if echoed {
                                "echoed — this quote was produced for this request"
                            } else {
                                "NOT echoed — this quote was not produced for this request"
                            }
                        );
                    }
                }
                Err(e) => println!("  runtime_data: unreadable ({})", e),
            },
            None if nonce.is_empty() => {}
            None => println!("  challenge   : ignored — this server predates the nonce field"),
        },
        Err(_) => println!("  (evidence is not JSON; nothing to inspect)"),
    }

    println!("  Evidence (hex): {}", hex::encode(&result.evidence));
    println!("  Evidence (base64): {}", base64::encode(&result.evidence));

    Ok(())
}

async fn get_app_key(server: &str, app_id: String) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let request = Request::new(GetAppKeyRequest {
        app_id: app_id.clone(),
        additional_data: vec![],
        kbs_resource_uri: String::new(),
    });

    let response = client.get_app_key(request).await?;
    let result = response.into_inner();

    if !result.success {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    println!("✓ Application key retrieved");
    println!("  App ID: {}", app_id);
    println!("  Key Source: {}", result.key_source);
    println!("  Public Key (hex): 0x{}", hex::encode(&result.public_key));

    if !result.eth_address.is_empty() {
        println!("  Ethereum Address: 0x{}", hex::encode(&result.eth_address));
    }

    Ok(())
}

/// Fetch the app's TLS key and certificate.
///
/// Writing to files is the normal use — an app's entrypoint calls this and points its
/// server at the two paths. Printing exists for looking at what a node holds; the key is
/// written with owner-only permissions so a shell redirect cannot quietly leave it
/// world-readable.
async fn get_app_csr(
    server: &str,
    app_id: String,
    domain: String,
    out: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;
    let result = client
        .get_app_csr(Request::new(GetAppCsrRequest {
            app_id: app_id.clone(),
            domain: domain.clone(),
        }))
        .await?
        .into_inner();
    if !result.success {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    println!("✓ Signing request for {}", domain);
    println!("  Public key sha256: {}", result.public_key_sha256);
    println!("  Key source       : {}", result.key_source);
    if result.key_source == "local" {
        // Worth saying before an ACME order is placed rather than after: a local key is
        // re-derived at every boot, so the certificate a CA issues stops matching the key
        // as soon as the node restarts, and renewing on every reboot runs into rate limits.
        println!("  ⚠️  A local key changes on every restart, so a CA-issued certificate for it");
        println!(
            "      is void after a reboot. Claim with --tls-key-source kms for one that lasts."
        );
    }
    println!(
        "  The certificate this becomes will carry the key above — the same one the\n           attestation commits to, so pinning and the CA's name both hold."
    );
    match out {
        Some(path) => {
            std::fs::write(&path, &result.csr_pem)?;
            println!("  Request → {}", path);
        }
        None => println!("\n{}", result.csr_pem),
    }
    Ok(())
}

async fn set_app_cert(
    server: &str,
    app_id: String,
    cert_path: String,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let pem = std::fs::read_to_string(&cert_path).map_err(|e| format!("{cert_path}: {e}"))?;
    let cert = tapp_common::domain_cert::DomainCert::parse(&pem)
        .map_err(|e| format!("{cert_path}: {e}"))?;
    println!("Installing for {app_id}:");
    print_domain_cert(&cert);

    let mut client = create_client(server).await?;
    let mut request = Request::new(SetAppCertRequest {
        app_id: app_id.clone(),
        cert_pem: pem,
    });
    add_signature_metadata(
        &mut request,
        &private_key,
        "SetAppCert",
        &about(
            server,
            &format!("app {app_id}, certificate for {}", cert.names.join(", ")),
        ),
    )?;
    let result = client.set_app_cert(request).await?.into_inner();
    if !result.success {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }
    println!("✓ {}", result.message);
    Ok(())
}

async fn get_app_cert(
    server: &str,
    app_id: Option<String>,
    from: Option<String>,
    domain: Option<String>,
    out: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let cert = match (from, app_id) {
        (Some(url), _) => {
            let name = domain.ok_or("--from needs --domain")?;
            let cert = tapp_common::domain_cert::presented(&url, &name).await?;
            println!("Presented by {url} for {name}:");
            cert
        }
        (None, Some(app_id)) => {
            let mut client = create_client(server).await?;
            let result = client
                .get_app_cert(Request::new(GetAppCertRequest {
                    app_id: app_id.clone(),
                }))
                .await?
                .into_inner();
            let Some(installed) = result.cert else {
                println!("{}", result.message);
                return Ok(());
            };
            println!(
                "Installed for {app_id} at {}:",
                unix_date(installed.installed_at)
            );
            tapp_common::domain_cert::DomainCert::parse(&installed.cert_pem)?
        }
        (None, None) => return Err("give --app-id, or --from with --domain".into()),
    };
    print_domain_cert(&cert);
    if let Some(path) = out {
        std::fs::write(&path, cert.to_pem())?;
        println!("  Chain       → {path}");
    }
    Ok(())
}

/// What a domain certificate says, and whether a browser would take it.
fn print_domain_cert(cert: &tapp_common::domain_cert::DomainCert) {
    println!("  Names       : {}", cert.names.join(", "));
    println!(
        "  Valid       : {} .. {} (renew from {})",
        unix_date(cert.not_before),
        unix_date(cert.not_after),
        unix_date(cert.renew_at())
    );
    println!("  Issuer      : {}", cert.issuer);
    println!("  Key sha256  : 0x{}", cert.key_sha256);
    println!("  Cert sha256 : {}", cert.sha256);
    // A wildcard is not a name to ask for: check one name it covers instead.
    let names: Vec<String> = cert
        .names
        .iter()
        .map(|n| match n.strip_prefix("*.") {
            Some(rest) => format!("tapp-probe.{rest}"),
            None => n.clone(),
        })
        .collect();
    let browsers = tapp_common::domain_cert::roots("")
        .map_err(|e| e.to_string())
        .and_then(|roots| cert.verify_now(&names, std::sync::Arc::new(roots)));
    match browsers {
        Ok(()) => println!("  Browsers    : ✓ trusted, for every name above"),
        Err(e) => println!("  Browsers    : ⚠️ not trusted: {e}"),
    }
}

fn unix_date(t: i64) -> String {
    chrono::DateTime::from_timestamp(t, 0)
        .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| t.to_string())
}

async fn get_app_tls_cert(
    server: &str,
    app_id: String,
    out_key: Option<String>,
    out_cert: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let response = client
        .get_app_tls_cert(Request::new(GetAppTlsCertRequest {
            app_id: app_id.clone(),
        }))
        .await?;
    let result = response.into_inner();

    if !result.success {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    println!("✓ {}", result.message);
    println!("  Public key sha256: {}", result.public_key_sha256);
    println!("  Key source       : {}", result.key_source);
    if result.key_source == "local" {
        println!("  Bound to this instance, and regenerated when it restarts — do not pin it.");
    } else {
        println!(
            "  Derived from KMS: stable across restarts and shared by every node of this app."
        );
    }
    println!("  Issuer           : {}", result.issuer);
    if result.issuer == "self-signed" {
        println!(
            "  A verifier checks the public key against the attestation, so the issuer does not"
        );
        println!(
            "  matter to it. Clients that only check a trust store (browsers) will refuse this."
        );
    }

    match out_cert {
        Some(path) => {
            std::fs::write(&path, &result.cert_pem)?;
            println!("  Certificate → {}", path);
        }
        None => println!("\n{}", result.cert_pem),
    }

    match out_key {
        Some(path) => {
            std::fs::write(&path, &result.key_pem)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            }
            println!("  Private key → {} (0600)", path);
        }
        None => println!("{}", result.key_pem),
    }

    Ok(())
}

async fn get_app_secret_key(
    server: &str,
    app_id: String,
    json_output: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let request = Request::new(GetAppSecretKeyRequest {
        app_id: app_id.clone(),
    });

    let response = match client.get_app_secret_key(request).await {
        Ok(resp) => resp,
        Err(e) if e.code() == tonic::Code::PermissionDenied => {
            eprintln!("✗ Permission denied: {}", e.message());
            eprintln!("\nGetAppSecretKey is served only on the tapp Unix socket.");
            eprintln!("Private keys will NEVER be sent over the network.");
            std::process::exit(1);
        }
        Err(e) => return Err(e.into()),
    };

    let result = response.into_inner();

    if !result.success {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    if json_output {
        let output = serde_json::json!({
            "private_key": format!("0x{}", hex::encode(&result.private_key)),
            "public_key": format!("0x{}", hex::encode(&result.public_key)),
            "evm_address": if !result.eth_address.is_empty() {
                format!("0x{}", hex::encode(&result.eth_address))
            } else {
                String::new()
            },
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!("⚠️  SECRET KEY (KEEP SECURE!)");
        println!("  App ID: {}", app_id);
        println!("  Private Key: 0x{}", hex::encode(&result.private_key));
        println!("  Public Key: 0x{}", hex::encode(&result.public_key));
        if !result.eth_address.is_empty() {
            println!("  Ethereum Address: 0x{}", hex::encode(&result.eth_address));
        }
    }

    Ok(())
}

async fn get_secret_resource(
    server: &str,
    app_id: String,
    material: String,
    key_version: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let request = Request::new(GetSecretResourceRequest {
        app_id: app_id.clone(),
        material,
        key_version,
    });

    let response = match client.get_secret_resource(request).await {
        Ok(resp) => resp,
        Err(e) if e.code() == tonic::Code::PermissionDenied => {
            eprintln!("✗ Permission denied: {}", e.message());
            eprintln!("\nGetSecretResource is served only on the tapp Unix socket.");
            std::process::exit(1);
        }
        Err(e) => return Err(e.into()),
    };

    let result = response.into_inner();

    if !result.success {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }
    // 0 from a tapp-server that predates versions: it ignored the request's and answered 1.
    let answered = result.key_version.max(1);
    if answered != key_version {
        eprintln!(
            "✗ asked for a version-{key_version} key and got version {answered}: this \
             tapp-server predates version-2 keys (needs >= 0.12.0)"
        );
        std::process::exit(1);
    }

    println!("✓ Secret resource retrieved");
    println!("  App ID: {}", app_id);
    println!("  Key version: {}", answered);
    println!("  Secret (hex): 0x{}", hex::encode(&result.secret));
    if !result.commitment.is_empty() {
        println!("  Commitment scheme: {}", result.commitment_scheme);
        println!("  Commitment: 0x{}", hex::encode(&result.commitment));
        println!("  Recorded in evidence: {}", result.measured_in_evidence);
    }

    Ok(())
}

async fn start_service(
    server: &str,
    app_id: String,
    service_name: String,
    pull: bool,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let mut request = Request::new(StartServiceRequest {
        app_id: app_id.clone(),
        service_name: service_name.clone(),
        pull_image: pull,
    });

    add_signature_metadata(
        &mut request,
        &private_key,
        "StartService",
        &about(server, &format!("{service_name} of app {app_id}")),
    )?;

    let response = client.start_service(request).await?;
    let result = response.into_inner();

    if !result.success {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    println!("✓ Service start requested");
    println!("  App ID: {}", app_id);
    println!("  Service: {}", service_name);
    println!("  Task ID: {}", result.task_id);

    // Show command to check progress with server parameter if not using default
    let check_command = if server == "http://127.0.0.1:50051" {
        format!("tapp-cli get-task-status --task-id {}", result.task_id)
    } else {
        format!(
            "tapp-cli --server {} get-task-status --task-id {}",
            server, result.task_id
        )
    };
    println!("\nUse '{}' to check progress", check_command);

    Ok(())
}

async fn stop_service(
    server: &str,
    app_id: String,
    service_name: String,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let mut request = Request::new(StopServiceRequest {
        app_id: app_id.clone(),
        service_name: service_name.clone(),
    });

    add_signature_metadata(
        &mut request,
        &private_key,
        "StopService",
        &about(server, &format!("{service_name} of app {app_id}")),
    )?;

    let response = client.stop_service(request).await?;
    let result = response.into_inner();

    if result.success {
        println!("✓ Service stopped");
        println!("  App ID: {}", app_id);
        println!("  Service: {}", service_name);
    } else {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    Ok(())
}

/// Split a comma-separated `--*-urls` value. Shared so claim-config and
/// update-trust-anchors cannot disagree on whitespace or trailing commas.
fn split_urls(arg: Option<String>) -> Vec<String> {
    arg.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

async fn update_trust_anchors(
    server: &str,
    private_key: String,
    kbs_node_urls: Vec<String>,
    scan_url: String,
    scan_public_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let mut request = Request::new(UpdateTrustAnchorsRequest {
        kbs_node_urls,
        scan_url,
        scan_public_key,
    });
    add_signature_metadata(
        &mut request,
        &private_key,
        "UpdateTrustAnchors",
        &about(server, ""),
    )?;

    let result = match client.update_trust_anchors(request).await {
        Ok(r) => r.into_inner(),
        // A server that predates this RPC answers Unimplemented, whose default rendering is
        // a raw Status dump that says nothing about why. Name the actual cause: this is the
        // one failure here that is about the server's age rather than the request.
        Err(status) if status.code() == tonic::Code::Unimplemented => {
            eprintln!(
                "✗ this server has no UpdateTrustAnchors — it predates the RPC.\n  \
                 Trust anchors are fixed at claim time there: re-claim after a VM reboot, \
                 or upgrade tapp-server."
            );
            std::process::exit(1);
        }
        // Every refusal here is a sentence written for the person who typed the command —
        // which the default rendering buries inside a Status debug dump alongside the gRPC
        // headers. Print the sentence.
        Err(status) => {
            eprintln!("✗ {}", status.message());
            std::process::exit(1);
        }
    };
    if !result.success {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    // Print the resulting anchors rather than what was asked for: omitted fields are left
    // alone, so the request is not the state.
    println!("✓ Trust anchors updated (measured — this change is in the event log)");
    println!(
        "  KMS:      {}",
        if result.kbs_node_urls.is_empty() {
            "(none)".to_string()
        } else {
            result.kbs_node_urls.join(", ")
        }
    );
    if result.scan_url.is_empty() {
        println!("  Verifier: (none) — KMS node identity cannot be checked");
    } else {
        println!("  Verifier: {}", result.scan_url);
        println!("  Pinned:   {}", result.scan_public_key);
    }
    Ok(())
}

async fn claim_config(
    server: &str,
    private_key: String,
    kbs_node_urls: Vec<String>,
    tls_key_source: Option<String>,
    scan_url: String,
    scan_public_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let my_address = format!("0x{:x}", wallet_address(&private_key)?);

    let mut client = create_client(server).await?;

    // A claim is the one command a signature-format mismatch turns into damage.
    // A pre-0.9.0 server recovers the signer from the legacy message, so a
    // body-bound signature recovers to some unrelated address — and ClaimConfig
    // accepts ANY signer, so the node would be claimed by an address nobody holds
    // and stay unmanageable until the VM is reset. Every other command merely
    // fails. So the server's version is checked first, and the claim refused
    // rather than sent in a form that server cannot read.
    if !*LEGACY_SIGN.get().unwrap_or(&false) {
        let version = client
            .get_tapp_info(Request::new(GetTappInfoRequest {}))
            .await
            .map(|r| r.into_inner().version)
            .unwrap_or_default();
        if !reads_body_bound_signatures(&version) {
            eprintln!(
                "✗ refusing to claim: this tapp-server reports version {:?}. Servers older \
                 than 0.9.0 cannot read the signature this CLI sends, and would record an \
                 unrelated address as the owner. Re-run with --legacy-sign.",
                version
            );
            std::process::exit(1);
        }
    }

    let mut request = Request::new(ClaimConfigRequest {
        kbs_node_urls: kbs_node_urls.clone(),
        tls_key_source: tls_key_source.clone().unwrap_or_default(),
        scan_url: scan_url.clone(),
        scan_public_key: scan_public_key.clone(),
    });
    add_signature_metadata(
        &mut request,
        &private_key,
        "ClaimConfig",
        &about(server, ""),
    )?;

    let result = match client.claim_config(request).await {
        Ok(response) => response.into_inner(),
        Err(status) if status.code() == tonic::Code::AlreadyExists => {
            eprintln!("✗ {}", status.message());
            std::process::exit(1);
        }
        Err(e) => return Err(e.into()),
    };

    if !result.success {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    println!("✓ Tapp config claimed");
    println!("  Owner:    {}", result.owner_address);
    if !kbs_node_urls.is_empty() {
        println!("  KBS:      {}", kbs_node_urls.join(", "));
    }
    if !scan_url.is_empty() {
        println!("  Verifier: {}", scan_url);
        println!("  Pinned:   {}", scan_public_key);
    }

    if result.owner_address != my_address {
        eprintln!(
            "⚠️  Server reported owner {} but this key is {} — investigate!",
            result.owner_address, my_address
        );
        std::process::exit(1);
    }

    // Close the loop: re-read the server's live owner state
    let info = client
        .get_tapp_info(Request::new(GetTappInfoRequest {}))
        .await?
        .into_inner();
    let live_owner = info
        .config
        .as_ref()
        .and_then(|c| c.server.as_ref())
        .map(|s| s.owner_address.clone())
        .unwrap_or_default();

    if let Some(src) = tls_key_source.as_deref().filter(|s| !s.is_empty()) {
        println!("  TLS keys: {}", src);
    }

    if live_owner == my_address {
        println!("  Verified: server now reports this address as owner");
    } else {
        eprintln!(
            "⚠️  Verification failed: server reports owner '{}' (expected {})",
            live_owner, my_address
        );
        std::process::exit(1);
    }

    Ok(())
}

async fn add_to_whitelist(
    server: &str,
    address: String,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let mut request = Request::new(AddToWhitelistRequest {
        evm_address: address.clone(),
    });

    add_signature_metadata(
        &mut request,
        &private_key,
        "AddToWhitelist",
        &about(server, address.trim()),
    )?;

    let response = client.add_to_whitelist(request).await?;
    let result = response.into_inner();

    if result.success {
        println!("✓ Address added to whitelist");
        println!("  Address: {}", address);
    } else {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    Ok(())
}

async fn remove_from_whitelist(
    server: &str,
    address: String,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let mut request = Request::new(RemoveFromWhitelistRequest {
        evm_address: address.clone(),
    });

    add_signature_metadata(
        &mut request,
        &private_key,
        "RemoveFromWhitelist",
        &about(server, address.trim()),
    )?;

    let response = client.remove_from_whitelist(request).await?;
    let result = response.into_inner();

    if result.success {
        println!("✓ Address removed from whitelist");
        println!("  Address: {}", address);
    } else {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    Ok(())
}

async fn list_whitelist(
    server: &str,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let mut request = Request::new(ListWhitelistRequest {});

    add_signature_metadata(
        &mut request,
        &private_key,
        "ListWhitelist",
        &about(server, ""),
    )?;

    let response = client.list_whitelist(request).await?;
    let result = response.into_inner();

    if !result.success {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    println!("Whitelisted Addresses:");
    if result.addresses.is_empty() {
        println!("  (none)");
    } else {
        for addr in result.addresses {
            println!("  {}", addr);
        }
    }

    Ok(())
}

async fn docker_login(
    server: &str,
    registry: Option<String>,
    username: String,
    password: String,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let mut request = Request::new(DockerLoginRequest {
        registry: registry.unwrap_or_default(),
        username,
        password,
    });

    add_signature_metadata(
        &mut request,
        &private_key,
        "DockerLogin",
        &about(server, ""),
    )?;

    let response = client.docker_login(request).await?;
    let result = response.into_inner();

    if result.success {
        println!("✓ Docker login successful");
        println!("  Registry: {}", result.registry);
    } else {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    Ok(())
}

async fn docker_logout(
    server: &str,
    registry: Option<String>,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let mut request = Request::new(DockerLogoutRequest {
        registry: registry.unwrap_or_default(),
    });

    add_signature_metadata(
        &mut request,
        &private_key,
        "DockerLogout",
        &about(server, ""),
    )?;

    let response = client.docker_logout(request).await?;
    let result = response.into_inner();

    if result.success {
        println!("✓ Docker logout successful");
        println!("  Registry: {}", result.registry);
    } else {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    Ok(())
}

async fn prune_images(
    server: &str,
    all: bool,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::time::Duration;

    let mut client = create_client(server).await?;

    let mut request = Request::new(PruneImagesRequest { all });

    add_signature_metadata(
        &mut request,
        &private_key,
        "PruneImages",
        &about(server, ""),
    )?;

    println!("Pruning Docker images... (this may take a while)");

    let response =
        tokio::time::timeout(Duration::from_secs(300), client.prune_images(request)).await??;
    let result = response.into_inner();

    if result.success {
        println!("✓ Docker images pruned");
        println!("  Images Deleted: {}", result.images_deleted);
        println!(
            "  Space Reclaimed: {} MB",
            result.space_reclaimed / 1024 / 1024
        );
        if !result.deleted_images.is_empty() {
            println!("  Deleted:");
            for img in result.deleted_images {
                println!("    - {}", img);
            }
        }
    } else {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    Ok(())
}

async fn get_tapp_info(server: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let request = Request::new(GetTappInfoRequest {});

    let response = client.get_tapp_info(request).await?;
    let result = response.into_inner();

    if !result.success {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    println!("TAPP Service Information");
    println!("  Version: {}", result.version);

    if let Some(config) = result.config {
        if let Some(server_config) = config.server {
            println!("\nServer:");
            println!("  Bind Address: {}", server_config.bind_address);
            println!("  Permission Enabled: {}", server_config.permission_enabled);
            if !server_config.owner_address.is_empty() {
                println!("  Owner Address: {}", server_config.owner_address);
            }
        }

        if let Some(boot_config) = config.boot {
            println!("\nBoot:");
            println!("  AA Config Path: {}", boot_config.aa_config_path);
        }

        if config.kbs_enabled {
            if let Some(kbs) = config.kbs {
                println!("\nKBS:");
                for url in &kbs.node_urls {
                    println!("  {}", url);
                }
            }
        }

        // Printed even when unset: "no verifier" means KMS node identity is not checked,
        // and a silent omission would read as though it were.
        println!("\nVerifier (trust anchor for KMS node identity):");
        if config.scan_url.is_empty() {
            println!("  none — KMS node identity is not checked");
            println!("  set it with: claim-config --scan-url … --scan-pubkey …");
            println!("           or: update-trust-anchors --scan-url … --scan-pubkey …");
        } else {
            println!("  URL:    {}", config.scan_url);
            println!("  Pinned: {}", config.scan_public_key);
        }
    }

    Ok(())
}

async fn get_service_status(
    server: &str,
    log_lines: i32,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let request = Request::new(GetServiceStatusRequest { log_lines });

    let response = client.get_service_status(request).await?;
    let result = response.into_inner();

    if !result.success {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    println!("Service Status");
    println!("  Unit: {}", result.unit_name);
    println!("  State: {}", result.active_state);
    println!("  Sub State: {}", result.sub_state);
    println!("  PID: {}", result.pid);
    println!("  Version: {}", result.version);

    if !result.recent_logs.is_empty() {
        println!("\nRecent Logs:");
        for log in result.recent_logs {
            println!("  {}", log);
        }
    }

    Ok(())
}

async fn get_service_logs(
    server: &str,
    file_name: Option<String>,
    lines: i32,
    download_full: bool,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let mut request = Request::new(GetServiceLogsRequest {
        file_name: file_name.unwrap_or_default(),
        lines,
        download_full,
    });

    add_signature_metadata(
        &mut request,
        &private_key,
        "GetServiceLogs",
        &about(server, ""),
    )?;

    let response = client.get_service_logs(request).await?;
    let result = response.into_inner();

    if !result.success {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    if !result.available_files.is_empty() {
        println!("Available Log Files:");
        for file in result.available_files {
            println!("  {} ({} bytes)", file.file_name, file.size_bytes);
        }
    } else {
        println!("{}", result.content);
    }

    Ok(())
}

async fn withdraw_balance(
    server: &str,
    app_id: String,
    rpc_url: String,
    chain_id: u64,
    recipient: Option<String>,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;

    let mut request = Request::new(WithdrawBalanceRequest {
        app_id: app_id.clone(),
        rpc_url,
        chain_id,
        recipient: recipient.unwrap_or_default(),
    });

    let label = match request.get_ref().recipient.as_str() {
        "" => format!("app {app_id}"),
        to => format!("app {app_id} to {to}"),
    };
    add_signature_metadata(
        &mut request,
        &private_key,
        "WithdrawBalance",
        &about(server, &label),
    )?;

    let response = client.withdraw_balance(request).await?;
    let result = response.into_inner();

    if result.success {
        println!("✓ Balance withdrawn successfully");
        println!("  App ID: {}", app_id);
        println!("  Transaction Hash: {}", result.transaction_hash);
        println!("  From: {}", result.from_address);
        println!("  To: {}", result.to_address);
        println!("  Amount: {} Wei", result.amount);
        println!("  Gas Used: {}", result.gas_used);
    } else {
        eprintln!("✗ {}", result.message);
        std::process::exit(1);
    }

    Ok(())
}

fn sign_message(
    private_key_hex: String,
    message: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let private_key_hex = private_key_hex
        .trim_start_matches("0x")
        .trim_start_matches("0X");

    if private_key_hex.len() != 64 {
        eprintln!(
            "✗ Private key must be 32 bytes (64 hex characters), got {}",
            private_key_hex.len()
        );
        std::process::exit(1);
    }

    let private_key = hex::decode(private_key_hex)?;
    let message_bytes = message.as_bytes();

    let signature = tapp_common::app_key::sign_message(&private_key, message_bytes)?;

    println!("✓ Message signed");
    println!("  Message: {}", message);
    println!("  Signature (hex): 0x{}", hex::encode(&signature));
    println!("  Signature (base64): {}", base64::encode(&signature));

    Ok(())
}

fn verify_signature(
    public_key_hex: String,
    message: String,
    signature_hex: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let public_key_hex = public_key_hex
        .trim_start_matches("0x")
        .trim_start_matches("0X");
    let signature_hex = signature_hex
        .trim_start_matches("0x")
        .trim_start_matches("0X");

    if public_key_hex.len() != 128 {
        eprintln!(
            "✗ Public key must be 64 bytes (128 hex characters), got {}",
            public_key_hex.len()
        );
        std::process::exit(1);
    }

    let public_key = hex::decode(public_key_hex)?;
    let signature = hex::decode(signature_hex)?;
    let message_bytes = message.as_bytes();

    let is_valid = tapp_common::app_key::verify_signature(&public_key, message_bytes, &signature)?;

    if is_valid {
        println!("✓ Signature is VALID");
    } else {
        println!("✗ Signature is INVALID");
        std::process::exit(1);
    }

    Ok(())
}

// ─── On-chain command handlers ────────────────────────────────────────────────

async fn fetch_signer_address(
    server: &str,
    app_id: &str,
) -> Result<ethers::types::Address, Box<dyn std::error::Error>> {
    let mut client = create_client(server).await?;
    let key_resp = client
        .get_app_key(Request::new(GetAppKeyRequest {
            app_id: app_id.to_owned(),
            additional_data: vec![],
            kbs_resource_uri: String::new(),
        }))
        .await?
        .into_inner();

    if !key_resp.success {
        return Err(format!("GetAppKey failed: {}", key_resp.message).into());
    }
    if key_resp.eth_address.len() != 20 {
        return Err(format!(
            "Unexpected eth_address length: {}",
            key_resp.eth_address.len()
        )
        .into());
    }
    Ok(ethers::types::Address::from_slice(&key_resp.eth_address))
}

async fn fetch_app_hashes(
    server: &str,
    app_id: &str,
) -> Result<(Vec<u8>, Vec<u8>, Vec<Vec<u8>>), Box<dyn std::error::Error>> {
    use tapp_common::onchain;
    let mut client = create_client(server).await?;
    let info_resp = client
        .get_app_info(Request::new(GetAppInfoRequest {
            app_id: app_id.to_owned(),
        }))
        .await?
        .into_inner();

    if !info_resp.success {
        return Err(format!("GetAppInfo failed: {}", info_resp.message).into());
    }

    let compose_hash = onchain::hex_to_bytes(&info_resp.compose_hash)?;
    let volumes_hash = onchain::combine_map_hashes(&info_resp.volumes_hash);
    let image_hashes = onchain::map_to_bytes_array(&info_resp.image_hash);
    Ok((compose_hash, volumes_hash, image_hashes))
}

/// Decide the per-node override to store on-chain: compare the node's own
/// (compose, volumes) against the app-level defaults read from chain and return empty
/// for whichever matches (so the node inherits the default and follows updateApp).
async fn node_override_hashes(
    rpc_url: &str,
    contract: &str,
    app_id: &str,
    node_compose: Vec<u8>,
    node_volumes: Vec<u8>,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error>> {
    let (app_compose, app_volumes) =
        tapp_common::onchain::get_app_default_hashes(rpc_url, contract, app_id).await?;
    let compose = if node_compose == app_compose {
        Vec::new()
    } else {
        node_compose
    };
    let volumes = if node_volumes == app_volumes {
        Vec::new()
    } else {
        node_volumes
    };
    Ok((compose, volumes))
}

async fn register_onchain(
    server: &str,
    app_id: String,
    rpc_url: String,
    contract: String,
    stake_wei: u128,
    private_key: String,
    tee_url: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    use ethers::types::U256;
    use tapp_common::onchain::OnchainParams;

    let tee_url = node_evidence_url(server, tee_url).await?.0?;
    let (compose_hash, volumes_hash, image_hashes) = fetch_app_hashes(server, &app_id).await?;
    let signer_address = fetch_signer_address(server, &app_id).await?;

    let params = OnchainParams {
        rpc_url,
        contract,
        private_key,
    };
    // compose/volumes become the app-level shared defaults; the first node inherits them.
    let tx = tapp_common::onchain::register_app(
        &params,
        &app_id,
        compose_hash,
        volumes_hash,
        image_hashes,
        signer_address,
        &tee_url,
        U256::from(stake_wei),
    )
    .await?;

    println!("✓ App registered on-chain");
    println!("  App ID: {}", app_id);
    println!("  TEE URL: {}", tee_url);
    println!("  Signer Address: 0x{}", hex::encode(signer_address));
    println!("  Tx Hash: 0x{:x}", tx);

    Ok(())
}

async fn update_onchain(
    server: &str,
    app_id: String,
    rpc_url: String,
    contract: String,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    use tapp_common::onchain::OnchainParams;

    // updates the app-level shared defaults (compose/volumes/images); per-node
    // overrides are updated via update-node-onchain.
    let (compose_hash, volumes_hash, image_hashes) = fetch_app_hashes(server, &app_id).await?;

    let params = OnchainParams {
        rpc_url,
        contract,
        private_key,
    };
    let tx = tapp_common::onchain::update_app(
        &params,
        &app_id,
        compose_hash,
        volumes_hash,
        image_hashes,
    )
    .await?;

    println!("✓ App updated on-chain");
    println!("  App ID: {}", app_id);
    println!("  Tx Hash: 0x{:x}", tx);

    Ok(())
}

async fn add_node_onchain(
    server: &str,
    app_id: String,
    rpc_url: String,
    contract: String,
    stake_wei: u128,
    private_key: String,
    signer_arg: Option<String>,
    tee_url_arg: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    use ethers::types::{Address, U256};
    use std::str::FromStr;
    use tapp_common::onchain::OnchainParams;

    let (signer, tee_url) = if let Some(addr) = signer_arg {
        let parsed = Address::from_str(addr.trim_start_matches("0x"))
            .map_err(|_| format!("Invalid signer address: {}", addr))?;
        (
            parsed,
            node_evidence_url(server, tee_url_arg.as_deref()).await?,
        )
    } else {
        let fetched = fetch_signer_address(server, &app_id).await?;
        (
            fetched,
            node_evidence_url(server, tee_url_arg.as_deref()).await?,
        )
    };
    let tee_url = tee_url.0?;

    // This node's own compose/volumes (fetched from the node being added). Store a
    // per-node override only when it differs from the app-level default; otherwise
    // pass empty so the node inherits the default (and follows future updateApp).
    let (node_compose, node_volumes, _image_hashes) = fetch_app_hashes(server, &app_id).await?;
    let (compose_hash, volumes_hash) =
        node_override_hashes(&rpc_url, &contract, &app_id, node_compose, node_volumes).await?;

    let params = OnchainParams {
        rpc_url,
        contract,
        private_key,
    };
    let tx = tapp_common::onchain::add_node(
        &params,
        &app_id,
        signer,
        &tee_url,
        compose_hash,
        volumes_hash,
        U256::from(stake_wei),
    )
    .await?;

    println!("✓ Node added on-chain");
    println!("  App ID: {}", app_id);
    println!("  Signer Address: 0x{:x}", signer);
    println!("  TEE URL: {}", tee_url);
    println!("  Tx Hash: 0x{:x}", tx);

    Ok(())
}

async fn remove_node_onchain(
    server: &str,
    app_id: String,
    rpc_url: String,
    contract: String,
    private_key: String,
    signer_address: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    use tapp_common::onchain::OnchainParams;

    let signer = if let Some(addr) = signer_address {
        addr.trim_start_matches("0x")
            .parse::<ethers::types::Address>()?
    } else {
        fetch_signer_address(server, &app_id).await?
    };

    let params = OnchainParams {
        rpc_url,
        contract,
        private_key,
    };
    let tx = tapp_common::onchain::remove_node(&params, &app_id, signer).await?;

    println!("✓ Node removal initiated on-chain");
    println!("  App ID: {}", app_id);
    println!("  Signer Address: 0x{}", hex::encode(signer));
    println!("  Tx Hash: 0x{:x}", tx);
    println!("  (stake locked; run withdraw after the lock period)");

    Ok(())
}

/// The node on chain that a drifted signer is replacing.
///
/// A restart re-derives the signer, so the address on chain belongs to an instance that no
/// longer exists — and cannot be asked what it was. Only the chain still knows, which is why
/// this reads the node list rather than the server.
///
/// With one node there is nothing to guess. With several, which one died is not knowable from
/// here: they share an app and may share a teeUrl, and picking wrong moves the wrong stake.
/// So the caller is told to say, rather than a guess being made on their behalf.
async fn node_being_replaced(
    rpc_url: &str,
    contract: &str,
    app_id: &str,
    new_signer: ethers::types::Address,
    stated: Option<ethers::types::Address>,
) -> Result<Option<ethers::types::Address>, Box<dyn std::error::Error>> {
    let nodes = tapp_common::onchain::get_node_list(rpc_url, contract, app_id).await?;
    pick_replaced_node(&nodes, new_signer, app_id, stated).map_err(Into::into)
}

/// The rule, kept apart from fetching so it can be tested: of the nodes on chain, which one
/// is this signer replacing?
///
/// `stated` is the caller's own answer. It settles the case inference cannot — several nodes,
/// where guessing would move someone else's stake — and is checked rather than trusted: an
/// address that is not currently a node is refused. That is the whole value of asking. A
/// mistyped or already-replaced signer would otherwise fall through to adding a node the
/// operator never asked for, which is exactly the outcome they used the flag to avoid.
fn pick_replaced_node(
    nodes: &[ethers::types::Address],
    new_signer: ethers::types::Address,
    app_id: &str,
    stated: Option<ethers::types::Address>,
) -> Result<Option<ethers::types::Address>, String> {
    let others: Vec<_> = nodes.iter().copied().filter(|n| *n != new_signer).collect();

    if let Some(old) = stated {
        if old == new_signer {
            return Err(format!(
                "--old-signer 0x{:x} is this node's current signer; there is nothing to replace",
                old
            ));
        }
        if !others.contains(&old) {
            return Err(format!(
                "--old-signer 0x{:x} is not a node of app {}{}",
                old,
                app_id,
                if others.is_empty() {
                    " (it has no other nodes)".to_string()
                } else {
                    format!(
                        " (its nodes are {})",
                        others
                            .iter()
                            .map(|a| format!("0x{:x}", a))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            ));
        }
        return Ok(Some(old));
    }

    match others.len() {
        0 => Ok(None),
        1 => Ok(Some(others[0])),
        _ => Err(format!(
            "app {} has {} other nodes on chain ({}); pass --old-signer to say which one \
             this replaces",
            app_id,
            others.len(),
            others
                .iter()
                .map(|a| format!("0x{:x}", a))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

async fn update_node_onchain(
    server: &str,
    app_id: String,
    rpc_url: String,
    contract: String,
    private_key: String,
    old_signer_arg: Option<String>,
    new_signer_arg: Option<String>,
    tee_url_arg: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    use ethers::types::Address;
    use std::str::FromStr;
    use tapp_common::onchain::OnchainParams;

    let (new_signer, tee_url) = if let Some(addr) = new_signer_arg {
        let parsed = Address::from_str(addr.trim_start_matches("0x"))
            .map_err(|_| format!("Invalid new signer address: {}", addr))?;
        (
            parsed,
            node_evidence_url(server, tee_url_arg.as_deref()).await?,
        )
    } else {
        let fetched = fetch_signer_address(server, &app_id).await?;
        (
            fetched,
            node_evidence_url(server, tee_url_arg.as_deref()).await?,
        )
    };
    let (derived_tee_url, tls_listener) = tee_url;
    let explicit_tee_url = tee_url_arg.is_some();

    // `--server` names the node that is *taking over* — that is where the new signer is read
    // from. The one being replaced is dead by definition after a restart, so asking the same
    // server for it would return the new signer and updateNode would revert with "old node
    // not found": the only case where the default worked was the one where nothing needed
    // changing.
    let stated = match old_signer_arg {
        Some(addr) => Some(
            Address::from_str(addr.trim_start_matches("0x"))
                .map_err(|_| format!("Invalid old signer address: {}", addr))?,
        ),
        None => None,
    };
    // Both the stated and the inferred address go through the same check. A stated one used
    // to be taken on trust and only found wrong when the contract reverted with "old node not
    // found" — a paid-for round trip to learn something the node list already said.
    // A signer that is already a node is not replacing anyone: its own record is rewritten
    // in place (old == new, which the contract allows) — how a teeUrl moves, e.g. to the
    // node's :50052 listener. Treating it as a replacement used to answer "nothing to
    // update" for a one-node app, and pick ANOTHER node to replace in a two-node one.
    let nodes = tapp_common::onchain::get_node_list(&rpc_url, &contract, &app_id).await?;
    let in_place = stated.is_none() && nodes.contains(&new_signer);
    let old_signer_addr = if in_place {
        new_signer
    } else {
        match node_being_replaced(&rpc_url, &contract, &app_id, new_signer, stated).await? {
            Some(old) => old,
            None => {
                println!(
                    "✓ Nothing to update: 0x{:x} is already the only node on chain for {}",
                    new_signer, app_id
                );
                return Ok(());
            }
        }
    };

    // The slot's recorded teeUrl stays unless --tee-url says otherwise (or it is the legacy
    // plaintext form), the same rule as start-app --register-onchain.
    let (cur_url, cur_compose, cur_volumes) =
        tapp_common::onchain::get_node(&rpc_url, &contract, &app_id, old_signer_addr).await?;
    // Explicit: as given (validated already). In place: the record, legacy form migrated.
    // A replacement: the replaced slot's record unless another machine answers there.
    let tee_url = if explicit_tee_url {
        derived_tee_url?
    } else if in_place {
        kept_tee_url(&cur_url, tls_listener)
    } else {
        tee_url_for_replacement(
            kept_tee_url(&cur_url, tls_listener),
            &derived_tee_url,
            false,
            &app_id,
            new_signer,
        )
        .await?
    };

    // refresh this node's compose/volumes from its server; store as a per-node override
    // only when it differs from the app-level default (else empty = inherit).
    let (node_compose, node_volumes, _image_hashes) = fetch_app_hashes(server, &app_id).await?;
    if in_place && cur_url == tee_url && cur_compose == node_compose && cur_volumes == node_volumes
    {
        println!(
            "✓ Nothing to update: this node's record already matches (teeUrl {})",
            cur_url
        );
        return Ok(());
    }
    if cur_url != tee_url {
        println!("  teeUrl: {} -> {}", cur_url, tee_url);
    }
    let (compose_hash, volumes_hash) =
        node_override_hashes(&rpc_url, &contract, &app_id, node_compose, node_volumes).await?;

    let params = OnchainParams {
        rpc_url,
        contract,
        private_key,
    };
    let tx = tapp_common::onchain::update_node(
        &params,
        &app_id,
        old_signer_addr,
        new_signer,
        tee_url.clone(),
        compose_hash,
        volumes_hash,
    )
    .await?;

    println!("✓ Node updated on-chain");
    println!("  App ID: {}", app_id);
    println!("  Old Signer: 0x{:x}", old_signer_addr);
    println!("  New Signer: 0x{:x}", new_signer);
    println!("  TEE URL: {}", tee_url);
    println!("  Tx Hash: 0x{:x}", tx);

    Ok(())
}

async fn withdraw_onchain(
    rpc_url: String,
    contract: String,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    use tapp_common::onchain::{self, OnchainParams};

    let params = OnchainParams {
        rpc_url,
        contract,
        private_key,
    };
    let tx = onchain::withdraw(&params).await?;

    println!("✓ Stake withdrawn");
    println!("  Tx Hash: 0x{:x}", tx);

    Ok(())
}

async fn authorize_invalidator_onchain(
    app_id: String,
    rpc_url: String,
    contract: String,
    invalidator: String,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    use ethers::types::Address;
    use std::str::FromStr;
    use tapp_common::onchain::{self, OnchainParams};

    let invalidator_addr = Address::from_str(invalidator.trim_start_matches("0x"))
        .map_err(|_| format!("Invalid invalidator address: {}", invalidator))?;

    let params = OnchainParams {
        rpc_url,
        contract,
        private_key,
    };
    let tx = onchain::authorize_invalidator(&params, &app_id, invalidator_addr).await?;

    println!("✓ Invalidator authorized");
    println!("  App ID: {}", app_id);
    println!("  Invalidator: 0x{:x}", invalidator_addr);
    println!("  Tx Hash: 0x{:x}", tx);

    Ok(())
}

async fn revoke_invalidator_onchain(
    app_id: String,
    rpc_url: String,
    contract: String,
    invalidator: String,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    use ethers::types::Address;
    use std::str::FromStr;
    use tapp_common::onchain::{self, OnchainParams};

    let invalidator_addr = Address::from_str(invalidator.trim_start_matches("0x"))
        .map_err(|_| format!("Invalid invalidator address: {}", invalidator))?;

    let params = OnchainParams {
        rpc_url,
        contract,
        private_key,
    };
    let tx = onchain::revoke_invalidator(&params, &app_id, invalidator_addr).await?;

    println!("✓ Invalidator revoked");
    println!("  App ID: {}", app_id);
    println!("  Invalidator: 0x{:x}", invalidator_addr);
    println!("  Tx Hash: 0x{:x}", tx);

    Ok(())
}

fn wallet_address(private_key: &str) -> Result<ethers::types::Address, Box<dyn std::error::Error>> {
    use ethers::signers::Signer;
    if let tapp_common::external_signer::Signer::External(a) =
        tapp_common::external_signer::Signer::parse(private_key)?
    {
        return Ok(a);
    }
    let key_bytes = hex::decode(private_key.trim_start_matches("0x"))
        .map_err(|e| format!("Invalid private key: {}", e))?;
    let wallet = ethers::signers::LocalWallet::from_bytes(&key_bytes)
        .map_err(|e| format!("Invalid private key: {}", e))?;
    Ok(wallet.address())
}

async fn transfer_app_ownership_onchain(
    app_id: String,
    rpc_url: String,
    contract: String,
    new_owner: Option<String>,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    use ethers::types::Address;
    use tapp_common::onchain::{self, OnchainParams};

    let nominee = match &new_owner {
        Some(a) => a
            .parse::<Address>()
            .map_err(|_| format!("Invalid address: {}", a))?,
        None => Address::zero(),
    };
    // Checked here so a wrong key fails with a sentence instead of a bare revert.
    let me = wallet_address(&private_key)?;
    let owner = onchain::get_app_owner(&rpc_url, &contract, &app_id).await?;
    if owner == Address::zero() {
        return Err(format!("App {} is not registered on this registry", app_id).into());
    }
    if owner != me {
        return Err(format!(
            "App {} is owned by 0x{:x}; the provided key is 0x{:x}",
            app_id, owner, me
        )
        .into());
    }

    let params = OnchainParams {
        rpc_url,
        contract,
        private_key,
    };
    let tx = onchain::transfer_app_ownership(&params, &app_id, nominee).await?;
    if nominee == Address::zero() {
        println!(
            "✓ Nomination cancelled — 0x{:x} remains the owner of {}",
            me, app_id
        );
    } else {
        println!("✓ Nominated 0x{:x} as owner of {}", nominee, app_id);
        println!("  Owner (unchanged until accepted): 0x{:x}", me);
        println!("  Next: the nominee runs accept-app-ownership with its own key");
    }
    println!("  Tx Hash: 0x{:x}", tx);
    Ok(())
}

async fn accept_app_ownership_onchain(
    app_id: String,
    rpc_url: String,
    contract: String,
    private_key: String,
) -> Result<(), Box<dyn std::error::Error>> {
    use ethers::types::Address;
    use tapp_common::onchain::{self, OnchainParams};

    let me = wallet_address(&private_key)?;
    let pending = onchain::get_pending_app_owner(&rpc_url, &contract, &app_id).await?;
    if pending == Address::zero() {
        return Err(format!("No ownership transfer is pending for {}", app_id).into());
    }
    if pending != me {
        return Err(format!(
            "The nominee for {} is 0x{:x}; the provided key is 0x{:x}",
            app_id, pending, me
        )
        .into());
    }
    let previous = onchain::get_app_owner(&rpc_url, &contract, &app_id).await?;

    let params = OnchainParams {
        rpc_url,
        contract,
        private_key,
    };
    let tx = onchain::accept_app_ownership(&params, &app_id).await?;
    println!("✓ Ownership of {} transferred", app_id);
    println!("  Previous owner: 0x{:x}", previous);
    println!("  Owner:          0x{:x}", me);
    println!("  Tx Hash: 0x{:x}", tx);
    Ok(())
}

/// Whether a tapp-server of this version verifies body-bound signatures
/// (>= 0.9.0). An unreadable version is treated as "no": the caller refuses
/// rather than guesses.
fn reads_body_bound_signatures(version: &str) -> bool {
    let mut parts = version.trim().trim_start_matches('v').split('.');
    let major: u64 = match parts.next().and_then(|p| p.parse().ok()) {
        Some(m) => m,
        None => return false,
    };
    let minor: u64 = parts
        .next()
        .and_then(|p| p.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|p| p.parse().ok())
        .unwrap_or(0);
    major > 0 || minor >= 9
}

/// The message a request is signed over.
///
/// Body-bound (default, tapp-server >= 0.9.0): `Method:0x<sha256(body)>:timestamp`,
/// where body is the encoded protobuf request — exactly the bytes tonic puts on
/// the wire, so the server hashes what it received and any change in flight
/// breaks the signature. Legacy (`--legacy-sign`, for older servers):
/// `Method:timestamp`, which authorises the method with ANY body.
fn sign_message_for<T: prost::Message>(
    request: &Request<T>,
    method_name: &str,
    timestamp: i64,
    legacy: bool,
) -> String {
    if legacy {
        format!("{}:{}", method_name, timestamp)
    } else {
        use sha2::Digest;
        let body_hash = sha2::Sha256::digest(request.get_ref().encode_to_vec());
        format!("{}:0x{}:{}", method_name, hex::encode(body_hash), timestamp)
    }
}

/// What a request is for, after its method, as whoever signs it is shown: `subject` (the app,
/// say) on the node. The signed line itself is a hash, so this is all a holder or a Fordefi
/// approver has to tell one request from another.
fn about(server: &str, subject: &str) -> String {
    let node = server
        .parse::<http::Uri>()
        .ok()
        .and_then(|u| u.host().map(str::to_string))
        .unwrap_or_else(|| server.to_string());
    if subject.is_empty() {
        format!("on {node}")
    } else {
        format!("{subject} on {node}")
    }
}

/// Sign `request` as `method_name`. `about` (see [`about`]) is shown to an external signer
/// beside the method; it is not signed.
fn add_signature_metadata<T: prost::Message>(
    request: &mut Request<T>,
    private_key_hex: &str,
    method_name: &str,
    about: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use k256::ecdsa::{signature::hazmat::PrehashSigner, RecoveryId, Signature, SigningKey};
    use sha3::{Digest, Keccak256};
    use tapp_common::external_signer::{self, Signer as KeySigner};

    let legacy = *LEGACY_SIGN.get().unwrap_or(&false);
    if let KeySigner::External(address) = KeySigner::parse(private_key_hex)? {
        let what = format!("{method_name} {about}");
        // The server accepts a signature up to 600s either side of its timestamp. One that
        // comes back later is asked for again over a fresh timestamp — same request, nothing
        // sent yet — rather than ending a multi-step command half-way.
        loop {
            let timestamp = chrono::Utc::now().timestamp();
            let message = sign_message_for(request, method_name, timestamp, legacy);
            match external_signer::request_signature(
                &address,
                &message,
                what.trim_end(),
                Some(timestamp + 600),
            ) {
                Ok(sig) => return attach_signature(request, &hex::encode(sig), timestamp, legacy),
                Err(e) if e.downcast_ref::<external_signer::Expired>().is_some() => {
                    eprintln!("  ✗ that signature came after its deadline; here is a new message for the same request");
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    let private_key_hex = private_key_hex
        .trim_start_matches("0x")
        .trim_start_matches("0X");

    if private_key_hex.len() != 64 {
        eprintln!(
            "✗ Private key must be 32 bytes (64 hex characters), got {}",
            private_key_hex.len()
        );
        std::process::exit(1);
    }

    let private_key = hex::decode(private_key_hex)?;
    let timestamp = chrono::Utc::now().timestamp();

    let message = sign_message_for(request, method_name, timestamp, legacy);

    // Build Ethereum signed message hash (EIP-191) - same as Python's encode_defunct
    // Format: keccak256("\x19Ethereum Signed Message:\n" + len(message) + message)
    let prefix = format!("\x19Ethereum Signed Message:\n{}", message.len());
    let mut hasher = Keccak256::new();
    hasher.update(prefix.as_bytes());
    hasher.update(message.as_bytes());
    let message_hash: [u8; 32] = hasher.finalize().into();

    // Sign the message hash with recovery ID (same as Python's sign_message)
    let signing_key =
        SigningKey::from_slice(&private_key).map_err(|e| format!("Invalid private key: {}", e))?;

    // Sign the prehashed message and try both recovery IDs to find the correct one
    let (signature, recovery_id) = signing_key
        .sign_prehash_recoverable(&message_hash)
        .map_err(|e| format!("Failed to sign message: {}", e))?;

    // Convert to bytes: r (32 bytes) || s (32 bytes) || v (1 byte)
    // Ethereum format: 65 bytes total
    let mut sig_bytes = signature.to_bytes().to_vec();

    // Append recovery ID as v (27 or 28 for legacy format)
    // Ethereum uses v = recovery_id + 27
    // RecoveryId::to_byte() returns 0 or 1
    let v = recovery_id.to_byte() + 27;
    sig_bytes.push(v);

    attach_signature(request, &hex::encode(&sig_bytes), timestamp, legacy)
}

fn attach_signature<T>(
    request: &mut Request<T>,
    signature_hex: &str,
    timestamp: i64,
    legacy: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    request
        .metadata_mut()
        .insert("x-signature", MetadataValue::try_from(signature_hex)?);
    request.metadata_mut().insert(
        "x-timestamp",
        MetadataValue::try_from(timestamp.to_string())?,
    );
    if !legacy {
        request
            .metadata_mut()
            .insert("x-signature-version", MetadataValue::from_static("2"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    /// Beside the method, a signer is shown what the request is for: the app, if any, and
    /// the node by its host.
    #[test]
    fn a_signature_request_names_the_app_and_the_node() {
        assert_eq!(
            about("https://35.222.55.79:50052", "app my-app"),
            "app my-app on 35.222.55.79"
        );
        assert_eq!(about("http://127.0.0.1:50051", ""), "on 127.0.0.1");
        assert_eq!(about("/run/tapp/tapp.sock", ""), "on /run/tapp/tapp.sock");
    }

    /// A StartApp signed before the last registry call is sent only while the server's
    /// window still has room for it; otherwise it is signed again.
    #[test]
    fn a_start_signed_ahead_is_sent_only_while_the_server_takes_it() {
        let now = chrono::Utc::now().timestamp();
        let mut request = Request::new(StartAppRequest::default());
        assert!(!signature_still_fresh(&request, 30), "not signed");
        attach_signature(&mut request, "00", now - 500, false).unwrap();
        assert!(signature_still_fresh(&request, 30));
        attach_signature(&mut request, "00", now - 580, false).unwrap();
        assert!(!signature_still_fresh(&request, 30));
    }

    /// With --external-signer the CLI never holds a key: the owner address it acts as is the
    /// one given, which is what claim-config and the on-chain commands compare against.
    #[test]
    fn an_external_signer_acts_as_the_address_given() {
        let a: ethers::types::Address = "0x1E524e3a3Ef3Af6F62b2732015b216A8c6ce05cd"
            .parse()
            .unwrap();
        let value = tapp_common::external_signer::as_key_value(&a);
        assert_eq!(wallet_address(&value).unwrap(), a);
        // A key still derives its own address.
        let key = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
        assert_eq!(
            format!("{:#x}", wallet_address(key).unwrap()),
            "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
        );
    }

    #[test]
    fn only_0_9_and_later_read_body_bound_signatures() {
        for v in ["0.9.0", "0.9.3", "0.10.0", "1.0.0", "v0.9.0", "0.9.0-rc1"] {
            assert!(reads_body_bound_signatures(v), "{v}");
        }
        // Unknown or unreadable is "no" — the claim is refused, not guessed.
        for v in ["0.8.0", "0.8.9", "0.6.0", "", "unknown", "x.y"] {
            assert!(!reads_body_bound_signatures(v), "{v}");
        }
    }

    // ─── plan_chain_sync ──────────────────────────────────────────────────────

    mod chain_sync {
        use super::super::*;
        use ethers::types::Address;

        fn a(n: u64) -> Address {
            Address::from_low_u64_be(n)
        }
        fn deployed(compose: &[u8], volumes: &[u8], images: &[&[u8]]) -> Deployed {
            Deployed {
                compose: compose.to_vec(),
                volumes: volumes.to_vec(),
                images: images.iter().map(|i| i.to_vec()).collect(),
                tee_url: Ok("https://me:50052".into()),
                explicit_tee_url: false,
                tls_listener: true,
            }
        }
        /// An app declaring compose `c`, mount files `v`, image `img`, with `nodes`.
        fn app(c: &[u8], v: &[u8], img: &[u8], nodes: &[u64]) -> ChainApp {
            ChainApp {
                app_compose: c.to_vec(),
                app_volumes: v.to_vec(),
                app_images: vec![img.to_vec()],
                nodes: nodes.iter().map(|n| a(*n)).collect(),
                this_node: None,
                tee_urls: nodes
                    .iter()
                    .map(|n| (a(*n), format!("https://n{}.example:50052", n)))
                    .collect(),
            }
        }
        fn with_this_node(mut chain: ChainApp, compose: &[u8], volumes: &[u8]) -> ChainApp {
            chain.this_node = Some(NodeOnChain {
                tee_url: "https://me:50052".into(),
                compose: compose.to_vec(),
                volumes: volumes.to_vec(),
            });
            chain
        }
        fn plan(chain: Option<&ChainApp>, d: &Deployed, me: u64) -> Vec<SyncStep> {
            plan_chain_sync(chain, d, a(me), None, false, "app").unwrap()
        }

        #[test]
        fn a_recorded_tee_url_is_kept_unless_told_otherwise() {
            // Recorded as a DNS name; this run comes from inside the VPC, so the URL
            // derived from --server is a private address. Without --tee-url the record
            // must not move — outside verifiers would be pointed at the private address.
            let mut chain = existing(app(b"c", b"v", b"img", &[1]), b"c", b"v");
            chain.this_node.as_mut().unwrap().tee_url = "https://node.example.com:50052".into();
            let mut d = deployed(b"c", b"v", &[b"img"]);
            d.tee_url = Ok("https://10.0.0.5:50052".into());
            assert!(plan(Some(&chain), &d, 1).is_empty());

            // Saying so moves it.
            d.explicit_tee_url = true;
            assert_eq!(
                plan(Some(&chain), &d, 1),
                vec![SyncStep::RefreshNode {
                    tee_url: "https://10.0.0.5:50052".into(),
                    compose_override: none(),
                    volumes_override: none(),
                }]
            );
        }

        #[test]
        fn a_replacement_keeps_the_slots_tee_url_and_migrates_only_the_legacy_form() {
            let mut chain = app(b"c", b"v", b"img", &[7]);
            let mut d = deployed(b"c", b"v", &[b"img"]);
            d.tee_url = Ok("https://10.0.0.5:50052".into());
            // A chosen URL stays with the slot.
            assert!(matches!(
                &plan(Some(&chain), &d, 1)[..],
                [SyncStep::ReplaceNode { tee_url, .. }] if tee_url == "https://n7.example:50052"
            ));
            // The legacy plaintext form moves to the same host's TLS listener ...
            chain.tee_urls.insert(a(7), "http://34.1.2.3:50051".into());
            assert!(matches!(
                &plan(Some(&chain), &d, 1)[..],
                [SyncStep::ReplaceNode { tee_url, .. }] if tee_url == "https://34.1.2.3:50052"
            ));
            // ... but only when this node serves it.
            d.tls_listener = false;
            assert!(matches!(
                &plan(Some(&chain), &d, 1)[..],
                [SyncStep::ReplaceNode { tee_url, .. }] if tee_url == "http://34.1.2.3:50051"
            ));
        }

        #[test]
        fn a_server_on_this_machine_fails_only_a_new_record() {
            // Redeploying from the node itself (--server http://127.0.0.1:50051) keeps the
            // recorded teeUrl, so nothing needs deriving ...
            let chain = existing(app(b"c", b"v", b"img", &[1]), b"c", b"v");
            let mut d = deployed(b"c2", b"v", &[b"img"]);
            d.tee_url = Err("--server is reached locally".into());
            assert!(plan_chain_sync(Some(&chain), &d, a(1), None, false, "app").is_ok());
            // ... but a registration has nothing to keep, and says so.
            assert!(plan_chain_sync(None, &d, a(1), None, false, "app").is_err());
            assert!(plan_chain_sync(
                Some(&app(b"c", b"v", b"img", &[7])),
                &d,
                a(1),
                None,
                true,
                "app"
            )
            .is_err());
        }

        #[test]
        fn only_the_exact_legacy_form_is_migrated() {
            assert_eq!(
                migrate_legacy_tee_url("http://34.1.2.3:50051").as_deref(),
                Some("https://34.1.2.3:50052")
            );
            assert_eq!(
                migrate_legacy_tee_url("http://node.example:50051/").as_deref(),
                Some("https://node.example:50052")
            );
            for kept in [
                "https://node.example:50052",
                "http://node.example:8080",
                "https://front.example",
                "http://node.example",
            ] {
                assert_eq!(migrate_legacy_tee_url(kept), None, "{kept}");
            }
        }

        #[test]
        fn a_node_whose_tee_url_moved_rewrites_only_that() {
            // Same code, recorded at the old plaintext port: the record moves to where the
            // scan will now find the node, and nothing else changes.
            let mut chain = existing(app(b"c", b"v", b"img", &[1]), b"c", b"v");
            chain.this_node.as_mut().unwrap().tee_url = "http://me:50051".into();
            assert_eq!(
                plan(Some(&chain), &deployed(b"c", b"v", &[b"img"]), 1),
                vec![SyncStep::RefreshNode {
                    tee_url: "https://me:50052".into(),
                    compose_override: none(),
                    volumes_override: none(),
                }]
            );
            // Already there: nothing to send.
            let chain = existing(app(b"c", b"v", b"img", &[1]), b"c", b"v");
            assert!(plan(Some(&chain), &deployed(b"c", b"v", &[b"img"]), 1).is_empty());
        }

        fn none() -> Vec<u8> {
            vec![]
        }
        fn existing(chain: ChainApp, compose: &[u8], volumes: &[u8]) -> ChainApp {
            with_this_node(chain, compose, volumes)
        }
        fn refresh(compose_override: &[u8], volumes_override: &[u8]) -> SyncStep {
            SyncStep::RefreshNode {
                tee_url: "https://me:50052".into(),
                compose_override: compose_override.to_vec(),
                volumes_override: volumes_override.to_vec(),
            }
        }

        #[test]
        fn first_deploy_registers() {
            assert_eq!(
                plan(None, &deployed(b"c", b"v", &[b"i"]), 1),
                vec![SyncStep::RegisterApp {
                    tee_url: "https://me:50052".into()
                }]
            );
        }

        #[test]
        fn a_restart_replaces_the_only_node_and_touches_nothing_else() {
            let chain = app(b"c", b"v", b"i", &[7]);
            assert_eq!(
                plan(Some(&chain), &deployed(b"c", b"v", &[b"i"]), 1),
                vec![SyncStep::ReplaceNode {
                    old: a(7),
                    tee_url: "https://n7.example:50052".into(),
                    compose_override: none(),
                    volumes_override: none()
                }]
            );
        }

        #[test]
        fn a_redeploy_that_changes_nothing_writes_nothing() {
            let chain = existing(app(b"c", b"v", b"i", &[1]), b"c", b"v");
            assert!(plan(Some(&chain), &deployed(b"c", b"v", &[b"i"]), 1).is_empty());
        }

        // ── single-node app: the app declaration IS the node's code ──────────

        #[test]
        fn single_node_new_code_updates_the_app_declaration_and_the_node() {
            let chain = existing(app(b"c1", b"v", b"i1", &[1]), b"c1", b"v");
            assert_eq!(
                plan(Some(&chain), &deployed(b"c2", b"v", &[b"i2"]), 1),
                vec![
                    SyncStep::UpdateAppCode {
                        keep_volumes: b"v".to_vec()
                    },
                    refresh(b"", b"")
                ]
            );
        }

        #[test]
        fn single_node_new_image_alone_updates_the_app_declaration() {
            let chain = existing(app(b"c", b"v", b"i1", &[1]), b"c", b"v");
            assert_eq!(
                plan(Some(&chain), &deployed(b"c", b"v", &[b"i2"]), 1),
                vec![
                    SyncStep::UpdateAppCode {
                        keep_volumes: b"v".to_vec()
                    },
                    refresh(b"", b"")
                ]
            );
        }

        /// The review's case: a rolling upgrade left a raw override c2 on the node,
        /// update-onchain then moved the default onto c2, so getNode shows the
        /// node "following" c2 — the override is invisible. Upgrading the now
        /// single node to c3 must still clear it, or it keeps pinning c2.
        #[test]
        fn an_invisible_override_is_cleared_when_the_app_moves() {
            let chain = existing(app(b"c2", b"v", b"i", &[1]), b"c2", b"v");
            assert_eq!(
                plan(Some(&chain), &deployed(b"c3", b"v", &[b"i"]), 1),
                vec![
                    SyncStep::UpdateAppCode {
                        keep_volumes: b"v".to_vec()
                    },
                    refresh(b"", b"")
                ]
            );
        }

        #[test]
        fn single_node_restart_with_new_code_updates_the_app_and_replaces_the_node() {
            let chain = app(b"c1", b"v", b"i", &[7]);
            assert_eq!(
                plan(Some(&chain), &deployed(b"c2", b"v", &[b"i"]), 1),
                vec![
                    SyncStep::UpdateAppCode {
                        keep_volumes: b"v".to_vec()
                    },
                    SyncStep::ReplaceNode {
                        old: a(7),
                        tee_url: "https://n7.example:50052".into(),
                        compose_override: none(),
                        volumes_override: none()
                    },
                ]
            );
        }

        /// An override left by older tooling on a single-node app is folded into
        /// the app declaration and cleared.
        #[test]
        fn single_node_upgrade_on_a_pinned_node_updates_the_app_and_unpins() {
            let chain = existing(app(b"c1", b"v", b"i", &[1]), b"pinned", b"v");
            assert_eq!(
                plan(Some(&chain), &deployed(b"c2", b"v", &[b"i"]), 1),
                vec![
                    SyncStep::UpdateAppCode {
                        keep_volumes: b"v".to_vec()
                    },
                    refresh(b"", b"")
                ]
            );
        }

        #[test]
        fn image_order_alone_is_not_a_change() {
            let mut chain = existing(app(b"c", b"v", b"x", &[1]), b"c", b"v");
            chain.app_images = vec![b"b".to_vec(), b"a".to_vec()];
            assert!(plan(Some(&chain), &deployed(b"c", b"v", &[b"a", b"b"]), 1).is_empty());
        }

        // ── multi-node app: each node records its own code ───────────────────

        /// Rolling upgrade, first node: its own record moves to c2; the app
        /// declaration — the other nodes' record — does not.
        #[test]
        fn upgrading_one_node_of_several_records_it_on_that_node_only() {
            let chain = existing(app(b"c1", b"v", b"i", &[1, 2, 3]), b"c1", b"v");
            assert_eq!(
                plan(Some(&chain), &deployed(b"c2", b"v", &[b"i"]), 1),
                vec![refresh(b"c2", b"")]
            );
        }

        #[test]
        fn redeploying_what_a_node_already_records_writes_nothing() {
            let chain = existing(app(b"c1", b"v", b"i", &[1, 2]), b"c2", b"v");
            assert!(plan(Some(&chain), &deployed(b"c2", b"v", &[b"i"]), 1).is_empty());
        }

        /// A node that recorded its own code goes back to following the app when it
        /// is redeployed with the app's code again.
        #[test]
        fn returning_to_the_app_code_clears_the_nodes_own_record() {
            let chain = existing(app(b"c1", b"v", b"i", &[1, 2]), b"c2", b"v");
            assert_eq!(
                plan(Some(&chain), &deployed(b"c1", b"v", &[b"i"]), 1),
                vec![refresh(b"", b"")]
            );
        }

        #[test]
        fn new_images_on_one_of_several_nodes_are_reported_not_written() {
            let chain = existing(app(b"c", b"v", b"i1", &[1, 2]), b"c", b"v");
            assert_eq!(
                plan(Some(&chain), &deployed(b"c", b"v", &[b"i2"]), 1),
                vec![SyncStep::ImagesDifferFromApp]
            );
        }

        /// KMS-style: same code, this node's own kms.toml.
        #[test]
        fn a_node_specific_mount_file_is_the_nodes_own_record() {
            let chain = app(b"c", b"toml-1", b"i", &[7, 8]);
            let d = deployed(b"c", b"toml-2", &[b"i"]);
            let steps = plan_chain_sync(Some(&chain), &d, a(2), Some(a(8)), false, "app").unwrap();
            assert_eq!(
                steps,
                vec![SyncStep::ReplaceNode {
                    old: a(8),
                    tee_url: "https://n8.example:50052".into(),
                    compose_override: none(),
                    volumes_override: b"toml-2".to_vec()
                }]
            );
        }

        #[test]
        fn redeploying_a_node_with_its_own_mount_file_writes_nothing() {
            let chain = existing(app(b"c", b"toml-1", b"i", &[1, 2]), b"c", b"toml-2");
            assert!(plan(Some(&chain), &deployed(b"c", b"toml-2", &[b"i"]), 2).is_empty());
        }

        #[test]
        fn replacing_a_node_of_several_with_new_code_records_it_on_the_new_node() {
            let chain = app(b"c1", b"v", b"i", &[7, 8]);
            let steps = plan_chain_sync(
                Some(&chain),
                &deployed(b"c2", b"v", &[b"i"]),
                a(1),
                Some(a(7)),
                false,
                "app",
            )
            .unwrap();
            assert_eq!(
                steps,
                vec![SyncStep::ReplaceNode {
                    old: a(7),
                    tee_url: "https://n7.example:50052".into(),
                    compose_override: b"c2".to_vec(),
                    volumes_override: none()
                }]
            );
        }

        // ── signer handling ──────────────────────────────────────────────────

        /// The trap this flag exists for: with one node on chain, a new signer is
        /// read as its replacement unless the operator says "add". Adding makes
        /// the app multi-node, so new code is the new node's own record.
        #[test]
        fn add_node_scales_out_and_never_moves_the_app_declaration() {
            let chain = app(b"c1", b"v", b"i", &[7]);
            let steps = plan_chain_sync(
                Some(&chain),
                &deployed(b"c2", b"v", &[b"i"]),
                a(1),
                None,
                true,
                "app",
            )
            .unwrap();
            assert_eq!(
                steps,
                vec![SyncStep::AddNode {
                    tee_url: "https://me:50052".into(),
                    compose_override: b"c2".to_vec(),
                    volumes_override: none()
                }]
            );
        }

        #[test]
        fn several_nodes_and_no_old_signer_adds_rather_than_guesses() {
            let chain = app(b"c", b"v", b"i", &[7, 8]);
            assert_eq!(
                plan(Some(&chain), &deployed(b"c", b"v", &[b"i"]), 1),
                vec![SyncStep::AddNode {
                    tee_url: "https://me:50052".into(),
                    compose_override: none(),
                    volumes_override: none()
                }]
            );
        }

        #[test]
        fn an_old_signer_that_is_not_a_node_is_an_error() {
            let chain = app(b"c", b"v", b"i", &[7, 8]);
            assert!(plan_chain_sync(
                Some(&chain),
                &deployed(b"c", b"v", &[b"i"]),
                a(1),
                Some(a(9)),
                false,
                "app",
            )
            .is_err());
        }
    }

    /// The server rebuilds exactly this string from the body it received
    /// (`build_sign_message_v2` in tapp-server's signature_auth.rs). Any drift
    /// here — hash of something other than the encoded message, a missing 0x,
    /// another separator — and every signed command fails as "Insufficient
    /// permission", so the shape is pinned.
    #[test]
    fn the_body_bound_message_is_method_hash_timestamp() {
        use prost::Message;
        use sha2::Digest;
        let req = Request::new(StartAppRequest {
            compose_content: "services: {}".into(),
            app_id: "demo".into(),
            ..Default::default()
        });
        let expected_hash = hex::encode(sha2::Sha256::digest(req.get_ref().encode_to_vec()));
        // Fixed vector shared with examples/sign_message.py, whose own protobuf
        // encoder must produce the same bytes for the same request.
        assert_eq!(
            expected_hash,
            "39fef2e2e8466a84cb5f0cec06023957f2b8b354defa0bdd3a2a9e065d08260d"
        );
        assert_eq!(
            sign_message_for(&req, "StartApp", 1700000000, false),
            format!("StartApp:0x{expected_hash}:1700000000")
        );
        assert_eq!(
            sign_message_for(&req, "StartApp", 1700000000, true),
            "StartApp:1700000000"
        );
    }

    #[test]
    fn boot_chain_line_hidden_when_no_policy() {
        // show=false (no --policy-ids) → no line regardless of executables
        assert_eq!(boot_chain_line(Some(3), false), None);
        assert_eq!(boot_chain_line(Some(33), false), None);
        assert_eq!(boot_chain_line(None, false), None);
    }

    #[test]
    fn boot_chain_line_match() {
        let l = boot_chain_line(Some(3), true).unwrap();
        assert!(l.starts_with("boot-chain : ✓"), "got: {}", l);
        assert!(l.contains("executables=3"));
    }

    #[test]
    fn boot_chain_line_no_match() {
        let l = boot_chain_line(Some(33), true).unwrap();
        assert!(l.starts_with("boot-chain : ✗"), "got: {}", l);
        assert!(l.contains("executables=33"));
    }

    #[test]
    fn boot_chain_line_no_claim() {
        let l = boot_chain_line(None, true).unwrap();
        assert!(l.starts_with("boot-chain : ?"), "got: {}", l);
    }

    fn write_file(dir: &std::path::Path, name: &str, content: &str) {
        let path = dir.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn make_compose(volumes: &[&str]) -> String {
        let volume_lines: String = volumes.iter().map(|v| format!("      - {}\n", v)).collect();
        format!(
            "services:\n  app:\n    image: test\n    volumes:\n{}",
            volume_lines
        )
    }

    #[test]
    fn test_extract_dot_slash_paths() {
        let tmp = TempDir::new().unwrap();
        write_file(tmp.path(), "config.yaml", "key: value");

        let compose_path = tmp.path().join("docker-compose.yaml");
        let content = make_compose(&["./config.yaml:/etc/config.yaml"]);

        let mounts = extract_volume_mounts(&compose_path, &content).unwrap();
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].source_path, "./config.yaml");
    }

    #[test]
    fn test_extract_dot_dot_paths() {
        let tmp = TempDir::new().unwrap();
        let compose_dir = tmp.path().join("deploy");
        fs::create_dir_all(&compose_dir).unwrap();
        let compose_path = compose_dir.join("docker-compose.yaml");
        let content = make_compose(&["../sibling/config.yaml:/etc/config.yaml"]);

        // ../ paths are not allowed and should be skipped
        let mounts = extract_volume_mounts(&compose_path, &content).unwrap();
        assert!(mounts.is_empty(), "../ paths should be rejected");
    }

    #[test]
    fn test_skip_named_volumes_and_absolute_paths() {
        let tmp = TempDir::new().unwrap();
        let compose_path = tmp.path().join("docker-compose.yaml");
        let content = make_compose(&["myvolume:/data", "/absolute/path:/etc/file"]);

        let mounts = extract_volume_mounts(&compose_path, &content).unwrap();
        assert!(
            mounts.is_empty(),
            "named volumes and absolute paths must be skipped"
        );
    }
}

#[cfg(test)]
mod replaced_node {
    use super::*;
    use ethers::types::Address;

    fn a(b: u8) -> Address {
        Address::from([b; 20])
    }

    /// Inference, i.e. no --old-signer.
    fn infer(nodes: &[Address], new_signer: Address) -> Result<Option<Address>, String> {
        pick_replaced_node(nodes, new_signer, "app", None)
    }

    #[test]
    fn one_other_node_is_the_one_being_replaced() {
        // The restart case: the chain holds the address of an instance that no longer exists,
        // and only the chain still knows it. Nothing to guess, so no flag should be needed.
        assert_eq!(infer(&[a(1)], a(2)).unwrap(), Some(a(1)));
    }

    #[test]
    fn a_signer_already_registered_alone_replaces_nothing() {
        // Not an error: re-running after a successful update should be quiet, not fail.
        assert_eq!(infer(&[a(2)], a(2)).unwrap(), None);
    }

    #[test]
    fn no_nodes_at_all_replaces_nothing() {
        // A registered app whose only node was removed. Adding is the right move.
        assert_eq!(infer(&[], a(2)).unwrap(), None);
    }

    #[test]
    fn several_other_nodes_refuse_to_guess() {
        // Which of them died is not knowable here — they share an app and may share a teeUrl.
        // Guessing would move the wrong node's stake, so the operator is asked instead.
        let e = infer(&[a(1), a(3)], a(2)).unwrap_err();
        assert!(e.contains("--old-signer"), "got: {}", e);
        assert!(e.contains("2 other nodes"), "got: {}", e);
    }

    #[test]
    fn the_signer_itself_is_never_counted_as_a_candidate() {
        // Present among several: still two others, and it must not be offered as its own
        // predecessor.
        let e = infer(&[a(1), a(2), a(3)], a(2)).unwrap_err();
        assert!(!e.contains(&format!("0x{:x}", a(2))), "got: {}", e);
    }

    #[test]
    fn a_stated_signer_settles_the_case_inference_will_not_touch() {
        // The reason the flag exists: several nodes, so inference refuses — but the operator
        // knows which one died and says so.
        assert_eq!(
            pick_replaced_node(&[a(1), a(3)], a(2), "app", Some(a(3))).unwrap(),
            Some(a(3))
        );
    }

    #[test]
    fn a_stated_signer_that_is_not_a_node_is_refused_not_ignored() {
        // The failure this prevents: a mistyped or already-replaced address falling through
        // to addNode, registering the extra node the flag was used to avoid.
        let e = pick_replaced_node(&[a(1), a(3)], a(2), "app", Some(a(9))).unwrap_err();
        assert!(e.contains("not a node"), "got: {}", e);
        // The error names what IS there, so the operator can correct it without another call.
        assert!(e.contains(&format!("0x{:x}", a(1))), "got: {}", e);
        assert!(e.contains(&format!("0x{:x}", a(3))), "got: {}", e);
    }

    #[test]
    fn stating_the_current_signer_is_refused_rather_than_treated_as_a_no_op() {
        // Self-replacement is not a valid updateNode, and silently doing nothing would let a
        // wrong command look like it worked.
        let e = pick_replaced_node(&[a(1), a(2)], a(2), "app", Some(a(2))).unwrap_err();
        assert!(e.contains("nothing to replace"), "got: {}", e);
    }

    #[test]
    fn a_stated_signer_overrides_inference_rather_than_agreeing_with_it() {
        // One other node, so inference would have picked a(1) unprompted. An operator who
        // names a different address must not be silently overruled — they are refused, since
        // a(5) is not a node, rather than quietly getting a(1).
        assert_eq!(infer(&[a(1)], a(2)).unwrap(), Some(a(1)));
        assert!(pick_replaced_node(&[a(1)], a(2), "app", Some(a(5))).is_err());
    }
}

#[cfg(test)]
mod exit_status_tests {
    use super::{boot_chain_summary, boot_chain_word, exit_status, is_dev};

    #[test]
    fn a_failure_outranks_a_warning() {
        assert_eq!(exit_status(false, false), 0);
        assert_eq!(exit_status(false, true), 2);
        assert_eq!(exit_status(true, true), 1);
        assert_eq!(exit_status(true, false), 1);
    }

    /// The scan fails a dev image on mainnet (0g-tapp-verifier#16), so verify-app does too;
    /// elsewhere it stays a warning.
    #[test]
    fn a_dev_image_fails_only_on_mainnet() {
        use tapp_common::refvalues::BootChain;
        let dev = BootChain::Matched("uki/v0.8.0-r3/dev.json".to_string());
        assert!(is_dev(&dev));
        assert!(boot_chain_summary([&dev], true).contains('❌'));
        assert!(boot_chain_summary([&dev], false).contains("⚠️"));
        assert!(boot_chain_word(&dev, true).starts_with('✗'));
        assert!(!is_dev(&BootChain::Matched(
            "uki/v0.8.0-r2/prod.json".to_string()
        )));
    }
}

#[cfg(test)]
mod evidence_url_tests {
    use super::*;

    #[test]
    fn a_plaintext_server_is_recorded_as_its_tls_listener() {
        assert_eq!(
            evidence_url_for("http://34.61.248.117:50051", None, Some("0.9.0")).unwrap(),
            "https://34.61.248.117:50052"
        );
        assert_eq!(
            evidence_url_for("http://node.example:50051/", None, Some("v0.8.1")).unwrap(),
            "https://node.example:50052"
        );
    }

    #[test]
    fn a_node_without_the_listener_keeps_its_plaintext_url() {
        assert_eq!(
            evidence_url_for("http://10.0.0.5:50051", None, Some("0.7.1")).unwrap(),
            "http://10.0.0.5:50051"
        );
        // Unknown version: not guessed into a port that may not exist.
        assert_eq!(
            evidence_url_for("http://10.0.0.5:50051", None, None).unwrap(),
            "http://10.0.0.5:50051"
        );
    }

    #[test]
    fn https_and_an_explicit_url_are_taken_as_given() {
        assert_eq!(
            evidence_url_for("https://front.example", None, None).unwrap(),
            "https://front.example"
        );
        assert_eq!(
            evidence_url_for(
                "http://1.2.3.4:50051",
                Some("https://10.128.15.233:50052/"),
                Some("0.9.0")
            )
            .unwrap(),
            "https://10.128.15.233:50052"
        );
        assert!(evidence_url_for("http://1.2.3.4:50051", Some("10.0.0.1:50052"), None).is_err());
    }

    #[test]
    fn a_server_reached_locally_needs_an_explicit_url() {
        for local in [
            "http://127.0.0.1:50051",
            "https://localhost:50052",
            "/run/tapp/tapp.sock",
            "unix:///run/tapp/tapp.sock",
            "http://[::1]:50051",
        ] {
            assert!(
                evidence_url_for(local, None, Some("0.9.0")).is_err(),
                "{local}"
            );
            assert!(
                evidence_url_for(local, Some("https://node.example:50052"), None).is_ok(),
                "{local}"
            );
        }
    }

    /// Every outcome of the replacement decision, without a network.
    #[test]
    fn a_replacement_keeps_the_url_only_when_this_node_answers_or_nothing_does() {
        let me = ethers::types::Address::repeat_byte(0x11);
        let other = ethers::types::Address::repeat_byte(0x22);
        let kept = "https://10.0.0.5:50052".to_string();
        let derived: Result<String, String> = Ok("https://203.0.113.7:50052".to_string());
        let local: Result<String, String> = Err("--server is reached locally".to_string());

        // This node answers: a restart. Kept, nothing to say.
        assert_eq!(
            replacement_tee_url(kept.clone(), &derived, AtUrl::Signer(me), me),
            (Ok(kept.clone()), None)
        );

        // Another signer, or an answer that is no signer: another machine. Derived, and said.
        for at in [AtUrl::Signer(other), AtUrl::NotThisNode] {
            let (url, note) = replacement_tee_url(kept.clone(), &derived, at, me);
            assert_eq!(url, derived);
            assert!(note.unwrap().contains("another machine"), "{at:?}");
            // ...and with nothing to derive from, it refuses rather than keep the wrong URL.
            assert!(
                replacement_tee_url(kept.clone(), &local, at, me).0.is_err(),
                "{at:?}"
            );
        }

        // Nothing answers: kept, with the flag to pass if this is another machine.
        let (url, note) = replacement_tee_url(kept.clone(), &derived, AtUrl::NoAnswer, me);
        assert_eq!(url, Ok(kept.clone()));
        assert!(note
            .unwrap()
            .contains("--tee-url https://203.0.113.7:50052"));
    }

    /// A replaced slot's URL that does not answer from here is kept: it may be private to the
    /// scan's network and this run from outside it, which is the common restart case.
    #[tokio::test]
    async fn a_replaced_url_that_does_not_answer_is_kept() {
        let kept = "https://127.0.0.1:1".to_string();
        for derived in [
            Ok("https://203.0.113.7:50052".to_string()),
            Err("local --server".to_string()),
        ] {
            let got = tee_url_for_replacement(
                kept.clone(),
                &derived,
                false,
                "app",
                ethers::types::Address::repeat_byte(0x11),
            )
            .await;
            assert_eq!(got, Ok(kept.clone()));
        }
    }
}

#[cfg(test)]
mod typed_identity_tests {
    use super::*;
    use tapp_common::identity::{KeyIdentity, APP_SIGNER_MATERIAL};
    use tapp_common::identity_verify::IdentityVerification;

    fn metadata(secret: [u8; 32]) -> IdentityVerification {
        let c = tapp_common::kms::commitment("fixture", APP_SIGNER_MATERIAL, &secret).unwrap();
        IdentityVerification {
            present: true,
            identities: vec![KeyIdentity::app_signer(&secret, c.clone()).unwrap()],
            key_commitments: vec![c],
            ..Default::default()
        }
    }
    #[test]
    fn accepted_kms_identities_and_generic_commitments_must_agree() {
        let a = metadata([1; 32]);
        let b = metadata([2; 32]);
        assert!(typed_identity_conflicts([&a, &a]).is_empty());
        let conflicts = typed_identity_conflicts([&a, &b]);
        assert!(conflicts.iter().any(|c| c.contains("commitments disagree")));
        assert!(conflicts
            .iter()
            .any(|c| c.contains("typed identities disagree")));
        let mut generic = a.clone();
        generic.identities.clear();
        let mut other = b;
        other.identities.clear();
        assert!(!typed_identity_conflicts([&generic, &other]).is_empty());
    }
    #[test]
    fn local_tls_keys_may_differ_and_invalid_metadata_is_not_compared() {
        let a = IdentityVerification {
            present: true,
            identities: vec![KeyIdentity::tls(&[1; 32], None).unwrap()],
            ..Default::default()
        };
        let b = IdentityVerification {
            present: true,
            identities: vec![KeyIdentity::tls(&[2; 32], None).unwrap()],
            ..Default::default()
        };
        assert!(typed_identity_conflicts([&a, &b]).is_empty());
        let mut invalid = metadata([2; 32]);
        invalid.error = Some("invalid metadata".into());
        assert!(typed_identity_conflicts([&metadata([1; 32]), &invalid]).is_empty());
    }
    #[test]
    fn metadata_errors_fail_and_untrusted_or_unchecked_claims_warn() {
        let mut identity = metadata([1; 32]);
        assert_eq!(print_typed_identity(&identity, None, "", 0), (false, false));
        assert_eq!(
            print_typed_identity(&identity, Some("not verified"), "", 0),
            (true, false)
        );
        identity.unchecked = 1;
        assert_eq!(print_typed_identity(&identity, None, "", 0), (true, false));
        identity.error = Some("commitment mismatch".into());
        assert_eq!(print_typed_identity(&identity, None, "", 0), (false, true));
        assert_eq!(
            print_typed_identity(&IdentityVerification::default(), None, "", 0),
            (false, false)
        );
    }
}
