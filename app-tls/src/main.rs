use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use tokio::signal::unix::{signal, Signal, SignalKind};
use tracing::{info, warn};

use app_tls::certs::Certs;
use app_tls::domain::{self, AcmeConfig, Domains};
use app_tls::proxy::Proxy;
use app_tls::serve::{self, Limits};
use app_tls::tapp::{SocketTapp, Tapp, TlsIdentity};
use app_tls::upstream::{ForwardLimits, Upstream};

/// TLS for an app on tapp. See docs/APP_TLS.md.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// tapp-server's Unix socket, mounted into this container.
    #[arg(long, global = true, default_value = "/run/tapp/tapp.sock")]
    server: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Write the app's TLS key and certificate to files and exit (what tls-init did), for a
    /// TLS server that reads files.
    GetAppTlsCert {
        #[arg(short, long)]
        app_id: String,
        /// Where the private key goes (created 0600).
        #[arg(long)]
        out_key: PathBuf,
        /// Where the certificate chain goes.
        #[arg(long)]
        out_cert: PathBuf,
    },

    /// Terminate TLS 1.3 in front of the app, serve evidence bound to each connection at
    /// /.well-known/tapp-evidence, and forward everything else to the app.
    Serve {
        #[arg(short, long)]
        app_id: String,
        /// Where clients connect.
        #[arg(long, default_value = "0.0.0.0:443")]
        listen: String,
        /// The app, on the compose network: http://host:port.
        #[arg(long)]
        upstream: String,
        /// Speak HTTP/2 without TLS (h2c) to the app, as a gRPC app needs. Default HTTP/1.1.
        #[arg(long)]
        upstream_http2: bool,

        #[command(flatten)]
        domains: DomainArgs,
    },
}

/// A CA's certificate for the app's own domain names, beside the self-signed one. Every
/// option has an environment variable, for the compose's `environment:`.
#[derive(clap::Args)]
struct DomainArgs {
    /// The app's own domain names, comma-separated. A client asking for one of them gets
    /// the CA's certificate once there is one: ordered by --acme, or installed by the owner
    /// (tapp-cli set-app-cert). Every other client gets the self-signed one. Both carry the
    /// app's attested key.
    #[arg(long = "domain", env = "APP_TLS_DOMAINS", value_delimiter = ',')]
    domains: Vec<String>,

    /// Order the certificate for --domain from an ACME CA, and renew it, by itself — each
    /// name validated by TLS-ALPN-01 on this port, so each must point at this node and port
    /// 443 here must be reachable from the internet. Without it, only an installed
    /// certificate is presented. One name over several nodes: order on one and install on
    /// the others instead.
    #[arg(long, env = "APP_TLS_ACME", value_parser = clap::builder::BoolishValueParser::new())]
    acme: bool,

    /// The CA's ACME directory.
    #[arg(long, env = "APP_TLS_ACME_DIRECTORY", default_value = app_tls::acme::LETS_ENCRYPT)]
    acme_directory: String,

    /// An email address for the CA's notices.
    #[arg(long, env = "APP_TLS_ACME_CONTACT")]
    acme_contact: Option<String>,

    /// An ACME account key of your own (PKCS#8 PEM, P-256), for a CAA record to name when
    /// the app's TLS key is `local`. A secret: give it in the .env file, never in the
    /// compose itself, which is published. Refused for a `kms` app: its account is derived
    /// by the KMS, so that CAA names only its TEEs.
    #[arg(long, env = "APP_TLS_ACME_ACCOUNT_KEY", hide_env_values = true)]
    acme_account_key: Option<String>,

    /// Keep the certificate presented here, so a restart presents it again at once rather
    /// than ordering another — a file on the app's data volume, e.g.
    /// /var/lib/app-tls/fullchain.pem with ./data/app-tls mounted at /var/lib/app-tls.
    /// Beside it, <file>.installed records the installation last taken up, so a restart does
    /// not bring back an installed certificate replaced since.
    #[arg(long, env = "APP_TLS_CERT_CACHE")]
    cert_cache: Option<PathBuf>,

    /// Roots to trust besides the public ones (a PEM file), for the certificates presented
    /// and for the ACME CA's own HTTPS: for a private CA, or a CA's staging environment while
    /// testing.
    #[arg(long, env = "APP_TLS_EXTRA_ROOTS")]
    extra_roots: Option<PathBuf>,
}

impl DomainArgs {
    /// `None` when the app has no domain names of its own.
    fn config(self) -> Result<Option<domain::Config>, String> {
        let names = domain::names(&self.domains)?;
        if names.is_empty() {
            if self.acme {
                return Err("--acme needs --domain".into());
            }
            return Ok(None);
        }
        let extra = match &self.extra_roots {
            Some(p) => std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?,
            None => String::new(),
        };
        Ok(Some(domain::Config {
            names,
            acme: self.acme.then_some(AcmeConfig {
                directory: self.acme_directory,
                contact: self.acme_contact,
                account_key: self.acme_account_key,
            }),
            roots: Arc::new(tapp_common::domain_cert::roots(&extra)?),
            cache: self.cert_cache,
        }))
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let cli = Cli::parse();
    if let Err(e) = run(cli).await {
        eprintln!("✗ {e}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    let tapp = SocketTapp::new(&cli.server)?;
    match cli.command {
        Command::GetAppTlsCert {
            app_id,
            out_key,
            out_cert,
        } => {
            let id = app_tls::cert::fetch_to_files(&tapp, &app_id, &out_key, &out_cert).await?;
            println!("✓ TLS identity for {app_id}");
            describe(&id);
            println!("  Certificate → {}", out_cert.display());
            println!("  Private key → {} (0600)", out_key.display());
            Ok(())
        }
        Command::Serve {
            app_id,
            listen,
            upstream,
            upstream_http2,
            domains,
        } => {
            let domains = domains.config()?;
            // First, before anything that can wait: as PID 1 in a container, a process with no
            // SIGTERM handler ignores it, and `docker stop` would wait out its grace period.
            let mut term = signal(SignalKind::terminate()).map_err(|e| format!("SIGTERM: {e}"))?;
            raise_open_file_limit(
                Limits::default().max_connections + ForwardLimits::default().in_flight,
            );
            let upstream = Upstream::new(&upstream, upstream_http2)?;
            let tapp: Arc<dyn Tapp> = Arc::new(tapp);
            let id = tokio::select! {
                id = identity_when_ready(tapp.as_ref(), &app_id) => id,
                _ = stopped(&mut term) => return Ok(()),
            };
            let names = domains
                .as_ref()
                .map(|d| d.names.clone())
                .unwrap_or_default();
            let certs = Certs::new(&id, names)?;
            let acme = domains.as_ref().is_some_and(|d| d.acme.is_some());
            let alpn = if acme {
                serve::ALPN_WITH_ACME
            } else {
                serve::ALPN
            };
            let tls = tapp_common::bound_tls::server::server_config_with(certs.clone(), alpn)?;
            let listener = tokio::net::TcpListener::bind(&listen)
                .await
                .map_err(|e| format!("listen {listen}: {e}"))?;
            info!(%app_id, %listen, "serving TLS 1.3 with connection-bound evidence");
            describe(&id);
            if let Some(config) = domains {
                info!(names = ?config.names, acme, "the app's own domain names");
                let mut d = Domains::new(tapp.clone(), app_id.clone(), id.clone(), certs, config);
                d.load_cache();
                // After the bind: a CA's validation connection must find the port open.
                tokio::spawn(d.run());
            }
            let proxy = Arc::new(Proxy::new(app_id, tapp, upstream));
            serve::serve(
                listener,
                Arc::new(tls),
                proxy,
                Limits::default(),
                async move { stopped(&mut term).await },
            )
            .await;
            Ok(())
        }
    }
}

/// The app's TLS identity, waiting for it as long as it takes. At start-up tapp-server may
/// still be deriving the key (from the KMS, for `kms`), and an app-tls that exited would
/// only be restarted into the same wait.
async fn identity_when_ready(tapp: &dyn Tapp, app_id: &str) -> TlsIdentity {
    let mut wait = Duration::from_secs(1);
    loop {
        match tapp.tls_identity(app_id).await {
            Ok(id) => return id,
            Err(e) => {
                warn!(%app_id, error = %e, retry_in = ?wait, "no TLS identity yet");
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(Duration::from_secs(30));
            }
        }
    }
}

fn describe(id: &TlsIdentity) {
    println!("  Public key sha256: {}", id.public_key_sha256);
    println!("  Key source       : {}", id.key_source);
    println!("  Issuer           : {}", id.issuer);
}

/// Raise the soft limit on open files to the hard one. A container's soft limit is often
/// 1024, and app-tls needs one socket per client connection plus, over HTTP/1.1 to the app,
/// one per request forwarded (`sockets`, at most): at 1024, connections would fail long
/// before `max_connections`.
fn raise_open_file_limit(sockets: usize) {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes only the struct it is given.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        warn!(error = %std::io::Error::last_os_error(), "open-file limit unknown");
        return;
    }
    if lim.rlim_cur < lim.rlim_max {
        let raised = libc::rlimit {
            rlim_cur: lim.rlim_max,
            ..lim
        };
        // SAFETY: setrlimit reads only the struct it is given.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 {
            lim = raised;
        }
    }
    if u128::from(lim.rlim_cur) < sockets as u128 {
        warn!(
            limit = lim.rlim_cur,
            sockets, "open-file limit is below what the connection limits allow"
        );
    } else {
        info!(limit = lim.rlim_cur, "open-file limit");
    }
}

/// SIGTERM (docker stop) or Ctrl-C.
async fn stopped(term: &mut Signal) {
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}
