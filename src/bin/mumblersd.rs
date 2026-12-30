use clap::{Parser, Subcommand};
use mumblers::server::{ChannelConfig, MumbleServer, ServerConfig};
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivatePkcs8KeyDer};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio_rustls::rustls;

const DEFAULT_CONFIG_PATH: &str = "mumblers.toml";
const DEFAULT_CERT_PATH: &str = "certs/mumblers.crt";
const DEFAULT_KEY_PATH: &str = "certs/mumblers.key";

#[derive(Parser)]
#[command(name = "mumblersd", version, about = "Mumble server daemon")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a managed directory or rotate its owner password offline (stdin).
    Bootstrap {
        #[arg(long,default_value=DEFAULT_CONFIG_PATH)]
        config: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long)]
        rotate: bool,
    },
    /// Start the Mumble server using a TOML configuration file.
    Serve {
        /// Poll a non-secret renewal marker for changes every second (Unix).
        #[arg(long)]
        renewal_marker: Option<PathBuf>,
        /// Path to the server configuration TOML file.
        #[arg(short, long, default_value = DEFAULT_CONFIG_PATH)]
        config: PathBuf,
    },
    /// Inspect or initialize the server configuration.
    Config {
        /// Path to the server configuration TOML file.
        #[arg(short, long, default_value = DEFAULT_CONFIG_PATH)]
        path: PathBuf,
        /// Create a new config and generate certificates.
        #[arg(long)]
        init: bool,
        /// Overwrite existing config/certs when used with --init.
        #[arg(long)]
        force: bool,
    },
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve {
            config,
            renewal_marker,
        } => serve(&config, renewal_marker).await?,
        Command::Bootstrap {
            config,
            name,
            rotate,
        } => {
            use std::io::IsTerminal;
            if io::stdin().is_terminal() {
                return Err("redirect a private password file to standard input".into());
            }
            let cfg = ServerConfig::from_toml_str(&fs::read_to_string(&config)?)?;
            let dir = config
                .parent()
                .unwrap_or(Path::new("."))
                .join(cfg.managed_directory.ok_or("managed_directory required")?);
            let mut secret = String::new();
            io::stdin().read_line(&mut secret)?;
            tokio::task::spawn_blocking(move || {
                mumblers::server::bootstrap(
                    &dir,
                    &name,
                    secret.trim_end_matches(['\r', '\n']),
                    rotate,
                )
            })
            .await??;
        }
        Command::Config { path, init, force } => {
            if init {
                init_config(&path, force)?;
            } else {
                show_config(&path)?;
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn notify_ready() -> io::Result<()> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};

    if let Some(path) = std::env::var_os("NOTIFY_SOCKET") {
        let address = match path.as_bytes().strip_prefix(b"@") {
            Some(name) => SocketAddr::from_abstract_name(name)?,
            None => SocketAddr::from_pathname(path)?,
        };
        UnixDatagram::unbound()?.send_to_addr(b"READY=1", &address)?;
    }
    Ok(())
}

async fn serve(
    config_path: &Path,
    renewal_marker: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if !cfg!(unix) && renewal_marker.is_some() {
        return Err("--renewal-marker requires Unix".into());
    }
    init_tracing();
    let config_str = fs::read_to_string(config_path)
        .map_err(|err| format!("failed to read config at {}: {err}", config_path.display()))?;
    let mut cfg = ServerConfig::from_toml_str(&config_str)?;

    let config_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let cert_path = resolve_path(config_dir, cfg.certificate.as_deref())
        .ok_or("certificate path missing from config")?;
    let key_path = resolve_path(config_dir, cfg.private_key.as_deref())
        .ok_or("private_key path missing from config")?;
    cfg.managed_directory = cfg.managed_directory.map(|d| config_dir.join(d));
    let ca = cfg.client_ca.as_ref().map(|p| config_dir.join(p));
    let load = move || {
        let cert = cert_path.clone();
        let key = key_path.clone();
        let ca = ca.clone();
        tokio::task::spawn_blocking(move || build_tls_config(&cert, &key, ca.as_deref()))
    };
    #[cfg(unix)]
    let mut previous = match &renewal_marker {
        Some(path) => tokio::fs::metadata(path)
            .await
            .and_then(|m| m.modified())
            .ok(),
        None => None,
    };
    let server = MumbleServer::new(cfg, load().await??);
    #[cfg(unix)]
    use tokio::signal::unix::{signal, SignalKind};
    #[cfg(unix)]
    let (mut term, mut reload, mut health) = (
        signal(SignalKind::terminate())?,
        signal(SignalKind::hangup())?,
        signal(SignalKind::user_defined1())?,
    );
    let shutdown = server.serve().await?;
    // Only now are TLS, managed storage and both listeners initialized.
    #[cfg(target_os = "linux")]
    notify_ready()?;
    #[cfg(unix)]
    let stop = async {
        let since = std::time::Instant::now();
        let mut rotations = 0u64;
        let mut failures = 0u64;
        let mut poll = tokio::time::interval(std::time::Duration::from_secs(1));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                result=tokio::signal::ctrl_c()=>break result,
                _=term.recv()=>break Ok(()),
                _=health.recv()=>{if let Some(active)=shutdown.active_sessions().await{tracing::info!(target:"mumblers::health",ready=true,active,uptime_secs=since.elapsed().as_secs(),rotations,failures,"local health");}},
                _=async{
                    loop {tokio::select!{
                        _=reload.recv()=>break,
                        _=poll.tick(),if renewal_marker.is_some()=>{
                            if let Ok(stamp)=tokio::fs::metadata(renewal_marker.as_ref().unwrap()).await.and_then(|m|m.modified()){
                                if previous!=Some(stamp){previous=Some(stamp);break;}
                            }
                        }
                    }}
                }=>{
                    let accepted=match load().await{Ok(Ok(next))=>shutdown.replace_tls(next).is_ok(),_=>false};
                    if accepted{rotations+=1;}else{failures+=1;}
                    tracing::info!(target:"mumblers::audit",operation="reload_tls",accepted,"control decision");
                }
            }
        }
    };
    #[cfg(not(unix))]
    let stop = tokio::signal::ctrl_c();
    tokio::select! {
        signal=stop=>{signal?;shutdown.stop().await?;}
        result=shutdown.wait()=>result?,
    }
    Ok(())
}

fn show_config(path: &Path) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    println!("Config path: {}", path.display());
    if path.exists() {
        let contents = fs::read_to_string(path)?;
        let mut cfg = ServerConfig::from_toml_str(&contents)?;
        for tokens in cfg.groups.values_mut() {
            *tokens = vec!["[redacted]".into()];
        }
        if cfg.password.is_some() {
            cfg.password = Some("[redacted]".into());
        }
        if cfg.private_key.is_some() {
            cfg.private_key = Some("[redacted]".into());
        }
        println!("{}", toml::to_string_pretty(&cfg)?);
    } else {
        println!("Config file not found. Use `mumblersd config --init` to create one.");
    }
    Ok(())
}

fn init_config(path: &Path, force: bool) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if path.exists() && !force {
        return Err(format!(
            "config already exists at {} (use --force to overwrite)",
            path.display()
        )
        .into());
    }

    let config_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let cert_path = config_dir.join(DEFAULT_CERT_PATH);
    let key_path = config_dir.join(DEFAULT_KEY_PATH);
    if !force && (cert_path.try_exists()? || key_path.try_exists()?) {
        return Err(
            "existing identity files; use a separate directory or explicitly replace with --force"
                .into(),
        );
    }
    let cert = generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_pem = cert.serialize_pem()?;
    let key_pem = cert.serialize_private_key_pem();

    let cfg = ServerConfig {
        default_channel: "Lobby".to_string(),
        channels: vec![
            ChannelConfig {
                name: "Lobby".to_string(),
                parent: Some("Root".to_string()),
                description: Some("General chat".to_string()),
                position: Some(1),
                max_users: None,
                noenter: None,
                silent: None,
            },
            ChannelConfig {
                name: "Games".to_string(),
                parent: Some("Lobby".to_string()),
                description: Some("Gaming rooms".to_string()),
                position: Some(2),
                max_users: None,
                noenter: None,
                silent: None,
            },
            ChannelConfig {
                name: "AFK".to_string(),
                parent: Some("Root".to_string()),
                description: Some("Away from keyboard".to_string()),
                position: Some(3),
                max_users: Some(1),
                noenter: Some(true),
                silent: Some(true),
            },
        ],
        certificate: Some(DEFAULT_CERT_PATH.to_string()),
        private_key: Some(DEFAULT_KEY_PATH.to_string()),
        ..Default::default()
    };
    let toml = toml::to_string_pretty(&cfg)?;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir_all(cert_path.parent().unwrap())?;
    publish(
        &[
            (&cert_path, cert_pem.as_bytes()),
            (&key_path, key_pem.as_bytes()),
            (path, toml.as_bytes()),
        ],
        force,
    )?;
    println!("Wrote config to {}", path.display());
    Ok(())
}

fn resolve_path(base: &Path, raw: Option<&str>) -> Option<PathBuf> {
    let raw = raw?;
    let path = PathBuf::from(raw);
    if path.is_absolute() {
        Some(path)
    } else {
        Some(base.join(path))
    }
}

#[derive(Debug)]
struct ValidCertificate {
    key: Arc<rustls::sign::CertifiedKey>,
    start: std::time::SystemTime,
    end: std::time::SystemTime,
}
impl rustls::server::ResolvesServerCert for ValidCertificate {
    fn resolve(
        &self,
        _: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let now = std::time::SystemTime::now();
        (self.start <= now && now <= self.end).then(|| self.key.clone())
    }
}

fn build_tls_config(
    cert_path: &Path,
    key_path: &Path,
    ca: Option<&Path>,
) -> Result<Arc<rustls::ServerConfig>, Box<dyn std::error::Error + Send + Sync>> {
    let cert_pem = fs::read(cert_path)?;
    let key_pem = fs::read(key_path)?;

    let certs_iter = CertificateDer::pem_slice_iter(&cert_pem);
    let certs: Vec<_> = certs_iter.collect::<Result<_, _>>()?;

    let keys_iter = PrivatePkcs8KeyDer::pem_slice_iter(&key_pem);
    let mut keys: Vec<_> = keys_iter.collect::<Result<_, _>>()?;
    let key = keys.pop().ok_or("no private keys found in key file")?;
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.clone_key());
    use x509_cert::der::Decode;
    let mut start = std::time::UNIX_EPOCH;
    let mut end = None;
    for der in &certs {
        let validity = x509_cert::Certificate::from_der(der.as_ref())?
            .tbs_certificate
            .validity;
        start = start.max(validity.not_before.to_system_time());
        let expires = validity.not_after.to_system_time();
        end = Some(end.map_or(expires, |previous: std::time::SystemTime| {
            previous.min(expires)
        }));
    }
    let end = end.ok_or("missing certificate")?;
    let now = std::time::SystemTime::now();
    if now < start || now > end {
        return Err("server chain outside validity interval".into());
    }
    let key = rustls::sign::CertifiedKey::from_der(
        certs,
        key,
        &rustls::crypto::ring::default_provider(),
    )?;
    key.keys_match()?;
    let builder = rustls::ServerConfig::builder();
    let builder = if let Some(path) = ca {
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(path)? {
            roots.add(cert?)?;
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .allow_unauthenticated()
            .build()?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let mut config = builder.with_cert_resolver(Arc::new(ValidCertificate {
        key: Arc::new(key),
        start,
        end,
    }));
    // Resumption would bypass the fresh certificate validity check.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(Arc::new(config))
}

// Keep sibling backups until the complete set is installed. This handles
// ordinary I/O failures, not process crashes or concurrent initialization.
fn publish(files: &[(&Path, &[u8])], force: bool) -> io::Result<()> {
    let mut created = Vec::new();
    let mut backups = Vec::new();
    let result = files.iter().try_for_each(|&(path, data)| {
        if force && path.try_exists()? {
            let backup = path.with_extension(format!("backup-{}", rand::random::<u64>()));
            fs::hard_link(path, &backup)?;
            backups.push((path, backup));
            fs::remove_file(path)?;
        }
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        created.push(path);
        file.write_all(data)?;
        file.sync_all()
    });
    if result.is_err() {
        for path in created {
            let _ = fs::remove_file(path);
        }
        for (path, backup) in backups {
            if let Err(error) = fs::rename(&backup, path) {
                eprintln!(
                    "restore {} from {}: {error}",
                    path.display(),
                    backup.display()
                );
            }
        }
    } else {
        for (_, backup) in backups {
            fs::remove_file(backup)?;
        }
    }
    result
}

#[cfg(all(test, not(unix)))]
#[tokio::test]
async fn unsupported_marker_precedes_config_io() {
    let error = serve(Path::new("missing"), Some("renewed".into()))
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "--renewal-marker requires Unix");
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}
