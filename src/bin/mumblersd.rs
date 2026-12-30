use clap::{Parser, Subcommand};
use mumblers::server::{ChannelConfig, MumbleServer, ServerConfig};
use rcgen::generate_simple_self_signed;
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve { config } => serve(&config).await?,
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

async fn serve(config_path: &Path) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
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
    let tls = build_tls_config(&cert_path, &key_path, ca.as_deref())?;

    let server = MumbleServer::new(cfg, tls);
    let shutdown = server.serve().await?;

    #[cfg(unix)]
    let stop = async {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate())?;
        tokio::select! { result=tokio::signal::ctrl_c()=>result, _=term.recv()=>Ok(()) }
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

fn build_tls_config(
    cert_path: &Path,
    key_path: &Path,
    ca: Option<&Path>,
) -> Result<Arc<rustls::ServerConfig>, Box<dyn std::error::Error + Send + Sync>> {
    let cert_pem = fs::read(cert_path)?;
    let key_pem = fs::read(key_path)?;

    let mut cert_cursor = std::io::Cursor::new(&cert_pem);
    let certs_iter = rustls_pemfile::certs(&mut cert_cursor);
    let certs: Vec<_> = certs_iter.collect::<Result<_, _>>()?;

    let mut key_cursor = std::io::Cursor::new(&key_pem);
    let keys_iter = rustls_pemfile::pkcs8_private_keys(&mut key_cursor);
    let mut keys: Vec<_> = keys_iter.collect::<Result<_, _>>()?;
    let key = keys.pop().ok_or("no private keys found in key file")?;
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.clone_key());

    let builder = rustls::ServerConfig::builder();
    let builder = if let Some(path) = ca {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut io::BufReader::new(fs::File::open(path)?)) {
            roots.add(cert?)?;
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .allow_unauthenticated()
            .build()?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let config = builder.with_single_cert(certs, key)?;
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

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}
