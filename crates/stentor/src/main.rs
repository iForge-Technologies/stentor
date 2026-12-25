//! `stentor` CLI binary: `init`, `serve`, `doctor`, `migrate`, `user`, `invite`, `keys`, `chat`.

#![forbid(unsafe_code)]

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use stentor::core::Clock;
use stentor::core::{
    AccountId, OsRngSource, RngSource, StentorConfig, SystemClock, ids::normalize_username,
};
use stentor::crypto::{hash_opaque_token, hash_password};
use stentor::server::{Stentor, auth::create_invite_code, observability};
use stentor::storage::{AccountRecord, AuthStore, SqliteStorage};

#[derive(Debug, Parser)]
#[command(
    name = "stentor",
    version,
    about = "Self-hosted Rust-native messenger framework"
)]
struct Cli {
    /// Path to `stentor.toml`.
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Create a default `stentor.toml` and `data/` directory.
    Init {
        /// Destination config file path.
        #[arg(default_value = "stentor.toml")]
        path: PathBuf,
        /// Overwrite existing file if present.
        #[arg(long)]
        force: bool,
    },
    /// Run the Stentor server.
    Serve,
    /// Check local environment, config, disk, and database readiness.
    Doctor,
    /// Run forward-only database migrations.
    Migrate,
    /// Manage user accounts.
    User {
        #[command(subcommand)]
        action: UserAction,
    },
    /// Create or inspect registration invite codes.
    Invite {
        #[command(subcommand)]
        action: InviteAction,
    },
    /// Inspect server identity/signing key posture (Phase 1 baseline; MLS keys arrive in Phase 3).
    Keys {
        #[command(subcommand)]
        action: KeysAction,
    },
    /// Connect to a running Stentor server as an interactive terminal chat demo (Phase 2).
    Chat {
        /// WebSocket URL (e.g. `ws://127.0.0.1:8443/v1/ws`).
        #[arg(long)]
        url: String,
        /// Bearer device token.
        #[arg(long)]
        token: String,
        /// Peer account UUID to message.
        #[arg(long)]
        peer_account: String,
    },
    /// Create an encrypted backup archive of the database and local blobs (Phase 10).
    Backup {
        /// Destination archive file path.
        #[arg(long)]
        output: PathBuf,
        /// Passphrase for Argon2id + XChaCha20-Poly1305 encryption.
        #[arg(long, env = "STENTOR_BACKUP_PASSPHRASE")]
        passphrase: String,
        /// Allow overwriting an existing archive file.
        #[arg(long)]
        overwrite: bool,
    },
    /// Restore an encrypted backup archive to target database and blob paths (Phase 10).
    Restore {
        /// Source encrypted archive file path.
        #[arg(long)]
        input: PathBuf,
        /// Destination SQLite database file path.
        #[arg(long)]
        db_path: PathBuf,
        /// Destination local blob store directory.
        #[arg(long)]
        blob_dir: PathBuf,
        /// Passphrase used when creating the backup archive.
        #[arg(long, env = "STENTOR_BACKUP_PASSPHRASE")]
        passphrase: String,
        /// Allow overwriting existing destination files.
        #[arg(long)]
        overwrite: bool,
    },
    /// Verify the integrity checksum and AEAD tags of an encrypted backup archive.
    BackupVerify {
        /// Source encrypted archive file path.
        #[arg(long)]
        input: PathBuf,
        /// Passphrase used when creating the backup archive.
        #[arg(long, env = "STENTOR_BACKUP_PASSPHRASE")]
        passphrase: String,
    },
}

#[derive(Debug, Subcommand)]
enum UserAction {
    /// Add a new user account directly (works even when registration is closed).
    Add {
        username: String,
        #[arg(long)]
        password: String,
    },
    /// List registered accounts.
    List,
    /// Disable an account by username.
    Disable { username: String },
}

#[derive(Debug, Subcommand)]
enum InviteAction {
    /// Create a new single- or multi-use invite code.
    Create {
        #[arg(long, default_value_t = 1)]
        max_uses: u32,
        #[arg(long, default_value_t = 168)]
        ttl_hours: u64,
    },
}

#[derive(Debug, Subcommand)]
enum KeysAction {
    /// Print server key custody and E2EE status.
    Info,
    /// Verify local crypto configuration invariants.
    Verify,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let default_path = PathBuf::from("stentor.toml");
    let config_path = match &cli.config {
        Some(p) => Some(p.as_path()),
        None if default_path.exists() => Some(default_path.as_path()),
        None => None,
    };

    match cli.command {
        Commands::Init { path, force } => {
            if path.exists() && !force {
                anyhow::bail!(
                    "{} already exists (pass --force to overwrite)",
                    path.display()
                );
            }
            let cfg = StentorConfig::default();
            std::fs::create_dir_all("data").context("create data/ directory")?;
            std::fs::write(&path, cfg.render_default_toml())
                .with_context(|| format!("write {}", path.display()))?;
            println!("Initialized {} and data/.", path.display());
            println!("Next: run `stentor doctor` then `stentor serve`.");
        }
        Commands::Serve => {
            let cfg = StentorConfig::load(config_path)?;
            observability::init_tracing(&cfg.observability);
            Stentor::builder()
                .config(cfg)
                .build()
                .await?
                .serve()
                .await?;
        }
        Commands::Doctor => {
            let cfg = StentorConfig::load(config_path)?;
            println!("stentor doctor:");
            println!(
                "  [ok] config valid (listen={}, storage={:?})",
                cfg.server.listen, cfg.storage.backend
            );
            match SqliteStorage::connect(&cfg.storage.url, 1).await {
                Ok(store) => {
                    store.ping().await?;
                    println!("  [ok] database reachable & migrated ({})", cfg.storage.url);
                }
                Err(e) => {
                    println!("  [fail] database error: {e}");
                    anyhow::bail!("doctor checks failed");
                }
            }
            let now_ms = SystemClock.now_ms();
            println!("  [ok] system clock unix_ms={now_ms}");
            println!(
                "  [info] TLS mode={:?} (for public internet, enable TLS or reverse proxy)",
                cfg.tls.mode
            );
            check_calls_doctor(&cfg);
            println!(
                "  [info] E2EE status: MLS (Phase 3/4) + STREAM media (Phase 5) + blinded 1:1 call signaling (Phase 6)."
            );
        }
        Commands::Migrate => {
            let cfg = StentorConfig::load(config_path)?;
            let store = SqliteStorage::connect(&cfg.storage.url, 1).await?;
            store.migrate().await?;
            println!("Migrations up to date ({}).", cfg.storage.url);
        }
        Commands::Backup {
            output,
            passphrase,
            overwrite,
        } => {
            let cfg = StentorConfig::load(config_path)?;
            let db_part = cfg
                .storage
                .url
                .strip_prefix("sqlite://")
                .or_else(|| cfg.storage.url.strip_prefix("sqlite:"))
                .unwrap_or(&cfg.storage.url);
            let db_file = PathBuf::from(db_part.split('?').next().unwrap_or(db_part));
            if db_file.exists() {
                let s = SqliteStorage::connect(&cfg.storage.url, 1).await?;
                let _ = s.checkpoint_wal_passive().await?;
                s.pool().close().await;
            }
            let manifest = stentor::server::backup::create_encrypted_backup(
                &db_file,
                std::path::Path::new(&cfg.blobs.path),
                &output,
                &passphrase,
                &SystemClock,
                &OsRngSource,
                overwrite,
            )
            .map_err(|e| anyhow::anyhow!("backup failed: {e}"))?;
            println!(
                "Encrypted backup written to {} ({} blobs, db_sha256={}).",
                output.display(),
                manifest.blobs.len(),
                manifest.db_sha256_hex
            );
        }
        Commands::Restore {
            input,
            db_path,
            blob_dir,
            passphrase,
            overwrite,
        } => {
            let manifest = stentor::server::backup::restore_encrypted_backup(
                &input,
                &db_path,
                &blob_dir,
                &passphrase,
                overwrite,
            )
            .map_err(|e| anyhow::anyhow!("restore failed: {e}"))?;
            println!(
                "Restored backup from {} to {} ({} blobs).",
                input.display(),
                db_path.display(),
                manifest.blobs.len()
            );
        }
        Commands::BackupVerify { input, passphrase } => {
            let manifest = stentor::server::backup::verify_encrypted_backup(&input, &passphrase)
                .map_err(|e| anyhow::anyhow!("backup verification failed: {e}"))?;
            println!(
                "Backup verified: {} ({} blobs, created_at_ms={}).",
                input.display(),
                manifest.blobs.len(),
                manifest.created_at_ms
            );
        }
        Commands::User { action } => {
            let cfg = StentorConfig::load(config_path)?;
            let store = SqliteStorage::connect(&cfg.storage.url, 1).await?;
            match action {
                UserAction::Add { username, password } => {
                    let norm = normalize_username(&username)?;
                    if password.len() < cfg.auth.min_password_len {
                        anyhow::bail!(
                            "password must be at least {} characters",
                            cfg.auth.min_password_len
                        );
                    }
                    let hash = hash_password(&password, &OsRngSource)?;
                    let acc = AccountRecord {
                        id: AccountId::new_v7(),
                        username: norm.clone(),
                        password_hash: hash,
                        totp_secret: None,
                        disabled: false,
                        created_at_ms: SystemClock.now_ms(),
                    };
                    store.create_account(&acc).await?;
                    println!("Created account @{norm} ({})", acc.id);
                }
                UserAction::List => {
                    let accounts = store.list_accounts().await?;
                    if accounts.is_empty() {
                        println!("No accounts registered.");
                    } else {
                        for a in accounts {
                            let state = if a.disabled { "disabled" } else { "active" };
                            println!("@{}  {}  [{}]", a.username, a.id, state);
                        }
                    }
                }
                UserAction::Disable { username } => {
                    let norm = normalize_username(&username)?;
                    let acc = store
                        .get_account_by_username(&norm)
                        .await?
                        .context("account not found")?;
                    store.set_account_disabled(acc.id, true).await?;
                    println!("Disabled @{norm}");
                }
            }
        }
        Commands::Invite { action } => {
            let cfg = StentorConfig::load(config_path)?;
            let server = Stentor::builder().config(cfg).build().await?;
            match action {
                InviteAction::Create {
                    max_uses,
                    ttl_hours,
                } => {
                    let code = create_invite_code(&server.state(), max_uses, ttl_hours)
                        .await
                        .map_err(|e| anyhow::anyhow!(e))?;
                    println!("Invite code (save now — only hash is stored): {code}");
                }
            }
        }
        Commands::Keys { action } => match action {
            KeysAction::Info => {
                println!("Stentor key custody info:");
                println!(
                    "  Server holds NO plaintext message encryption keys (blind server design)."
                );
                println!("  Device bearer tokens are hashed with SHA-256 at rest.");
                println!("  Passwords are hashed with Argon2id.");
                println!("  MLS (RFC 9420) identity & KeyPackage directory arrive in Phase 3.");
            }
            KeysAction::Verify => {
                let sample = OsRngSource.random_array::<32>()?;
                let h = hash_opaque_token(&hex::encode(sample));
                assert_eq!(h.len(), 64);
                println!("  [ok] OS CSPRNG & SHA-256 token hashing operational.");
                println!(
                    "  [ok] insecure-test-cipher feature enabled: {}",
                    cfg!(feature = "insecure-test-cipher")
                );
            }
        },
        Commands::Chat {
            url,
            token,
            peer_account,
        } => {
            run_chat_demo(&url, &token, &peer_account).await?;
        }
    }

    Ok(())
}

fn check_calls_doctor(cfg: &StentorConfig) {
    use std::net::{TcpListener, UdpSocket};
    use stentor::core::config::TurnsMode;

    if !cfg.calls.turn_enabled {
        println!("  [info] STUN/TURN disabled (calls.turn_enabled=false)");
        return;
    }

    match UdpSocket::bind(&cfg.calls.turn_listen_udp) {
        Ok(sock) => {
            let local = sock
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| cfg.calls.turn_listen_udp.clone());
            println!("  [ok] STUN/TURN UDP port bindable ({local})");
        }
        Err(e) => {
            println!(
                "  [warn] STUN/TURN UDP {} not bindable right now: {e}",
                cfg.calls.turn_listen_udp
            );
        }
    }

    match TcpListener::bind(&cfg.calls.turn_listen_tcp) {
        Ok(sock) => {
            let local = sock
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| cfg.calls.turn_listen_tcp.clone());
            println!("  [ok] STUN/TURN TCP port bindable ({local})");
        }
        Err(e) => {
            println!(
                "  [warn] STUN/TURN TCP {} not bindable right now: {e}",
                cfg.calls.turn_listen_tcp
            );
        }
    }

    let [min_p, max_p] = cfg.calls.udp_port_range;
    println!(
        "  [info] TURN relay range: UDP {min_p}-{max_p}, public_ip={}, realm={}",
        cfg.calls.public_ip, cfg.calls.realm
    );
    if cfg.calls.public_ip == "127.0.0.1" || cfg.calls.public_ip == "::1" {
        println!(
            "  [warn] calls.public_ip is loopback ({}); remote peers need a routable IP",
            cfg.calls.public_ip
        );
    }

    match cfg.calls.turns_mode {
        TurnsMode::Port5349 => {
            println!(
                "  [info] TURNS mode=port_5349 (listener={}): dedicated port; open TCP :5349 on firewall (no L7 proxy needed)",
                cfg.calls.turns_listen
            );
        }
        TurnsMode::DedicatedIp443 => {
            println!(
                "  [info] TURNS mode=dedicated_ip_443 (listener={}): bind TURNS on :443 of a secondary IP separate from HTTPS/WSS",
                cfg.calls.turns_listen
            );
        }
        TurnsMode::ExternalSniMux => {
            println!(
                "  [info] TURNS mode=external_sni_mux (listener={}): requires an L4 SNI/ALPN mux (nginx stream / HAProxy); L7 HTTP proxies cannot forward raw TURNS",
                cfg.calls.turns_listen
            );
        }
        TurnsMode::Off => {
            println!(
                "  [info] TURNS mode=off: plain UDP/TCP STUN/TURN only (or delegate TLS to external coturn)"
            );
        }
    }

    if cfg.calls.turns_mode != TurnsMode::Off && cfg.calls.turns_listen == cfg.server.listen {
        println!(
            "  [warn] calls.turns_listen ({}) matches server.listen ({}) — HTTPS/WSS and TURNS cannot share one listener without an L4 SNI/ALPN mux",
            cfg.calls.turns_listen, cfg.server.listen
        );
    }
}

async fn run_chat_demo(url: &str, token: &str, peer_account: &str) -> Result<()> {
    use futures_util::{SinkExt, StreamExt};
    use stentor::core::{ConversationId, MessageId};
    use stentor::proto::{
        Auth, Hello, Lane, RetentionClass, SendRequest, decode_envelope, encode_envelope, envelope,
        make_envelope, send_request::Target,
    };
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio_tungstenite::tungstenite::Message as WsMsg;

    let peer = AccountId::parse_str(peer_account)?;
    let (mut ws, _) = tokio_tungstenite::connect_async(url)
        .await
        .context("connect websocket")?;

    let hello = make_envelope(
        MessageId::new_v7().to_vec(),
        envelope::Body::Hello(Hello {
            client_version: env!("CARGO_PKG_VERSION").into(),
            capabilities: vec!["opaque-v1".into()],
        }),
    );
    ws.send(WsMsg::Binary(
        encode_envelope(&hello, 256 * 1024)?.to_vec().into(),
    ))
    .await?;

    let auth = make_envelope(
        MessageId::new_v7().to_vec(),
        envelope::Body::Auth(Auth {
            device_token: token.as_bytes().to_vec().into(),
            resume_token: Default::default(),
        }),
    );
    ws.send(WsMsg::Binary(
        encode_envelope(&auth, 256 * 1024)?.to_vec().into(),
    ))
    .await?;

    let ready_msg = ws.next().await.context("server closed before Ready")??;
    let WsMsg::Binary(raw_ready) = ready_msg else {
        anyhow::bail!("unexpected non-binary Ready frame");
    };
    let ready_env = decode_envelope(&raw_ready, 256 * 1024)?;
    let my_account = match ready_env.body {
        Some(envelope::Body::Ready(r)) => AccountId::try_from_slice(&r.account_id)?,
        Some(envelope::Body::Error(e)) => anyhow::bail!("auth failed: {}", e.message),
        _ => anyhow::bail!("unexpected handshake response"),
    };
    let conv_id = ConversationId::direct(my_account, peer);
    println!("Connected! Direct conversation: {conv_id}. Type messages and press Enter.");

    let (mut sink, mut stream) = ws.split();
    let recv_task = tokio::spawn(async move {
        while let Some(Ok(WsMsg::Binary(bin))) = stream.next().await {
            if let Ok(env) = decode_envelope(&bin, 256 * 1024)
                && let Some(envelope::Body::Deliver(d)) = env.body
            {
                let text = String::from_utf8_lossy(&d.ciphertext);
                println!("\n[seq {}] {text}", d.mailbox_seq);
            }
        }
    });

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let msg_id = MessageId::new_v7();
        let req = make_envelope(
            msg_id.to_vec(),
            envelope::Body::Send(SendRequest {
                client_msg_id: msg_id.to_vec().into(),
                conversation_id: conv_id.to_vec().into(),
                target: Some(Target::GroupId(conv_id.to_vec().into())),
                ciphertext: line.into_bytes().into(),
                lane: Lane::Reliable as i32,
                retention: RetentionClass::Application as i32,
                ttl_seconds: 0,
            }),
        );
        let bytes = encode_envelope(&req, 256 * 1024)?;
        sink.send(WsMsg::Binary(bytes.to_vec().into())).await?;
    }
    recv_task.abort();
    Ok(())
}
