//! `lp` — LocalPass from the command line. Useful as a headless sync peer and
//! for testing sync between machines before the GUI is involved.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use lp_core::passgen::PasswordOptions;
use lp_engine::import_export::{read_import_file, read_import_keyfile};
use lp_engine::{
    Engine, EngineConfig, EngineEvent, FileSecretStore, ItemInput, ItemQuery, VaultStatus,
};
use lp_sync::discovery::{Discovery, DiscoveryEvent, SYNC_SERVICE};
use lp_sync::netutil;
use lp_sync::service::{DEFAULT_PORT, SyncEvent};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "lp",
    version,
    about = "LocalPass: a fully local password manager with LAN sync"
)]
struct Cli {
    /// Where this device's vault lives.
    #[arg(
        long,
        env = "LOCALPASS_DIR",
        default_value = ".localpass-dev/cli",
        global = true
    )]
    data_dir: PathBuf,
    /// TCP port for sync (falls back to a free port if taken).
    #[arg(long, env = "LOCALPASS_PORT", default_value_t = DEFAULT_PORT, global = true)]
    port: u16,
    /// Disable mDNS discovery (use --addr / peer-add instead).
    #[arg(long, global = true)]
    no_mdns: bool,
    /// Read the master password from this environment variable instead of prompting.
    #[arg(long, global = true)]
    password_env: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new vault on this device.
    Init {
        #[arg(long)]
        name: String,
    },
    /// Join an existing vault with the code shown on another device.
    Join {
        /// The 8-digit code (or a localpass://pair?... QR payload).
        code: String,
        /// Address of the inviting device, if discovery can't find it.
        #[arg(long)]
        addr: Vec<String>,
        #[arg(long)]
        name: String,
    },
    /// Show vault, device and sync status.
    Status,
    /// List items.
    List {
        #[arg(long)]
        search: Option<String>,
        #[arg(long)]
        trash: bool,
    },
    /// Show one item, including secrets.
    Show { id: String },
    /// Add a login.
    Add {
        #[arg(long)]
        title: String,
        #[arg(long, default_value = "")]
        username: String,
        #[arg(long)]
        password: Option<String>,
        /// Generate a random password.
        #[arg(long)]
        generate: bool,
        #[arg(long)]
        url: Vec<String>,
        #[arg(long, default_value = "")]
        notes: String,
        /// otpauth:// URI or base32 secret.
        #[arg(long, default_value = "")]
        totp: String,
    },
    /// Change an item's password (or generate a new one).
    SetPassword {
        id: String,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        generate: bool,
    },
    /// Move an item to the trash (or delete it permanently with --purge).
    Rm {
        id: String,
        #[arg(long)]
        purge: bool,
    },
    /// Generate a password.
    Gen {
        #[arg(long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        no_symbols: bool,
    },
    /// Show the current 2FA code of an item.
    Totp { id: String },
    /// List devices in the vault.
    Devices,
    /// Revoke a lost device (by id from `devices`).
    Revoke { device: String },
    /// Open an invite for a new device and keep syncing until it joins.
    Invite {
        /// Approve the joining device without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Run the background sync service until Ctrl+C.
    Serve,
    /// Sync once with every reachable device (or one address) and exit.
    Sync {
        #[arg(long)]
        addr: Option<String>,
    },
    /// Remember a device's address for networks without mDNS.
    PeerAdd {
        addr: String,
        /// Allow a non-private address.
        #[arg(long)]
        allow_public: bool,
    },
    /// Import a Bitwarden .json/.csv, browser .csv, KeePass .kdbx or .lpbackup file.
    Import {
        file: PathBuf,
        /// Env var holding the KeePass or backup password.
        #[arg(long)]
        file_password_env: Option<String>,
        /// KeePass key file.
        #[arg(long)]
        keyfile: Option<PathBuf>,
    },
    /// Export the vault: an encrypted backup (default) or plain Bitwarden JSON (--plain).
    Export {
        file: PathBuf,
        #[arg(long)]
        plain: bool,
        /// Env var holding the backup password.
        #[arg(long)]
        file_password_env: Option<String>,
    },
    /// Check what this network allows (interfaces, port, mDNS).
    Doctor,
    /// Delete this device's vault data (other devices keep theirs).
    Leave {
        #[arg(long)]
        yes: bool,
    },
    /// Replace this vault with a new one (new keys and identity, the same content). Upgrades
    /// an old-format vault and removes devices: every other device must rejoin with `lp rejoin`.
    /// The old vault is kept as an archive.
    Recover {
        /// Replace without asking.
        #[arg(long)]
        yes: bool,
    },
    /// Join a recovered vault with the code shown on its device, while this device still has
    /// its old vault, and import this device's changes the new vault does not have.
    Rejoin {
        /// The 8-digit code (or a localpass://pair?... QR payload).
        code: String,
        /// Address of the inviting device, if discovery can't find it.
        #[arg(long)]
        addr: Vec<String>,
        /// This device's name in the new vault (default: its current name).
        #[arg(long)]
        name: Option<String>,
        /// Which changes to import: `all`, `none` or a comma-separated list of change ids.
        /// Default: ask for each change, or `none` when not run interactively. `none` still
        /// joins the new vault and keeps the old one as an archive.
        #[arg(long)]
        import: Option<String>,
    },
    /// Show recovery archives and, unlocked, the devices that still have to rejoin.
    RecoveryStatus,
    /// Delete a recovery archive (generation and vault fingerprint from `recovery-status`).
    ArchiveDelete {
        generation: u64,
        fingerprint: String,
    },
}

/// What `lp rejoin --import` asked for.
#[derive(Debug, PartialEq, Eq)]
enum ImportChoice {
    All,
    None,
    Ids(Vec<String>),
}

fn parse_import(s: &str) -> Result<ImportChoice> {
    let s = s.trim();
    Ok(match s.to_ascii_lowercase().as_str() {
        "all" => ImportChoice::All,
        "none" => ImportChoice::None,
        _ => {
            let ids: Vec<String> = s
                .split(',')
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .map(str::to_string)
                .collect();
            if ids.is_empty() {
                bail!("--import takes all, none or a comma-separated list of change ids");
            }
            ImportChoice::Ids(ids)
        }
    })
}

fn ask_yes(question: &str) -> bool {
    use std::io::Write;
    print!("{question} [y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    line.trim().eq_ignore_ascii_case("y")
}

fn interactive() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal()
}

/// Unlocks with the master password and returns it (recovery checks it again).
fn unlock_with_password(cli: &Cli, engine: &Engine) -> Result<Zeroizing<String>> {
    if engine.status() == VaultStatus::NoVault {
        bail!("no vault here yet: run `lp init` or `lp join`");
    }
    let pw = password(cli, "Master password: ")?;
    if engine.status() == VaultStatus::Locked {
        engine.unlock(&pw).context("unlock")?;
    }
    Ok(pw)
}

fn print_preview(p: &lp_engine::RecoveryPreview) {
    let c = &p.counts;
    println!(
        "Vault {} (format {}, generation {})",
        p.source.vault_fingerprint, p.source.format, p.source.generation
    );
    println!(
        "  items {} (+{} in the trash), folders {}, passkeys {}, earlier values {}, \
         conflicted fields {}, deleted for good {}",
        c.live_items,
        c.trashed_items,
        c.folders,
        c.passkeys,
        c.history_values,
        c.conflicted_fields,
        c.purged
    );
    let r = &p.review;
    if r.future_dated + r.out_of_range + r.flagged > 0 || r.undecryptable > 0 {
        println!(
            "  to check: {} future-dated, {} out of range, {} flagged, {} undecryptable",
            r.future_dated, r.out_of_range, r.flagged, r.undecryptable
        );
    }
    let others: Vec<_> = p.devices.iter().filter(|d| !d.is_this_device).collect();
    if others.is_empty() {
        println!("  no other device");
    } else {
        println!(
            "  other devices ({} must rejoin):",
            p.effects.devices_that_must_rejoin
        );
        for d in others {
            println!(
                "    {:<20} {:<8} {:<8} {}",
                d.name, d.platform, d.status, d.fingerprint
            );
        }
    }
    println!("What happens:");
    println!("  - a new vault with new keys; this device gets a new identity");
    println!("  - the old vault stays on this device as an archive");
    println!("  - other devices must join the new vault again (`lp rejoin`)");
    println!("  - browser and Windows passkey sessions close and reconnect");
    if p.effects.quick_unlock_will_be_disabled {
        println!("  - quick unlock is turned off (turn it on again afterwards)");
    }
    if p.effects.legacy_migration {
        println!("  - the vault is upgraded to the current format");
    }
}

/// One review line. The engine never puts a secret value into a change.
fn change_line(n: usize, ch: &lp_engine::SurvivorChange) -> String {
    let mut line = format!(
        "{n:>3}. {}{} {}",
        if ch.conflict { "! " } else { "" },
        ch.kind,
        ch.item_title.as_deref().unwrap_or("")
    );
    if let Some(label) = ch.field_label.as_deref().or(ch.field.as_deref()) {
        line.push_str(&format!(" / {label}"));
    }
    if ch.secret {
        line.push_str(" (secret, not shown)");
    } else {
        if let Some(v) = &ch.this_value {
            line.push_str(&format!(": here {v:?}"));
        }
        if let Some(v) = &ch.new_vault_value {
            line.push_str(&format!(", new vault {v:?}"));
        }
    }
    if let Some(note) = &ch.note {
        line.push_str(&format!(" ({note})"));
    }
    line.push_str(&format!("\n       id {}", ch.id));
    line
}

fn password(cli: &Cli, prompt: &str) -> Result<Zeroizing<String>> {
    if let Some(var) = &cli.password_env {
        return Ok(Zeroizing::new(
            std::env::var(var).with_context(|| format!("${var} is not set"))?,
        ));
    }
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}

fn new_password(cli: &Cli) -> Result<Zeroizing<String>> {
    let first = password(cli, "New master password: ")?;
    if cli.password_env.is_none() {
        let again = password(cli, "Repeat master password: ")?;
        if *first != *again {
            bail!("passwords don't match");
        }
    }
    Ok(first)
}

fn open(cli: &Cli, auto_approve: bool) -> Result<Engine> {
    let mut config = EngineConfig::new(&cli.data_dir, std::env::consts::OS);
    config.sync.port = cli.port;
    config.sync.mdns = !cli.no_mdns;
    config.auto_approve_joins = auto_approve;
    let secrets = Arc::new(FileSecretStore::new(cli.data_dir.join("device.key")));
    Engine::open(config, secrets).context("opening vault")
}

fn unlock(cli: &Cli, engine: &Engine) -> Result<()> {
    match engine.status() {
        VaultStatus::NoVault => bail!("no vault here yet: run `lp init` or `lp join`"),
        VaultStatus::Unlocked => Ok(()),
        VaultStatus::Locked => {
            let pw = password(cli, "Master password: ")?;
            engine.unlock(&pw).context("unlock")
        }
    }
}

fn generated(length: usize, symbols: bool) -> Result<String> {
    let opts = PasswordOptions {
        length,
        symbols,
        ..Default::default()
    };
    Ok(Engine::generate_password(&opts)?.to_string())
}

fn ago(ms: Option<u64>) -> String {
    match ms {
        None => "never".into(),
        Some(t) => {
            let secs = lp_core::hlc::now_ms().saturating_sub(t) / 1000;
            match secs {
                0..=59 => format!("{secs}s ago"),
                60..=3599 => format!("{}m ago", secs / 60),
                3600..=86399 => format!("{}h ago", secs / 3600),
                _ => format!("{}d ago", secs / 86400),
            }
        }
    }
}

fn print_event(ev: &EngineEvent) {
    match ev {
        EngineEvent::Sync(SyncEvent::Listening { port }) => println!("listening on port {port}"),
        EngineEvent::Sync(SyncEvent::PeerDiscovered { device, addrs }) => {
            println!(
                "found peer {} at {addrs:?}",
                device
                    .map(|d| d.fingerprint())
                    .unwrap_or_else(|| "(new device)".into())
            )
        }
        EngineEvent::Sync(SyncEvent::SyncCompleted {
            peer,
            addr,
            received,
            sent,
            clock_skew_ms,
            ..
        }) => {
            println!(
                "synced with {} ({addr}): received {received}, sent {sent}",
                peer.fingerprint()
            );
            if clock_skew_ms.abs() > lp_sync::service::SKEW_WARN_MS {
                println!(
                    "  warning: that device's clock is {}s off",
                    clock_skew_ms / 1000
                );
            }
        }
        EngineEvent::Sync(SyncEvent::SyncFailed { addr, error, .. }) => {
            println!("sync with {addr} failed: {error}")
        }
        EngineEvent::Sync(SyncEvent::NetworkChanged { ips }) => {
            println!("network changed: {ips:?}")
        }
        EngineEvent::Sync(SyncEvent::ForkDetected { op, .. }) => {
            println!("WARNING: forked log detected at {op:?}")
        }
        EngineEvent::Sync(SyncEvent::InviteWrongCode { attempts_left }) => {
            println!("someone entered a wrong code ({attempts_left} attempts left)")
        }
        EngineEvent::PairingFinished { device, error } => match (device, error) {
            (Some(d), _) => println!("device {} joined", &d[..8]),
            (_, Some(e)) => println!("invite ended: {e}"),
            _ => {}
        },
        _ => {}
    }
}

async fn wait_ctrl_c(engine: &Engine, until_paired: bool) -> Result<()> {
    let mut rx = engine.subscribe();
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(()),
            ev = rx.recv() => match ev {
                Ok(EngineEvent::PairingRequest(req)) => {
                    println!(
                        "\n'{}' ({}) wants to join. Fingerprint: {}",
                        req.device_name, req.platform, req.fingerprint
                    );
                    let answer = tokio::task::spawn_blocking(|| {
                        print!("Approve? [y/N] ");
                        use std::io::Write;
                        let _ = std::io::stdout().flush();
                        let mut line = String::new();
                        let _ = std::io::stdin().read_line(&mut line);
                        line.trim().eq_ignore_ascii_case("y")
                    })
                    .await?;
                    engine.invite_respond(req.request_id, answer)?;
                }
                Ok(ev) => {
                    print_event(&ev);
                    if until_paired && matches!(ev, EngineEvent::PairingFinished { device: Some(_), .. }) {
                        // Give the first sync a moment, then exit.
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        return Ok(());
                    }
                }
                Err(_) => {}
            }
        }
    }
}

async fn doctor(cli: &Cli) -> Result<()> {
    println!("Local addresses:");
    let ips = netutil::local_ips();
    if ips.is_empty() {
        println!("  none — this device isn't on a local network");
    }
    for ip in &ips {
        println!("  {ip}");
    }
    match std::net::TcpListener::bind(("0.0.0.0", cli.port)) {
        Ok(_) => println!("Port {}: free", cli.port),
        Err(e) => println!(
            "Port {}: unavailable ({e}) — another LocalPass instance may be running",
            cli.port
        ),
    }
    println!("Browsing mDNS for LocalPass devices (5s)...");
    match Discovery::start().and_then(|d| Ok((d.browse(SYNC_SERVICE)?, d))) {
        Err(e) => println!("  mDNS unavailable: {e}"),
        Ok((mut rx, _d)) => {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let mut n = 0;
            while let Ok(Some(ev)) = tokio::time::timeout_at(deadline, rx.recv()).await {
                if let DiscoveryEvent::Found(f) = ev {
                    n += 1;
                    println!("  found {} at {:?}", f.fullname, f.addrs);
                }
            }
            if n == 0 {
                println!("  nothing found. If other devices run LocalPass on this network:");
                println!(
                    "   - the network may block multicast or device-to-device traffic (common on work/guest Wi-Fi);"
                );
                println!(
                    "   - try `lp peer-add <ip>` with the address the other device shows, or use a phone hotspot."
                );
            }
        }
    }
    if cfg!(windows) {
        println!(
            "Windows: if other devices can't reach this one, allow LocalPass through Windows Defender Firewall"
        );
        println!("  (Settings > Privacy & security > Windows Security > Firewall > Allow an app).");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let default_level = if matches!(cli.cmd, Cmd::Serve | Cmd::Invite { .. }) {
        "info"
    } else {
        "warn"
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_level)),
        )
        .with_target(false)
        .init();

    if let Cmd::Doctor = cli.cmd {
        return doctor(&cli).await;
    }
    if let Cmd::Gen { length, no_symbols } = cli.cmd {
        println!("{}", generated(length, !no_symbols)?);
        return Ok(());
    }

    let auto_approve = matches!(cli.cmd, Cmd::Invite { yes: true });
    let engine = open(&cli, auto_approve)?;
    match &cli.cmd {
        Cmd::Init { name } => {
            if engine.status() != VaultStatus::NoVault {
                bail!("this device already has a vault");
            }
            let pw = new_password(&cli)?;
            engine.create_vault(&pw, name)?;
            println!("Vault created. This device: {name}");
            println!("Next: run `lp invite` here, then `lp join <code>` on another device.");
        }
        Cmd::Join { code, addr, name } => {
            let pw = new_password(&cli)?;
            println!("Looking for the inviting device...");
            engine.join(code, addr, &pw, name).await?;
            println!(
                "Joined. {} items synced.",
                engine.list_items(&ItemQuery::default())?.len()
            );
        }
        Cmd::Status => {
            println!("Vault: {:?}", engine.status());
            if let Some(id) = engine.device_id() {
                println!(
                    "This device: {} ({})",
                    engine.device_name().unwrap_or_default(),
                    &id[..16]
                );
            }
            println!(
                "Addresses others can use: {:?}",
                netutil::local_addrs(cli.port)
            );
        }
        Cmd::List { search, trash } => {
            unlock(&cli, &engine)?;
            let items = engine.list_items(&ItemQuery {
                search: search.clone(),
                trash: *trash,
                ..Default::default()
            })?;
            for i in &items {
                let flags = format!(
                    "{}{}{}",
                    if i.favorite { "★" } else { " " },
                    if i.has_totp { "⏱" } else { " " },
                    if i.conflicted { "!" } else { " " }
                );
                println!("{}  {flags}  {:<30} {}", &i.id[..8], i.title, i.subtitle);
            }
            println!("{} items", items.len());
        }
        Cmd::Show { id } => {
            unlock(&cli, &engine)?;
            let id = resolve_id(&engine, id)?;
            let v = engine.get_item(&id)?;
            println!("{} ({})", v.title, v.kind);
            println!("  id:       {}", v.id);
            println!("  username: {}", v.username);
            println!("  password: {}", v.password);
            for u in &v.urls {
                println!("  url:      {u}");
            }
            if !v.totp.is_empty() {
                let code = engine.totp_code(&id)?;
                println!("  2FA code: {} ({}s left)", code.code, code.remaining);
            }
            if !v.notes.is_empty() {
                println!("  notes:    {}", v.notes);
            }
            println!("  updated by {} {}", v.updated_by, ago(Some(v.updated_ms)));
            for c in &v.conflicts {
                println!(
                    "  CONFLICT on {}: current '{}' vs:",
                    c.field, c.current.value
                );
                for a in &c.alternatives {
                    println!("     '{}' from {} ({})", a.value, a.device, a.op);
                }
            }
        }
        Cmd::Add {
            title,
            username,
            password: pw,
            generate,
            url,
            notes,
            totp,
        } => {
            unlock(&cli, &engine)?;
            let pw = match (pw, generate) {
                (Some(p), _) => p.clone(),
                (None, true) => generated(20, true)?,
                (None, false) => String::new(),
            };
            let id = engine.save_item(&ItemInput {
                title: title.clone(),
                username: username.clone(),
                password: pw,
                urls: url.clone(),
                notes: notes.clone(),
                totp: totp.clone(),
                ..Default::default()
            })?;
            println!("added {id}");
            sync_briefly(&engine).await;
        }
        Cmd::SetPassword {
            id,
            password: pw,
            generate,
        } => {
            unlock(&cli, &engine)?;
            let id = resolve_id(&engine, id)?;
            let v = engine.get_item(&id)?;
            let pw = match (pw, generate) {
                (Some(p), _) => p.clone(),
                (None, true) => generated(20, true)?,
                (None, false) => bail!("give --password or --generate"),
            };
            engine.save_item(&ItemInput {
                id: Some(v.id),
                kind: v.kind,
                title: v.title,
                username: v.username,
                password: pw,
                urls: v.urls,
                notes: v.notes,
                totp: v.totp,
                folder: v.folder,
                favorite: v.favorite,
                card: v.card,
                custom: v.custom,
            })?;
            println!("password updated");
            sync_briefly(&engine).await;
        }
        Cmd::Rm { id, purge } => {
            unlock(&cli, &engine)?;
            let id = resolve_id(&engine, id)?;
            if *purge {
                engine.purge_item(&id)?
            } else {
                engine.trash_item(&id)?
            }
            println!("{}", if *purge { "deleted" } else { "moved to trash" });
            sync_briefly(&engine).await;
        }
        Cmd::Totp { id } => {
            unlock(&cli, &engine)?;
            let id = resolve_id(&engine, id)?;
            let c = engine.totp_code(&id)?;
            println!("{} ({}s left)", c.code, c.remaining);
        }
        Cmd::Devices => {
            unlock(&cli, &engine)?;
            for d in engine.devices()? {
                println!(
                    "{} {:<20} {:<8} {}  last sync {}{}",
                    &d.id[..16],
                    d.name,
                    d.status,
                    d.fingerprint,
                    if d.this_device {
                        "-".to_string()
                    } else {
                        ago(d.last_sync_ms)
                    },
                    if d.this_device { "  (this device)" } else { "" }
                );
            }
        }
        Cmd::Revoke { device } => {
            unlock(&cli, &engine)?;
            let full = engine
                .devices()?
                .into_iter()
                .find(|d| d.id.starts_with(device.as_str()))
                .context("no such device")?;
            engine.revoke(&full.id)?;
            println!(
                "revoked {}; other devices learn this when they next sync",
                full.name
            );
            sync_briefly(&engine).await;
        }
        Cmd::Invite { .. } => {
            unlock(&cli, &engine)?;
            engine.start_sync().await?;
            let inv = engine.invite_start()?;
            println!(
                "On the new device run:\n  lp join {} --name <name>",
                inv.code_display
            );
            println!(
                "If it can't find this device, add: {}",
                inv.addrs
                    .iter()
                    .map(|a| format!("--addr {a}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            );
            println!(
                "Code expires in {} minutes. Ctrl+C to cancel.",
                inv.expires_in_secs / 60
            );
            wait_ctrl_c(&engine, true).await?;
            engine.invite_cancel();
        }
        Cmd::Serve => {
            engine.start_sync().await?;
            println!("Syncing in the background (vault stays locked). Ctrl+C to stop.");
            println!("Addresses: {:?}", engine.sync_status().listen_addrs);
            wait_ctrl_c(&engine, false).await?;
        }
        Cmd::Sync { addr } => {
            engine.start_sync().await?;
            match addr {
                Some(a) => {
                    let a = lp_engine::devices::parse_addr(a).context("expected ip or ip:port")?;
                    engine.sync_with(a, false).await?;
                    println!("synced with {a}");
                }
                None => {
                    if !cli.no_mdns {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    let results = engine.sync_now().await?;
                    if results.is_empty() {
                        println!("no devices found; try --addr <ip> or `lp doctor`");
                    }
                    for r in results {
                        match r.result {
                            Ok((rx, tx)) => println!("{}: received {rx}, sent {tx}", r.addr),
                            Err(e) => println!("{}: {e}", r.addr),
                        }
                    }
                }
            }
        }
        Cmd::Import {
            file,
            file_password_env,
            keyfile,
        } => {
            unlock(&cli, &engine)?;
            let bytes =
                read_import_file(file).with_context(|| format!("reading {}", file.display()))?;
            let keyfile = keyfile.as_ref().map(read_import_keyfile).transpose()?;
            let needs_pw = bytes.starts_with(b"LPBACKUP") || lp_import_kind(&bytes) == Some("kdbx");
            let file_pw = match (file_password_env, needs_pw) {
                (Some(var), _) => Some(Zeroizing::new(
                    std::env::var(var).with_context(|| format!("${var} is not set"))?,
                )),
                (None, true) => Some(Zeroizing::new(rpassword::prompt_password(
                    "File password: ",
                )?)),
                (None, false) => None,
            };
            let r = engine.import_file(
                &bytes,
                file_pw.as_deref().map(|s| s.as_str()),
                keyfile.as_ref().map(|k| k.as_slice()),
                true,
            )?;
            println!(
                "{}: imported {}, skipped {} duplicates",
                r.format, r.imported, r.duplicates
            );
            for w in &r.warnings {
                println!("  warning: {w}");
            }
            println!(
                "Delete the source file if it isn't encrypted: it contains your passwords in plain text."
            );
            sync_briefly(&engine).await;
        }
        Cmd::Export {
            file,
            plain,
            file_password_env,
        } => {
            unlock(&cli, &engine)?;
            if *plain {
                let json = Zeroizing::new(engine.export_json()?);
                lp_files::write(file, json.as_bytes())?;
                println!(
                    "wrote UNENCRYPTED export to {} — keep it safe and delete it when done",
                    file.display()
                );
                let left_out = engine.passkeys_left_out_of_plain_export()?;
                if left_out > 0 {
                    println!(
                        "{left_out} passkey(s) are not in this file; only the encrypted backup carries them"
                    );
                }
            } else {
                let pw = match file_password_env {
                    Some(var) => Zeroizing::new(
                        std::env::var(var).with_context(|| format!("${var} is not set"))?,
                    ),
                    None => Zeroizing::new(rpassword::prompt_password("Backup password: ")?),
                };
                lp_files::write(file, &engine.export_backup(&pw)?)?;
                println!("wrote encrypted backup to {}", file.display());
            }
        }
        Cmd::PeerAdd { addr, allow_public } => {
            engine.add_manual_peer(addr, *allow_public)?;
            println!("remembered {addr}");
        }
        Cmd::Leave { yes } => {
            if !yes {
                bail!("this deletes the vault from this device; re-run with --yes");
            }
            engine.leave_vault()?;
            println!("vault data removed from this device");
        }
        Cmd::Recover { yes } => {
            let pw = unlock_with_password(&cli, &engine)?;
            println!("Checking the vault...");
            let preview = engine.recovery_preview(&pw).await?;
            print_preview(&preview);
            if !yes && !(interactive() && ask_yes("Replace the vault now?")) {
                engine.recovery_cancel(&preview.token)?;
                println!("nothing was changed");
                engine.stop_sync();
                return Ok(());
            }
            let report = engine.recovery_commit(&preview.token).await?;
            println!(
                "Vault replaced. New vault {} (generation {}); the old one is archive {}.",
                report.new_vault_fingerprint, report.new_generation, report.archived_generation
            );
            println!(
                "  carried over: {} items, {} folders, {} values",
                report.replay.items, report.replay.folders, report.replay.entries
            );
            if !report.devices_to_rejoin.is_empty() {
                println!("  devices that must rejoin (run `lp invite` here, `lp rejoin` there):");
                for d in &report.devices_to_rejoin {
                    println!("    {:<20} {}", d.name, d.fingerprint);
                }
            }
            if report.quick_unlock_was_enabled {
                println!("  quick unlock was turned off; turn it on again in the app");
            }
            for w in &report.warnings {
                println!("  warning: {w}");
            }
        }
        Cmd::Rejoin {
            code,
            addr,
            name,
            import,
        } => {
            let choice = import.as_deref().map(parse_import).transpose()?;
            let pw = unlock_with_password(&cli, &engine)?;
            let name = match name {
                Some(n) => n.clone(),
                None => engine.device_name().unwrap_or_default(),
            };
            println!("Looking for the inviting device...");
            let preview = engine.survivor_join(code, addr, &pw, &name).await?;
            println!(
                "New vault {}{}",
                preview.new_vault.fingerprint,
                match &preview.new_vault.source_fingerprint {
                    Some(src) => format!(" (recovered from {src})"),
                    None => String::new(),
                }
            );
            if !preview.new_vault.baseline_applies {
                println!("  it was not recovered from this vault: every value here is offered");
            }
            println!(
                "{} change(s) here that the new vault does not have (! = changed on both):",
                preview.changes.len()
            );
            for (i, ch) in preview.changes.iter().enumerate() {
                println!("{}", change_line(i + 1, ch));
            }
            let s = &preview.skipped;
            println!(
                "  not offered: {} identical, {} deleted for good in the new vault, {} \
                 undecryptable, {} passkeys already there",
                s.identical, s.purged_in_new_vault, s.undecryptable, s.passkey_already_there
            );
            let choice = choice.unwrap_or_else(|| {
                if interactive() {
                    let picked = preview
                        .changes
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| ask_yes(&format!("Import change {}?", i + 1)))
                        .map(|(_, ch)| ch.id.clone())
                        .collect();
                    ImportChoice::Ids(picked)
                } else {
                    ImportChoice::None
                }
            });
            let selected: Vec<String> = match choice {
                ImportChoice::All => preview.changes.iter().map(|c| c.id.clone()).collect(),
                ImportChoice::None => Vec::new(),
                ImportChoice::Ids(ids) => ids,
            };
            if let Some(unknown) = selected
                .iter()
                .find(|id| !preview.changes.iter().any(|c| &c.id == *id))
            {
                engine.survivor_cancel(&preview.token)?;
                bail!("unknown change id {unknown}; nothing was changed");
            }
            let report = match engine.survivor_commit(&preview.token, &selected).await {
                Ok(r) => r,
                Err(e) => {
                    let _ = engine.survivor_cancel(&preview.token);
                    return Err(e.into());
                }
            };
            println!(
                "Joined the new vault {} (generation {}); the old one is archive {}.",
                report.new_vault_fingerprint, report.new_generation, report.archived_generation
            );
            println!(
                "  imported {}, not selected {}, conflicts to resolve {}",
                report.imported, report.skipped, report.conflicts
            );
            if report.quick_unlock_was_enabled {
                println!("  quick unlock was turned off; turn it on again in the app");
            }
            for w in &report.warnings {
                println!("  warning: {w}");
            }
            sync_briefly(&engine).await;
        }
        Cmd::RecoveryStatus => {
            if engine.status() == VaultStatus::Locked {
                unlock(&cli, &engine)?;
            }
            let st = engine.recovery_status()?;
            if st.in_progress {
                println!("A recovery or rejoin is in progress.");
            }
            if let Some(from) = &st.recovered_from {
                println!(
                    "This vault was recovered from {} (format {}) {}",
                    from.vault_fingerprint,
                    from.format,
                    ago(Some(from.taken_ms))
                );
            }
            for d in &st.outstanding_devices {
                println!("  {:<20} {:<12} {}", d.name, d.status, d.fingerprint);
            }
            if st.archives.is_empty() {
                println!("No recovery archives.");
            }
            for a in &st.archives {
                println!(
                    "Archive: generation {} vault {} (format {}) archived {}",
                    a.generation,
                    a.vault_fingerprint,
                    a.format,
                    ago(Some(a.archived_ms))
                );
            }
        }
        Cmd::ArchiveDelete {
            generation,
            fingerprint,
        } => {
            engine.delete_recovery_archive(*generation, fingerprint)?;
            println!("archive {generation} deleted");
        }
        Cmd::Doctor | Cmd::Gen { .. } => unreachable!(),
    }
    engine.stop_sync();
    Ok(())
}

fn lp_import_kind(bytes: &[u8]) -> Option<&'static str> {
    bytes
        .starts_with(&[0x03, 0xd9, 0xa2, 0x9a])
        .then_some("kdbx")
}

/// Accepts a full id or a unique prefix.
fn resolve_id(engine: &Engine, prefix: &str) -> Result<String> {
    let all = engine.list_items(&ItemQuery::default())?;
    let trash = engine.list_items(&ItemQuery {
        trash: true,
        ..Default::default()
    })?;
    let matches: Vec<_> = all
        .iter()
        .chain(trash.iter())
        .filter(|i| i.id.starts_with(prefix))
        .collect();
    match matches.as_slice() {
        [one] => Ok(one.id.clone()),
        [] => bail!("no item with id {prefix}"),
        _ => bail!("{prefix} is ambiguous"),
    }
}

/// After a local edit, try to push it to reachable devices right away.
async fn sync_briefly(engine: &Engine) {
    if engine.start_sync().await.is_err() {
        return;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    if let Ok(results) = engine.sync_now().await {
        let ok = results.iter().filter(|r| r.result.is_ok()).count();
        if ok > 0 {
            println!("pushed to {ok} device(s)");
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    fn parse(args: &[&str]) -> std::result::Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("lp").chain(args.iter().copied()))
    }

    #[test]
    fn the_command_line_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn recovery_subcommands_parse() {
        assert!(matches!(
            parse(&["recover", "--yes"]).unwrap().cmd,
            Cmd::Recover { yes: true }
        ));
        let rejoin = parse(&[
            "rejoin",
            "1234-5678",
            "--addr",
            "192.168.1.2:7300",
            "--import",
            "none",
        ])
        .unwrap();
        match rejoin.cmd {
            Cmd::Rejoin {
                code, addr, import, ..
            } => {
                assert_eq!(code, "1234-5678");
                assert_eq!(addr, ["192.168.1.2:7300"]);
                assert_eq!(import.as_deref(), Some("none"));
            }
            _ => panic!("not rejoin"),
        }
        assert!(matches!(
            parse(&["recovery-status"]).unwrap().cmd,
            Cmd::RecoveryStatus
        ));
        assert!(matches!(
            parse(&["archive-delete", "0", "ABCD-EFGH-IJKL-MNOP"])
                .unwrap()
                .cmd,
            Cmd::ArchiveDelete { generation: 0, .. }
        ));
        assert!(parse(&["archive-delete", "x", "y"]).is_err());
    }

    #[test]
    fn import_choices() {
        assert_eq!(parse_import("all").unwrap(), ImportChoice::All);
        assert_eq!(parse_import(" NONE ").unwrap(), ImportChoice::None);
        assert_eq!(
            parse_import("item:a, field:b:password,").unwrap(),
            ImportChoice::Ids(vec!["item:a".into(), "field:b:password".into()])
        );
        assert!(parse_import(" , ").is_err());
    }
}
