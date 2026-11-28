#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("no vault on this device yet")]
    NoVault,
    #[error("this device already has a vault")]
    AlreadyHasVault,
    #[error("the vault is locked")]
    Locked,
    #[error("wrong master password")]
    WrongPassword,
    #[error("not found: {0}")]
    NotFound(String),
    #[error("{0}")]
    Invalid(String),
    /// A request the vault can't serve (for example a passkey algorithm we don't implement).
    #[error("{0}")]
    Unsupported(String),
    /// The site already has a passkey from this vault that it asked us not to duplicate.
    #[error("a passkey for this account already exists")]
    PasskeyExists,
    /// The vault is in an older format than this build: it stays readable (copy, fill, export,
    /// backup) but takes no changes and does not sync until it is upgraded.
    #[error(
        "this vault must be upgraded before it can be changed or synced; copying, filling, \
         exporting and backups still work"
    )]
    MigrationRequired,
    /// The vault was written by a newer LocalPass; this build does not open, change or sync it.
    #[error(
        "this vault was made by a newer version of LocalPass (format {found}, this version \
         supports {supported}); install the newer version to use it"
    )]
    UnsupportedVaultFormat { found: u32, supported: u32 },
    /// The vault's logical clock is used up (format 2): no further change can be ordered.
    #[error("this vault's change counter is used up; no more changes can be saved")]
    ClockExhausted,
    /// A recovery preview that is unknown, expired, already used, or no longer matches the
    /// vault (it changed after the preview). Nothing was changed; start again with a new preview.
    #[error(
        "this recovery or rejoin step has expired or the vault changed meanwhile; nothing was          changed, please start again"
    )]
    StalePreview,
    /// A recovery is replacing this vault: changes, sync and pairing wait until it ends. Sync
    /// (only) is also paused while a recovery preview is pending.
    #[error(
        "the vault is being replaced (a recovery or rejoin is in progress); changes and sync          are paused until it ends"
    )]
    RecoveryInProgress,
    /// The request was made for a vault that a recovery has replaced since.
    #[error("this vault has just been replaced by a recovery; nothing was changed, try again")]
    VaultReplaced,
    /// A recovery stopped sync but a sync session was still running at the deadline. Nothing
    /// was changed; start the recovery again in a moment.
    #[error(
        "sync with another device is still finishing; nothing was changed, try again in a moment"
    )]
    SyncStillRunning,
    #[error("sync is not running")]
    SyncNotRunning,
    #[error("no device inviting on this network; enter its address or scan its QR code")]
    NoInviterFound,
    #[error("device secret storage failed: {0}")]
    Secret(String),
    #[error(transparent)]
    Core(#[from] lp_core::CoreError),
    #[error(transparent)]
    Store(#[from] lp_store::StoreError),
    #[error(transparent)]
    Sync(#[from] lp_sync::SyncError),
    #[error("file error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T, E = EngineError> = std::result::Result<T, E>;
