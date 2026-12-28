//! Application state shared by every command.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant, SystemTime},
};

use keyless_core::{
    account::UnlockedAccount,
    crypto::context,
    item::ItemOverview,
    vault::{VaultKey, VaultMeta},
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    api::{Api, AuthSession},
    clipboard::ClipboardGuard,
    error::{AppError, AppResult},
    secrets::SecretStore,
    store::Store,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Lock after this many minutes without activity; 0 is never.
    pub auto_lock_minutes: u32,
    /// Only the use of Keyless itself counts as activity (otherwise any
    /// input on the computer does, where the system tells).
    pub auto_lock_app_only: bool,
    /// Lock when the main window is closed (to the tray).
    pub lock_on_close: bool,
    /// How often, in days, system unlock needs the master password again;
    /// 0 is never, which only an account with a recovery key may choose.
    pub master_password_days: u32,
    /// Clear copied secrets from the clipboard after this many seconds.
    pub clipboard_clear_seconds: u32,
    /// Lock when the computer sleeps or the screen locks.
    pub lock_on_sleep: bool,
    /// "system", "light" or "dark".
    pub theme: String,
    /// "system", "en", "es" or "pt-BR".
    pub language: String,
    /// Register the native messaging host so the browser extension works.
    pub browser_integration: bool,
    /// Look for new Keyless versions (see `updates`).
    pub check_updates: bool,
    /// Unlock with the computer's password after the master password was
    /// entered (see `system_unlock`). Only changed through
    /// `set_system_unlock`, which asks for the master password.
    pub system_unlock: bool,
    /// Item list order: "title", "created", "modified", "frequent" or "recent".
    pub list_sort: String,
    /// Newest (or most used, or Z to A) first.
    pub list_sort_desc: bool,
    /// Closing the window hides Keyless in the tray instead of quitting.
    pub close_to_tray: bool,
    /// Start Keyless when the user logs in.
    pub start_at_login: bool,
    /// When started at login, stay in the tray instead of opening the window.
    pub start_minimized: bool,
    /// Quick Access shortcut registered by the app (Windows; Linux desktops
    /// own their shortcuts). Empty turns it off.
    pub quick_access_shortcut: String,
    /// Show website icons, downloaded from each site (see `site_icons`).
    pub site_icons: bool,
    /// Run the SSH agent (see `ssh_agent`).
    pub ssh_agent: bool,
    /// Announce Sentinel's new serious alerts with a system notification.
    pub sentinel_notifications: bool,
    /// Check the passwords online by themselves: once a day, and new ones as
    /// they are saved (see `health`). Named anew when it became the default,
    /// so it is on for everyone once (the old `sentinel_auto` was off).
    pub sentinel_check_passwords: bool,
    /// Download the public lists Sentinel compares websites with, each on
    /// its own (see `health`): breached websites, websites with two-factor
    /// codes and websites that accept passkeys. One turned off is neither
    /// downloaded nor kept, and its alert is off.
    pub sentinel_breach_list: bool,
    pub sentinel_two_factor_list: bool,
    pub sentinel_passkey_list: bool,
    /// Vault new items go into ("" picks one: the vault being viewed, or
    /// the first one the user owns).
    pub default_vault: String,
    /// New logins start with the username used most.
    pub prefill_username: bool,
    /// What the main window shows after unlocking: "all", "favorites" or
    /// "sentinel".
    pub start_view: String,
    /// "comfortable" or "compact" lists and items.
    pub density: String,
    /// Interface zoom in percent (80 to 150).
    pub zoom: u32,
    /// Shortcuts the app registers itself on Windows (other desktops own
    /// their shortcuts, which run `--show` and `--lock`); empty is off.
    pub show_shortcut: String,
    pub lock_shortcut: String,
    /// Fills the page in the browser that has the focus, or types a login
    /// into another app (Auto-Type, through Quick Access). Windows.
    pub fill_shortcut: String,
    /// Files attached from disk go to the system's trash once they are
    /// safely in Keyless.
    pub trash_attached_files: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self { auto_lock_minutes: 10, auto_lock_app_only: false, lock_on_close: false, master_password_days: 1, clipboard_clear_seconds: 90, lock_on_sleep: true, theme: "system".into(), language: "system".into(), browser_integration: true, check_updates: true, system_unlock: false, list_sort: "title".into(), list_sort_desc: false, close_to_tray: true, start_at_login: false, start_minimized: true, quick_access_shortcut: "Ctrl+Shift+Space".into(), site_icons: true, ssh_agent: false, sentinel_check_passwords: true, sentinel_breach_list: true, sentinel_two_factor_list: true, sentinel_passkey_list: true, sentinel_notifications: true, default_vault: String::new(), prefill_username: true, start_view: "all".into(), density: "comfortable".into(), zoom: 100, show_shortcut: String::new(), lock_shortcut: String::new(), fill_shortcut: "Ctrl+Backslash".into(), trash_attached_files: false }
    }
}

impl Settings {
    pub fn sanitized(mut self) -> Self {
        if self.auto_lock_minutes != 0 {
            self.auto_lock_minutes = self.auto_lock_minutes.clamp(1, 480);
        }
        if !matches!(self.master_password_days, 0 | 1 | 7 | 14 | 30) {
            self.master_password_days = 1;
        }
        self.clipboard_clear_seconds = self.clipboard_clear_seconds.clamp(10, 600);
        if !matches!(self.theme.as_str(), "system" | "light" | "dark") {
            self.theme = "system".into();
        }
        if !matches!(self.language.as_str(), "system" | "en" | "es" | "pt-BR") {
            self.language = "system".into();
        }
        if !matches!(self.list_sort.as_str(), "title" | "created" | "modified" | "frequent" | "recent" | "strength") {
            self.list_sort = "title".into();
        }
        if !matches!(self.start_view.as_str(), "all" | "favorites" | "sentinel") {
            self.start_view = "all".into();
        }
        if !matches!(self.density.as_str(), "comfortable" | "compact") {
            self.density = "comfortable".into();
        }
        self.zoom = self.zoom.clamp(80, 150);
        self
    }
}

pub struct Tokens {
    pub access: Zeroizing<String>,
    pub refresh: Zeroizing<String>,
    pub expires_at: i64,
}

impl From<AuthSession> for Tokens {
    fn from(s: AuthSession) -> Self {
        Self { access: s.access_token, refresh: s.refresh_token, expires_at: s.expires_at }
    }
}

pub struct OpenVault {
    pub key: VaultKey,
    pub meta: VaultMeta,
    pub role: String,
}

impl OpenVault {
    pub fn can_write(&self) -> bool {
        matches!(self.role.as_str(), "owner" | "editor")
    }
}

pub struct CachedItem {
    pub vault_id: String,
    pub overview: ItemOverview,
}

// Titles, usernames and websites: wiped when the session is dropped (lock)
// or an item is replaced.
impl Drop for CachedItem {
    fn drop(&mut self) {
        self.overview.zeroize();
    }
}

impl Drop for OpenVault {
    fn drop(&mut self) {
        self.meta.zeroize();
    }
}

/// Everything that exists only while Keyless is unlocked. Dropping it wipes
/// the keys from memory.
pub struct Session {
    pub user_id: String,
    pub email: String,
    pub account: UnlockedAccount,
    pub vaults: HashMap<String, OpenVault>,
    pub items: HashMap<String, CachedItem>,
    pub tokens: Option<Tokens>,
    /// Items that could not be decrypted (corrupted or tampered with).
    pub unreadable_items: usize,
}

impl Session {
    pub fn vault(&self, id: &str) -> AppResult<&OpenVault> {
        self.vaults.get(id).ok_or(AppError::NotFound)
    }

    pub fn session_context(&self) -> Vec<u8> {
        context("local-session", &[&self.user_id])
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SyncStatus {
    /// "idle", "syncing", "offline", "error" or "signed_out".
    pub state: String,
    pub last_synced_at: Option<i64>,
    pub message: Option<String>,
}

/// Failed unlock attempts. Persisted, so restarting the app does not reset
/// the back-off.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UnlockThrottle {
    pub failures: u32,
    /// Unix seconds.
    pub blocked_until: i64,
}

impl UnlockThrottle {
    pub fn check(&self) -> AppResult<()> {
        let now = crate::api::now_secs();
        if self.blocked_until > now {
            return Err(AppError::RateLimited((self.blocked_until - now).max(1) as u64));
        }
        Ok(())
    }

    fn record_failure(&mut self) {
        self.failures += 1;
        if self.failures >= 5 {
            // 5 failures: 30 s, then doubling up to 15 minutes.
            let exp = (self.failures - 5).min(5);
            let secs = (30i64 << exp).min(900);
            self.blocked_until = crate::api::now_secs() + secs;
        }
    }
}

/// Held while an unlock/sign-in is running; concurrent attempts are refused
/// so they cannot slip past the throttle.
pub struct UnlockGuard<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for UnlockGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

pub struct AppState {
    pub store: Mutex<Store>,
    pub secrets: SecretStore,
    pub api: Api,
    pub session: tokio::sync::Mutex<Option<Session>>,
    /// Monotonic and wall-clock time of the last user activity. The wall
    /// clock catches time spent suspended, which the monotonic clock may skip.
    pub last_activity: Mutex<(Instant, SystemTime)>,
    pub settings: Mutex<Settings>,
    pub clipboard: ClipboardGuard,
    pub sync_gate: tokio::sync::Mutex<()>,
    pub sync_status: Mutex<SyncStatus>,
    pub unlock_throttle: Mutex<UnlockThrottle>,
    pub unlock_busy: std::sync::atomic::AtomicBool,
    pub bridge: crate::bridge::Bridge,
    pub pending_import: Mutex<Option<crate::import::PendingImport>>,
    /// An account recovery between its steps (see `recovery`).
    pub pending_recovery: Mutex<Option<crate::recovery::PendingRecovery>>,
    /// The recovery key just made, until the user is done saving it.
    pub shown_recovery_key: Mutex<Option<Zeroizing<String>>>,
    /// When the Secret Key was last shown, until Keyless locks: its
    /// Emergency Kit may copy it for a while (see `auth`).
    pub secret_key_shown: Mutex<Option<Instant>>,
    /// Newer Keyless version found by the update check.
    pub update: Mutex<Option<crate::updates::UpdateInfo>>,
    /// An update is being downloaded or installed.
    pub update_busy: std::sync::atomic::AtomicBool,
    /// Account keys kept in memory while locked, for system unlock.
    pub kept_keys: Mutex<Option<crate::system_unlock::KeptKeys>>,
    /// When the master password was last entered in this run.
    pub password_at: Mutex<Option<SystemTime>>,
    /// When Quick Access was last shown.
    pub quick_access_shown: Mutex<Option<Instant>>,
    /// The Quick Access page has loaded.
    pub quick_access_ready: std::sync::atomic::AtomicBool,
    /// Quick Access was asked for before its page loaded.
    pub quick_access_pending: std::sync::atomic::AtomicBool,
    /// Counts the times Quick Access was hidden: its page ends a while after
    /// the last time (Linux, see `quick_access::hide`).
    pub quick_access_hidden: std::sync::atomic::AtomicU64,
    /// Quick Access's page was ended while hidden (Linux): it loads again
    /// when opened.
    pub quick_access_ended: std::sync::atomic::AtomicBool,
    /// The main window: made when first shown, its page ended in the tray
    /// (Linux, see main_window).
    pub main: crate::main_window::MainState,
    /// Quick Access was last opened to type a login (Auto-Type).
    pub quick_access_auto_type: std::sync::atomic::AtomicBool,
    /// Browser extension requests waiting for the unlock prompt to close
    /// (true when Keyless was unlocked).
    pub unlock_prompt: Mutex<Vec<tokio::sync::oneshot::Sender<bool>>>,
    /// Whether Keyless is locked, for the tray icon and the browser
    /// extension's icon.
    pub lock_state: tokio::sync::watch::Sender<bool>,
    /// Who asked for the unlock prompt last.
    pub unlock_reason: Mutex<crate::unlock_prompt::Reason>,
    /// The SSH agent: its task, approvals waiting and given.
    pub ssh: crate::ssh_agent::SshState,
    /// Sentinel's last online check.
    pub sentinel: crate::health::SentinelState,
    /// An item a `keyless://` link (or the browser extension) asked for,
    /// until the main window shows it.
    pub item_request: Mutex<Option<crate::item_links::ItemRequest>>,
    /// The fill shortcut, for the browser extensions waiting in
    /// `wait_status`: how many times it was pressed, and when (Unix ms).
    pub fill_requests: tokio::sync::watch::Sender<(u64, i64)>,
    /// The last of those a browser filled (see `quick_access::fill`).
    pub fill_done: tokio::sync::watch::Sender<u64>,
    /// This device in the account's list (see `devices`).
    pub devices: crate::devices::DeviceState,
    /// Getting the account onto a new device (see `device_setup`).
    pub setup: crate::device_setup::SetupState,
}

impl AppState {
    pub fn store(&self) -> std::sync::MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn settings(&self) -> Settings {
        self.settings.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn save_settings(&self, settings: &Settings) -> AppResult<()> {
        self.store().set_setting("settings", settings)?;
        *self.settings.lock().unwrap_or_else(|e| e.into_inner()) = settings.clone();
        Ok(())
    }

    pub fn touch(&self) {
        *self.last_activity.lock().unwrap_or_else(|e| e.into_inner()) = (Instant::now(), SystemTime::now());
    }

    pub fn idle_for(&self) -> Duration {
        let (instant, wall) = *self.last_activity.lock().unwrap_or_else(|e| e.into_inner());
        let wall_elapsed = SystemTime::now().duration_since(wall).unwrap_or_default();
        instant.elapsed().max(wall_elapsed)
    }

    pub fn begin_unlock(&self) -> AppResult<UnlockGuard<'_>> {
        if self.unlock_busy.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Err(AppError::Invalid(crate::error::Msg::new("busy")));
        }
        let guard = UnlockGuard(&self.unlock_busy);
        self.unlock_throttle.lock().unwrap_or_else(|e| e.into_inner()).check()?;
        Ok(guard)
    }

    pub fn record_unlock_result(&self, success: bool) {
        let mut throttle = self.unlock_throttle.lock().unwrap_or_else(|e| e.into_inner());
        if success {
            *throttle = UnlockThrottle::default();
        } else {
            throttle.record_failure();
        }
        let _ = self.store().set_setting("unlock_throttle", &*throttle);
    }

    pub fn set_sync_status(&self, status: SyncStatus) {
        *self.sync_status.lock().unwrap_or_else(|e| e.into_inner()) = status;
    }

    pub fn sync_status(&self) -> SyncStatus {
        self.sync_status.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}
