//! Tauri commands: the only interface between the UI and the Rust side.
//! Each command records user activity for the auto-lock timer.

use std::{collections::HashMap, time::Duration};

use keyless_core::{
    generator::{GeneratedPassword, GeneratorOptions, generate},
    import::ImportSummary,
    vault::VaultMeta,
};
use serde::Serialize;
use tauri::{AppHandle, State};
use tauri_plugin_opener::OpenerExt;
use zeroize::Zeroizing;

use crate::{
    auth::{self, AppStatus, CreatedAccount},
    clipboard,
    dialog_text::DialogText,
    error::{AppError, AppResult, Msg},
    generator_history, item_versions,
    health::{self, HealthReport, Strength},
    import::{self, ImportFormat, ImportTarget},
    items::{self, HistoryEntry, ItemDetailView, ItemDraft, ItemSummary, TotpCode, VaultDto},
    state::{AppState, Settings, SyncStatus},
    sync, updates,
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CopyResult {
    pub clear_after_seconds: u32,
}

fn copy(app: &AppHandle, state: &AppState, value: Zeroizing<String>) -> AppResult<CopyResult> {
    let seconds = state.settings().clipboard_clear_seconds;
    let generation = state.clipboard.copy(value, true)?;
    clipboard::schedule_clear(app.clone(), generation, Duration::from_secs(seconds as u64));
    Ok(CopyResult { clear_after_seconds: seconds })
}

/// Counts a use of the item for sorting (local only; failures are ignored).
pub fn record_use(state: &AppState, item_id: &str) {
    if let Err(err) = state.store().record_item_use(item_id) {
        log::warn!("could not record item use: {err}");
    }
}

// ----- account ------------------------------------------------------------

#[tauri::command]
pub async fn get_status(state: State<'_, AppState>) -> AppResult<AppStatus> {
    auth::status(&state).await
}

#[tauri::command]
pub async fn create_account(app: AppHandle, email: String, master_password: String, language: Option<String>) -> AppResult<CreatedAccount> {
    auth::create_account(&app, &email, Zeroizing::new(master_password), language.as_deref()).await
}

#[tauri::command]
pub async fn sign_in(app: AppHandle, email: String, secret_key: Option<String>, master_password: String) -> AppResult<()> {
    auth::sign_in(&app, &email, secret_key, Zeroizing::new(master_password)).await
}

#[tauri::command]
pub async fn unlock(app: AppHandle, master_password: String) -> AppResult<()> {
    auth::unlock(&app, Zeroizing::new(master_password)).await
}

#[tauri::command]
pub async fn unlock_with_system(app: AppHandle) -> AppResult<()> {
    auth::unlock_with_system(&app).await
}

#[tauri::command]
pub async fn set_system_unlock(app: AppHandle, enabled: bool, master_password: Option<String>) -> AppResult<Settings> {
    auth::set_system_unlock(&app, enabled, master_password.map(Zeroizing::new)).await
}

#[tauri::command]
pub async fn reauthenticate(app: AppHandle, master_password: String, secret_key: Option<String>) -> AppResult<()> {
    auth::reauthenticate(&app, Zeroizing::new(master_password), secret_key).await
}

#[tauri::command]
pub async fn lock(app: AppHandle) -> AppResult<()> {
    auth::lock(&app).await;
    Ok(())
}

#[tauri::command]
pub async fn sign_out(app: AppHandle) -> AppResult<()> {
    auth::sign_out(&app).await
}

#[tauri::command]
pub async fn resend_confirmation(state: State<'_, AppState>, email: String) -> AppResult<()> {
    auth::resend_confirmation(&state, &email).await
}

#[tauri::command]
pub async fn reveal_secret_key(state: State<'_, AppState>, master_password: String) -> AppResult<String> {
    state.touch();
    auth::reveal_secret_key(&state, Zeroizing::new(master_password)).await
}

/// Copies the Secret Key for the Emergency Kit on the screen: just shown with
/// the master password, or of an account waiting for email confirmation.
#[tauri::command]
pub fn copy_secret_key(app: AppHandle, state: State<'_, AppState>) -> AppResult<CopyResult> {
    let key = auth::secret_key_for_kit(&state)?;
    copy(&app, &state, key)
}

#[tauri::command]
pub async fn account_info(state: State<'_, AppState>) -> AppResult<auth::AccountInfo> {
    auth::account_info(&state).await
}

#[tauri::command]
pub async fn cancel_account_deletion(state: State<'_, AppState>) -> AppResult<()> {
    state.touch();
    auth::cancel_account_deletion(&state).await
}

#[tauri::command]
pub fn bridge_pair_respond(state: State<'_, AppState>, request_id: String, approve: bool) {
    crate::bridge::server::respond_to_pairing(&state, &request_id, approve);
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgePeer {
    pub public_key: String,
    pub name: String,
    pub paired_at: i64,
}

#[tauri::command]
pub fn list_bridge_peers(state: State<'_, AppState>) -> AppResult<Vec<BridgePeer>> {
    Ok(state
        .store()
        .bridge_peers()?
        .into_iter()
        .map(|(public_key, name, paired_at)| BridgePeer { public_key, name, paired_at })
        .collect())
}

#[tauri::command]
pub fn remove_bridge_peer(state: State<'_, AppState>, public_key: String) -> AppResult<()> {
    state.touch();
    state.store().remove_bridge_peer(&public_key)
}

/// The user's answer about a browser Keyless does not know.
#[tauri::command]
pub fn bridge_browser_respond(state: State<'_, AppState>, request_id: String, allow: bool) -> AppResult<()> {
    crate::bridge::server::respond_to_browser(&state, &request_id, allow)
}

/// The browsers the user allowed (their executables).
#[tauri::command]
pub fn list_allowed_browsers(state: State<'_, AppState>) -> Vec<String> {
    crate::bridge::server::allowed_browsers(&state).iter().map(|path| path.display().to_string()).collect()
}

#[tauri::command]
pub fn remove_allowed_browser(state: State<'_, AppState>, path: String) -> AppResult<()> {
    state.touch();
    let mut allowed = crate::bridge::server::allowed_browsers(&state);
    allowed.retain(|allowed| allowed.display().to_string() != path);
    state.store().set_setting(crate::bridge::server::ALLOWED_BROWSERS, &allowed)?;
    state.bridge.browsers_changed.notify_waiters();
    Ok(())
}

/// When the account's recovery key was made (ISO 8601), if it has one.
#[tauri::command]
pub async fn recovery_key_status(state: State<'_, AppState>) -> AppResult<Option<String>> {
    crate::recovery::status(&state).await
}

/// Makes a recovery key (replacing any other) and returns it to be saved.
#[tauri::command]
pub async fn recovery_key_create(app: AppHandle, state: State<'_, AppState>, master_password: String) -> AppResult<String> {
    state.touch();
    Ok(crate::recovery::create(&app, Zeroizing::new(master_password)).await?.to_string())
}

#[tauri::command]
pub async fn recovery_key_remove(app: AppHandle, state: State<'_, AppState>, master_password: String) -> AppResult<()> {
    state.touch();
    crate::recovery::remove(&app, Zeroizing::new(master_password)).await
}

/// Copies the recovery key just made, or the new Secret Key or recovery key
/// of a recovery, with the protected clipboard.
#[tauri::command]
pub fn recovery_copy(app: AppHandle, state: State<'_, AppState>, which: String) -> AppResult<CopyResult> {
    let value = crate::recovery::copyable(&state, &which)?;
    copy(&app, &state, value)
}

/// The user is done saving the recovery key just made.
#[tauri::command]
pub fn recovery_key_hide(state: State<'_, AppState>) {
    crate::recovery::hide(&state);
}

/// Account recovery, step 1: checks the recovery key.
#[tauri::command]
pub async fn recovery_begin(app: AppHandle, email: String, recovery_key: String) -> AppResult<()> {
    crate::recovery::begin(&app, &email, Zeroizing::new(recovery_key)).await
}

/// Step 2: makes the new credentials, to be saved before step 3.
#[tauri::command]
pub async fn recovery_prepare(app: AppHandle, master_password: String) -> AppResult<crate::recovery::Prepare> {
    crate::recovery::prepare(&app, Zeroizing::new(master_password)).await
}

/// Step 3: sends them and signs in; false if signing in has to be done by hand.
#[tauri::command]
pub async fn recovery_finish(app: AppHandle) -> AppResult<bool> {
    crate::recovery::finish(&app).await
}

#[tauri::command]
pub fn recovery_cancel(state: State<'_, AppState>) {
    *state.pending_recovery.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

#[tauri::command]
pub async fn change_master_password(app: AppHandle, current: String, new: String) -> AppResult<()> {
    auth::change_master_password(&app, Zeroizing::new(current), Zeroizing::new(new)).await
}

#[tauri::command]
pub async fn delete_account(app: AppHandle, master_password: String) -> AppResult<()> {
    auth::delete_account(&app, Zeroizing::new(master_password)).await
}

/// A title for an item from its website ("accounts.google.com" -> "Google"),
/// for an item still without one.
#[tauri::command]
pub fn suggest_title(url: String) -> Option<String> {
    let host = crate::bridge::handlers::url_host(&url)?;
    Some(crate::bridge::logins::suggested_title(&host))
}

#[tauri::command]
pub fn password_strength(password: String, email: Option<String>) -> Strength {
    let password = Zeroizing::new(password);
    let email = email.unwrap_or_default();
    let local_part = email.split('@').next().unwrap_or("");
    health::strength(&password, &[local_part, "keyless"])
}

// ----- activity, settings, sync ------------------------------------------

#[tauri::command]
pub fn heartbeat(state: State<'_, AppState>) {
    state.touch();
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Settings {
    state.settings()
}

#[tauri::command]
pub fn update_settings(app: AppHandle, state: State<'_, AppState>, settings: Settings) -> AppResult<Settings> {
    let mut settings = settings.sanitized();
    let current = state.settings();
    // Only `set_system_unlock` changes it: turning it on needs the master password.
    settings.system_unlock = current.system_unlock;
    // Only `set_master_password_days` changes it: "never" needs a recovery key.
    settings.master_password_days = current.master_password_days;
    if settings.browser_integration != current.browser_integration {
        let enabled = settings.browser_integration;
        std::thread::spawn(move || crate::bridge::install::sync_registration(enabled));
    }
    if settings.start_at_login != current.start_at_login {
        let enabled = settings.start_at_login;
        std::thread::spawn(move || crate::autostart::sync(enabled));
    }
    state.save_settings(&settings)?;
    if settings.ssh_agent != current.ssh_agent {
        crate::ssh_agent::apply(&app);
    }
    if settings.zoom != current.zoom {
        crate::apply_zoom(&app, settings.zoom);
    }
    if settings.site_icons != current.site_icons {
        if settings.site_icons {
            crate::site_icons::refresh(&app);
        } else {
            crate::site_icons::clear(&app)?;
        }
    }
    if (settings.sentinel_breach_list, settings.sentinel_two_factor_list, settings.sentinel_passkey_list)
        != (current.sentinel_breach_list, current.sentinel_two_factor_list, current.sentinel_passkey_list)
    {
        health::lists_changed(&app);
    }
    Ok(settings)
}

/// How often system unlock needs the master password again, in days; 0
/// (never) only for an account with a recovery key.
#[tauri::command]
pub async fn set_master_password_days(state: State<'_, AppState>, days: u32) -> AppResult<Settings> {
    state.touch();
    if days == 0 && crate::recovery::status(&state).await?.is_none() {
        return Err(AppError::Invalid(Msg::new("recovery_key_needed")));
    }
    let mut settings = state.settings();
    settings.master_password_days = days;
    let settings = settings.sanitized();
    state.save_settings(&settings)?;
    Ok(settings)
}

/// Reads a one-time password QR code from "screen", "clipboard" or "file".
#[tauri::command]
pub async fn scan_qr(app: AppHandle, source: String, dialog: Option<DialogText>) -> AppResult<String> {
    crate::qr::scan(&app, &source, &dialog.unwrap_or_default()).await
}

/// Cached website icons for these addresses, keyed as given.
#[tauri::command]
pub async fn site_icons(state: State<'_, AppState>, sites: Vec<String>) -> AppResult<HashMap<String, crate::site_icons::SiteIcon>> {
    let guard = state.session.lock().await;
    let session = guard.as_ref().ok_or(AppError::Locked)?;
    let sites: Vec<String> = sites.into_iter().take(1000).collect();
    Ok(crate::site_icons::lookup(&state, session, &sites))
}

#[tauri::command]
pub fn get_sync_status(state: State<'_, AppState>) -> SyncStatus {
    state.sync_status()
}

#[tauri::command]
pub async fn sync_now(app: AppHandle) -> AppResult<()> {
    sync::sync_now(&app).await
}

// ----- vaults -------------------------------------------------------------

#[tauri::command]
pub async fn list_vaults(state: State<'_, AppState>) -> AppResult<Vec<VaultDto>> {
    items::list_vaults(&state).await
}

#[tauri::command]
pub async fn create_vault(app: AppHandle, state: State<'_, AppState>, meta: VaultMeta) -> AppResult<String> {
    state.touch();
    items::create_vault(&app, meta).await
}

#[tauri::command]
pub async fn update_vault(app: AppHandle, state: State<'_, AppState>, vault_id: String, meta: VaultMeta) -> AppResult<()> {
    state.touch();
    items::update_vault(&app, &vault_id, meta).await
}

/// The item a `keyless://` link asked for, once (the main window shows it).
#[tauri::command]
pub fn take_item_request(state: State<'_, AppState>) -> Option<crate::item_links::ItemRequest> {
    crate::item_links::take(&state)
}

/// Sentinel for developers: secrets left in files on this computer.
#[tauri::command]
pub async fn dev_scan(app: AppHandle, state: State<'_, AppState>) -> AppResult<crate::dev_scan::ScanResult> {
    state.touch();
    if state.session.lock().await.is_none() {
        return Err(AppError::Locked);
    }
    crate::dev_scan::scan(&app).await
}

/// Saves a secret the scan found as an item (`notes` says where it was).
#[tauri::command]
pub async fn dev_secret_save(app: AppHandle, state: State<'_, AppState>, id: String, vault_id: String, label: String, notes: String) -> AppResult<ItemSummary> {
    state.touch();
    crate::dev_scan::save(&app, &id, &vault_id, &label, &notes).await
}

/// Moves the file a secret was found in to the system's trash.
#[tauri::command]
pub async fn dev_secret_trash(state: State<'_, AppState>, id: String) -> AppResult<()> {
    state.touch();
    if state.session.lock().await.is_none() {
        return Err(AppError::Locked);
    }
    crate::dev_scan::trash(&id)
}

#[tauri::command]
pub async fn dev_secret_reveal(app: AppHandle, state: State<'_, AppState>, id: String) -> AppResult<()> {
    state.touch();
    if state.session.lock().await.is_none() {
        return Err(AppError::Locked);
    }
    crate::dev_scan::reveal(&app, &id)
}

#[tauri::command]
pub async fn dev_secret_ignore(app: AppHandle, state: State<'_, AppState>, id: String, ignored: bool) -> AppResult<()> {
    state.touch();
    crate::dev_scan::set_ignored(&app, &id, ignored).await
}

/// Opens an item in a window of its own, above the others.
#[tauri::command]
pub async fn open_item_window(app: AppHandle, state: State<'_, AppState>, item_id: String) -> AppResult<()> {
    state.touch();
    crate::item_windows::open(&app, &item_id).await
}

/// Vaults deleted in the last 30 days, which can still be restored.
#[tauri::command]
pub async fn deleted_vaults(state: State<'_, AppState>) -> AppResult<Vec<items::DeletedVault>> {
    state.touch();
    items::deleted_vaults(&state).await
}

#[tauri::command]
pub async fn restore_vault(app: AppHandle, state: State<'_, AppState>, vault_id: String) -> AppResult<()> {
    state.touch();
    items::restore_vault(&app, &vault_id).await
}

#[tauri::command]
pub async fn delete_vault(app: AppHandle, state: State<'_, AppState>, vault_id: String) -> AppResult<()> {
    state.touch();
    items::delete_vault(&app, &vault_id).await
}

// ----- items --------------------------------------------------------------

#[tauri::command]
pub async fn list_items(state: State<'_, AppState>) -> AppResult<Vec<ItemSummary>> {
    items::list_items(&state).await
}

#[tauri::command]
pub async fn get_item(state: State<'_, AppState>, item_id: String) -> AppResult<ItemDetailView> {
    state.touch();
    items::get_item(&state, &item_id).await
}

#[tauri::command]
pub async fn get_item_draft(state: State<'_, AppState>, item_id: String) -> AppResult<ItemDraft> {
    state.touch();
    items::get_item_draft(&state, &item_id).await
}

#[tauri::command]
pub async fn save_item(app: AppHandle, draft: ItemDraft) -> AppResult<ItemSummary> {
    let saved = items::save_item(&app, draft).await?;
    // The icon for a new site.
    crate::site_icons::refresh(&app);
    Ok(saved)
}

/// Earlier versions of an item, from the server.
#[tauri::command]
pub async fn item_versions(state: State<'_, AppState>, item_id: String) -> AppResult<Vec<item_versions::ItemVersionView>> {
    state.touch();
    item_versions::list(&state, &item_id).await
}

#[tauri::command]
pub async fn reveal_version_field(state: State<'_, AppState>, item_id: String, revision: i64, field_id: String) -> AppResult<String> {
    state.touch();
    Ok(item_versions::reveal(&state, &item_id, revision, &field_id).await?.to_string())
}

#[tauri::command]
pub async fn restore_item_version(app: AppHandle, state: State<'_, AppState>, item_id: String, revision: i64) -> AppResult<ItemSummary> {
    state.touch();
    let saved = item_versions::restore(&app, &item_id, revision).await?;
    crate::site_icons::refresh(&app);
    Ok(saved)
}

#[tauri::command]
pub async fn reveal_field(state: State<'_, AppState>, item_id: String, field_id: String) -> AppResult<String> {
    state.touch();
    let value = items::reveal_field(&state, &item_id, &field_id).await?.to_string();
    record_use(&state, &item_id);
    Ok(value)
}

#[tauri::command]
pub async fn get_totp(state: State<'_, AppState>, item_id: String, field_id: String) -> AppResult<TotpCode> {
    items::totp_code(&state, &item_id, &field_id).await
}

#[tauri::command]
pub async fn get_password_history(state: State<'_, AppState>, item_id: String) -> AppResult<Vec<HistoryEntry>> {
    state.touch();
    items::password_history(&state, &item_id).await
}

#[tauri::command]
pub async fn copy_field(app: AppHandle, state: State<'_, AppState>, item_id: String, field_id: String) -> AppResult<CopyResult> {
    state.touch();
    let value = items::copy_value(&state, &item_id, Some(&field_id), None).await?;
    record_use(&state, &item_id);
    copy(&app, &state, value)
}

#[tauri::command]
pub async fn copy_item_value(app: AppHandle, state: State<'_, AppState>, item_id: String, purpose: String) -> AppResult<CopyResult> {
    state.touch();
    let value = items::copy_value(&state, &item_id, None, Some(&purpose)).await?;
    record_use(&state, &item_id);
    copy(&app, &state, value)
}

#[tauri::command]
pub async fn copy_text(app: AppHandle, state: State<'_, AppState>, text: String) -> AppResult<CopyResult> {
    state.touch();
    if state.session.lock().await.is_none() {
        return Err(AppError::Locked);
    }
    copy(&app, &state, Zeroizing::new(text))
}

/// Opens the website's page to change the item's password: its
/// `/.well-known/change-password`, or its home page when it has none.
#[tauri::command]
pub async fn open_change_password(app: AppHandle, state: State<'_, AppState>, item_id: String) -> AppResult<()> {
    state.touch();
    let url = items::item_url(&state, &item_id, 0).await?;
    let origin = url.origin().ascii_serialization();
    let well_known = format!("{origin}/.well-known/change-password");
    let supported = match reqwest::Client::builder().timeout(std::time::Duration::from_secs(8)).build() {
        Ok(client) => client.get(&well_known).send().await.is_ok_and(|r| r.status().is_success()),
        Err(_) => false,
    };
    app.opener()
        .open_url(if supported { &well_known } else { &origin }, None::<&str>)
        .map_err(|e| AppError::Invalid(Msg::new("open_url_failed").with("detail", e)))
}

#[tauri::command]
pub async fn open_item_url(app: AppHandle, state: State<'_, AppState>, item_id: String, index: usize) -> AppResult<()> {
    state.touch();
    let url = items::item_url(&state, &item_id, index).await?;
    record_use(&state, &item_id);
    app.opener()
        .open_url(url.as_str(), None::<&str>)
        .map_err(|e| AppError::Invalid(Msg::new("open_url_failed").with("detail", e)))
}

#[tauri::command]
pub async fn set_sentinel_ignored(app: AppHandle, state: State<'_, AppState>, item_id: String, alert: String, ignored: bool) -> AppResult<()> {
    state.touch();
    items::set_sentinel_ignored(&app, &item_id, &alert, ignored).await
}

/// Watches again ignored alerts, (item id, alert) pairs: the ones Sentinel
/// says no longer apply.
#[tauri::command]
pub async fn sentinel_unignore(app: AppHandle, state: State<'_, AppState>, pairs: Vec<(String, String)>) -> AppResult<()> {
    state.touch();
    items::unignore_sentinel(&app, &pairs).await
}

/// Moves the item's websites on plain `http` to `https`.
#[tauri::command]
pub async fn sentinel_use_https(app: AppHandle, state: State<'_, AppState>, item_id: String) -> AppResult<()> {
    state.touch();
    health::use_https(&app, &item_id).await
}

#[tauri::command]
pub async fn set_favorite(app: AppHandle, state: State<'_, AppState>, item_id: String, favorite: bool) -> AppResult<()> {
    state.touch();
    items::set_favorite(&app, &item_id, favorite).await
}

#[tauri::command]
pub async fn set_archived(app: AppHandle, state: State<'_, AppState>, item_id: String, archived: bool) -> AppResult<()> {
    state.touch();
    items::set_archived(&app, &item_id, archived).await
}

#[tauri::command]
pub async fn trash_item(app: AppHandle, state: State<'_, AppState>, item_id: String) -> AppResult<()> {
    state.touch();
    items::trash_item(&app, &item_id).await
}

#[tauri::command]
pub async fn restore_item(app: AppHandle, state: State<'_, AppState>, item_id: String) -> AppResult<()> {
    state.touch();
    items::restore_item(&app, &item_id).await
}

#[tauri::command]
pub async fn delete_items_permanently(app: AppHandle, state: State<'_, AppState>, item_ids: Vec<String>) -> AppResult<()> {
    state.touch();
    items::delete_items_permanently(&app, &item_ids).await
}

// ----- tools --------------------------------------------------------------

/// Whether an item is pinned to the website of `url` (first for it in the
/// browser).
#[tauri::command]
pub fn item_pinned(state: State<'_, AppState>, item_id: String, url: String) -> bool {
    keyless_core::site::url_host(&url).is_some_and(|host| crate::pinned::sites_of(&state, &item_id).contains(&keyless_core::site::site_of(&host)))
}

/// Pins an item to the website of `url`, or unpins it.
#[tauri::command]
pub async fn pin_item(app: AppHandle, item_id: String, url: String, pinned: bool) -> AppResult<()> {
    let host = keyless_core::site::url_host(&url).ok_or_else(|| AppError::Invalid(Msg::new("url_invalid")))?;
    crate::pinned::set(&app, &keyless_core::site::site_of(&host), &item_id, pinned).await
}

/// The defaults for passwords suggested in the browser, if the user chose
/// some (they follow the account).
#[tauri::command]
pub fn suggestion_default(state: State<'_, AppState>) -> Option<GeneratorOptions> {
    crate::bridge::logins::suggestion_default(&state)
}

#[tauri::command]
pub async fn set_suggestion_default(app: AppHandle, options: Option<GeneratorOptions>) -> AppResult<()> {
    crate::bridge::logins::set_suggestion_default(&app, options).await
}

#[tauri::command]
pub fn generate_password(state: State<'_, AppState>, options: GeneratorOptions) -> AppResult<GeneratedPassword> {
    state.touch();
    Ok(generate(&options)?)
}

/// A generated password was copied or put in an item.
#[tauri::command]
pub async fn remember_generated(state: State<'_, AppState>, password: Zeroizing<String>) -> AppResult<()> {
    state.touch();
    let guard = state.session.lock().await;
    let session = guard.as_ref().ok_or(AppError::Locked)?;
    generator_history::remember(&state, session, &password, None)
}

#[tauri::command]
pub async fn generator_history(state: State<'_, AppState>) -> AppResult<Vec<generator_history::Entry>> {
    state.touch();
    let guard = state.session.lock().await;
    let session = guard.as_ref().ok_or(AppError::Locked)?;
    generator_history::list(&state, session)
}

#[tauri::command]
pub async fn delete_generated(state: State<'_, AppState>, id: Option<String>) -> AppResult<()> {
    state.touch();
    if state.session.lock().await.is_none() {
        return Err(AppError::Locked);
    }
    match id {
        Some(id) => state.store().delete_generated(&id),
        None => state.store().clear_generated(),
    }
}

#[tauri::command]
pub async fn password_health(app: AppHandle, state: State<'_, AppState>) -> AppResult<HealthReport> {
    state.touch();
    health::report(&app).await
}

#[tauri::command]
pub async fn check_item_password(
    state: State<'_, AppState>,
    password: String,
    item_id: Option<String>,
    inputs: Vec<String>,
) -> AppResult<health::PasswordCheck> {
    state.touch();
    let password = Zeroizing::new(password);
    let inputs: Vec<&str> = inputs.iter().map(String::as_str).filter(|s| !s.trim().is_empty()).take(8).collect();
    health::check_password(&state, &password, item_id.as_deref(), &inputs).await
}

#[tauri::command]
pub async fn check_breaches(app: AppHandle, state: State<'_, AppState>) -> AppResult<()> {
    state.touch();
    health::check_online(&app).await
}

#[tauri::command]
pub async fn import_pick(
    app: AppHandle,
    state: State<'_, AppState>,
    format: ImportFormat,
    password: Option<String>,
    key_file: Option<String>,
    dialog: DialogText,
) -> AppResult<ImportSummary> {
    state.touch();
    import::pick_and_parse(&app, format, password.map(Zeroizing::new), key_file.map(std::path::PathBuf::from), &dialog).await
}

/// A KeePass key file to import with (its path).
#[tauri::command]
pub async fn import_pick_key_file(app: AppHandle, state: State<'_, AppState>, dialog: DialogText) -> AppResult<Option<String>> {
    state.touch();
    import::pick_key_file(&app, &dialog).await
}

#[tauri::command]
pub async fn export_backup(
    app: AppHandle,
    state: State<'_, AppState>,
    master_password: String,
    password: String,
    include_passkeys: bool,
    dialog: DialogText,
) -> AppResult<import::ExportOutcome> {
    state.touch();
    import::export(&app, Zeroizing::new(master_password), Zeroizing::new(password), include_passkeys, &dialog).await
}

#[tauri::command]
pub async fn delete_passkey(app: AppHandle, state: State<'_, AppState>, item_id: String, credential_id: String) -> AppResult<ItemSummary> {
    state.touch();
    items::delete_passkey(&app, &item_id, &credential_id).await
}

/// Asks for files to attach.
#[tauri::command]
pub async fn attachment_pick(app: AppHandle, state: State<'_, AppState>, dialog: DialogText) -> AppResult<Vec<crate::attachments::FileInfo>> {
    state.touch();
    crate::attachments::pick(&app, &dialog).await
}

/// Name and size of files the user dropped or chose (others are left out).
#[tauri::command]
pub async fn attachment_inspect(paths: Vec<String>) -> AppResult<Vec<crate::attachments::FileInfo>> {
    Ok(crate::attachments::inspect(&paths).await)
}

/// Attaches files the user dropped or chose to the item; `links` names the
/// file fields (path, field id) that point to them.
#[tauri::command]
pub async fn attachment_add_paths(
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
    paths: Vec<String>,
    links: Option<Vec<(String, String)>>,
) -> AppResult<ItemSummary> {
    state.touch();
    crate::attachments::add_paths(&app, &item_id, &paths, &links.unwrap_or_default()).await
}

/// An image or text attachment, decrypted in memory to show it.
#[tauri::command]
pub async fn attachment_preview(app: AppHandle, state: State<'_, AppState>, item_id: String, attachment_id: String) -> AppResult<crate::attachments::Preview> {
    state.touch();
    crate::attachments::preview(&app, &item_id, &attachment_id).await
}

#[tauri::command]
pub async fn attachment_rename(app: AppHandle, state: State<'_, AppState>, item_id: String, attachment_id: String, name: String) -> AppResult<ItemSummary> {
    state.touch();
    crate::attachments::rename(&app, &item_id, &attachment_id, &name).await
}

/// The item's own icon (a PNG data URL), if it has one.
#[tauri::command]
pub async fn item_icon(state: State<'_, AppState>, item_id: String) -> AppResult<Option<String>> {
    items::item_icon(&state, &item_id).await
}

/// Asks for an image to use as an item's icon.
#[tauri::command]
pub async fn pick_item_icon(app: AppHandle, state: State<'_, AppState>, dialog: DialogText) -> AppResult<String> {
    state.touch();
    crate::item_icons::pick(&app, &dialog).await
}

#[tauri::command]
pub async fn duplicate_item(app: AppHandle, state: State<'_, AppState>, item_id: String, title: String) -> AppResult<ItemSummary> {
    state.touch();
    items::duplicate_item(&app, &item_id, &title).await
}

#[tauri::command]
pub async fn copy_item_to_vault(app: AppHandle, state: State<'_, AppState>, item_id: String, vault_id: String) -> AppResult<ItemSummary> {
    state.touch();
    items::copy_item_to_vault(&app, &item_id, &vault_id).await
}

/// Opens a link from a note in the system browser (web and mail links only).
#[tauri::command]
pub fn open_link(app: AppHandle, url: String) -> AppResult<()> {
    let parsed = url::Url::parse(&url).map_err(|_| AppError::Invalid(Msg::new("open_url_failed")))?;
    if !matches!(parsed.scheme(), "http" | "https" | "mailto") {
        return Err(AppError::Invalid(Msg::new("open_url_failed")));
    }
    app.opener()
        .open_url(parsed.as_str(), None::<&str>)
        .map_err(|e| AppError::Invalid(Msg::new("open_url_failed").with("detail", e)))
}

/// A field's value as a QR code (SVG).
#[tauri::command]
pub async fn field_qr(state: State<'_, AppState>, item_id: String, field_id: String) -> AppResult<String> {
    state.touch();
    record_use(&state, &item_id);
    items::field_qr(&state, &item_id, &field_id).await
}

/// The QR code to join a wireless router item's network.
#[tauri::command]
pub async fn wifi_qr(state: State<'_, AppState>, item_id: String) -> AppResult<String> {
    state.touch();
    record_use(&state, &item_id);
    items::wifi_qr(&state, &item_id).await
}

/// Ids of the items that keep a passkey.
#[tauri::command]
pub async fn items_with_passkeys(state: State<'_, AppState>) -> AppResult<Vec<String>> {
    items::items_with_passkeys(&state).await
}

/// Ids of the items whose notes, labels or other values that are not
/// secret hold `query`.
#[tauri::command]
pub async fn search_item_details(state: State<'_, AppState>, query: String) -> AppResult<Vec<String>> {
    items::search_details(&state, &query).await
}

/// Asks where to save an attachment and saves it there.
#[tauri::command]
pub async fn attachment_save(app: AppHandle, state: State<'_, AppState>, item_id: String, attachment_id: String, dialog: DialogText) -> AppResult<()> {
    state.touch();
    crate::attachments::save(&app, &item_id, &attachment_id, &dialog).await
}

#[tauri::command]
pub async fn attachment_delete(app: AppHandle, state: State<'_, AppState>, item_id: String, attachment_id: String) -> AppResult<ItemSummary> {
    state.touch();
    crate::attachments::delete(&app, &item_id, &attachment_id).await
}

/// A share link for the item, valid for `hours`, for anyone with it or only
/// for `recipients` (emails).
#[tauri::command]
pub async fn share_create(
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
    hours: u32,
    view_once: bool,
    recipients: Option<Vec<String>>,
) -> AppResult<crate::shares::CreatedShare> {
    state.touch();
    crate::shares::create(&app, &item_id, hours, view_once, &recipients.unwrap_or_default()).await
}

/// Links that can still be opened, or with `all` every recent one (of one
/// item, when given).
#[tauri::command]
pub async fn share_list(app: AppHandle, item_id: Option<String>, all: Option<bool>) -> AppResult<Vec<crate::shares::ShareView>> {
    crate::shares::list(&app, item_id.as_deref(), all.unwrap_or(false)).await
}

#[tauri::command]
pub async fn share_revoke(app: AppHandle, state: State<'_, AppState>, share_id: String) -> AppResult<()> {
    state.touch();
    crate::shares::revoke(&app, &share_id).await
}

#[tauri::command]
pub async fn attachment_space(state: State<'_, AppState>) -> AppResult<Option<crate::api::AttachmentSpace>> {
    crate::attachments::space(&state).await
}

/// A new Ed25519 key for an SSH key item.
#[tauri::command]
pub fn ssh_generate_key(state: State<'_, AppState>, comment: String) -> AppResult<crate::ssh_keys::SshKeyFields> {
    state.touch();
    crate::ssh_keys::generate(&comment)
}

/// The public key and fingerprint of a pasted private key (decrypted with
/// its passphrase when it has one).
#[tauri::command]
pub fn ssh_import_key(
    state: State<'_, AppState>,
    private_key: Zeroizing<String>,
    passphrase: Option<Zeroizing<String>>,
    comment: String,
) -> AppResult<crate::ssh_keys::SshKeyFields> {
    state.touch();
    crate::ssh_keys::import(&private_key, passphrase.as_deref().map(|p| p.as_str()), &comment)
}

/// The SSH signature request the approval window shows.
#[tauri::command]
pub fn ssh_request(app: AppHandle) -> Option<crate::ssh_agent::Request> {
    crate::ssh_agent::current(&app)
}

#[tauri::command]
pub fn ssh_request_ready(app: AppHandle) -> AppResult<()> {
    crate::ssh_agent::ready(&app).map_err(|e| AppError::Server(e.to_string()))
}

/// Returns whether more requests are waiting.
#[tauri::command]
pub fn ssh_answer(app: AppHandle, id: u64, answer: crate::ssh_agent::Answer) -> AppResult<bool> {
    crate::ssh_agent::answer(&app, id, answer)
}

/// Closes the approval window, denying what is waiting.
#[tauri::command]
pub fn ssh_close(app: AppHandle) {
    if let Some(window) = tauri::Manager::get_webview_window(&app, crate::ssh_agent::LABEL) {
        let _ = window.close();
    }
}

/// Where the SSH agent listens, for the settings.
#[tauri::command]
pub fn ssh_agent_info() -> Option<String> {
    crate::ssh_agent::socket_path().map(|p| p.display().to_string())
}

/// An unencrypted export (CSV or JSON), after the master password.
#[tauri::command]
pub async fn export_plain(
    app: AppHandle,
    state: State<'_, AppState>,
    master_password: String,
    format: import::PlainFormat,
    dialog: DialogText,
) -> AppResult<import::ExportOutcome> {
    state.touch();
    import::export_plain(&app, Zeroizing::new(master_password), format, &dialog).await
}

#[tauri::command]
pub async fn import_commit(app: AppHandle, state: State<'_, AppState>, target: ImportTarget, update_changed: bool) -> AppResult<import::ImportOutcome> {
    state.touch();
    import::commit(&app, target, update_changed).await
}

#[tauri::command]
pub fn import_cancel(state: State<'_, AppState>) {
    import::cancel(&state);
}

// ----- updates -------------------------------------------------------------

#[tauri::command]
pub fn version_info(state: State<'_, AppState>) -> updates::VersionInfo {
    updates::version_info(&state)
}

#[tauri::command]
pub async fn check_for_updates(app: AppHandle) -> AppResult<updates::VersionInfo> {
    updates::check_now(&app).await
}

#[tauri::command]
pub fn open_update_page(app: AppHandle, state: State<'_, AppState>) -> AppResult<()> {
    let url = updates::update_url(&state).ok_or(AppError::NotFound)?;
    app.opener()
        .open_url(url, None::<&str>)
        .map_err(|e| AppError::Invalid(Msg::new("open_url_failed").with("detail", e)))
}

#[tauri::command]
pub async fn install_update(app: AppHandle) -> AppResult<()> {
    updates::install(&app).await
}

// ----- tray ----------------------------------------------------------------

/// Texts for the system notifications, translated by the UI.
#[tauri::command]
pub fn configure_notifications(state: State<'_, AppState>, labels: crate::notify::NotificationLabels) {
    // Kept for the next start (see lib.rs: before any window).
    if let Err(err) = state.store().set_setting(NOTIFICATION_LABELS, &labels) {
        log::warn!("could not keep the notification texts: {err}");
    }
    crate::notify::configure(labels);
}

/// Where the UI's texts for the tray and the notifications are kept.
pub const TRAY_LABELS: &str = "tray_labels";
pub const NOTIFICATION_LABELS: &str = "notification_labels";

/// The main window's page has its listeners: the events waiting for it go
/// to it, and it shows if it was asked to (see main_window).
#[tauri::command]
pub fn main_ready(app: AppHandle, window: tauri::WebviewWindow) {
    if window.label() == crate::main_window::LABEL {
        crate::main_window::ready(&app);
    }
}

/// Creates the tray icon (or updates its menu) with texts translated by the UI.
#[tauri::command]
pub fn configure_tray(app: AppHandle, state: State<'_, AppState>, labels: crate::tray::TrayLabels) {
    // Kept for the next start (see lib.rs: before any window).
    if let Err(err) = state.store().set_setting(TRAY_LABELS, &labels) {
        log::warn!("could not keep the tray texts: {err}");
    }
    if let Err(err) = crate::tray::configure(&app, &labels) {
        log::warn!("tray icon unavailable: {err}");
        // Without a tray there is no way back to a hidden window.
        crate::tray::show_main(&app);
    }
}

// ----- Quick Access --------------------------------------------------------

#[tauri::command]
pub fn show_quick_access(app: AppHandle) -> AppResult<()> {
    crate::quick_access::show(&app).map_err(|e| AppError::Server(e.to_string()))
}

#[tauri::command]
pub fn quick_access_ready(app: AppHandle) -> AppResult<()> {
    crate::quick_access::ready(&app).map_err(|e| AppError::Server(e.to_string()))
}

#[tauri::command]
pub fn hide_quick_access(app: AppHandle) {
    crate::quick_access::hide(&app);
}

/// Types the item's login into the app Quick Access covered (Auto-Type).
#[tauri::command]
pub async fn auto_type(app: AppHandle, state: State<'_, AppState>, item_id: String) -> AppResult<()> {
    state.touch();
    crate::auto_type::run(&app, &item_id).await
}

// ----- Unlock prompt for the browser extension --------------------------------

#[tauri::command]
pub fn unlock_prompt_ready(app: AppHandle) -> AppResult<()> {
    crate::unlock_prompt::ready(&app).map_err(|e| AppError::Server(e.to_string()))
}

/// Who asks to unlock: "browser" or "ssh".
#[tauri::command]
pub fn unlock_prompt_reason(state: State<'_, AppState>) -> crate::unlock_prompt::Reason {
    *state.unlock_reason.lock().unwrap_or_else(|e| e.into_inner())
}

#[tauri::command]
pub fn close_unlock_prompt(app: AppHandle) {
    crate::unlock_prompt::close(&app);
}

#[tauri::command]
pub fn show_item_in_app(app: AppHandle, item_id: String) {
    crate::quick_access::show_item(&app, &item_id);
}

/// Changes the global shortcuts the app registers itself (Windows): Quick
/// Access, show Keyless and lock.
#[tauri::command]
pub fn set_global_shortcuts(app: AppHandle, state: State<'_, AppState>, quick_access: String, show: String, lock: String, fill: String) -> AppResult<Settings> {
    let mut settings = state.settings();
    settings.quick_access_shortcut = quick_access.trim().to_string();
    settings.show_shortcut = show.trim().to_string();
    settings.lock_shortcut = lock.trim().to_string();
    settings.fill_shortcut = fill.trim().to_string();
    #[cfg(windows)]
    {
        let shortcuts = crate::quick_access::settings_shortcuts(&settings);
        if let Err(err) = crate::quick_access::register_shortcuts(&app, &shortcuts.iter().map(|(s, a)| (s.as_str(), *a)).collect::<Vec<_>>()) {
            // Back to what worked.
            let old = crate::quick_access::settings_shortcuts(&state.settings());
            let _ = crate::quick_access::register_shortcuts(&app, &old.iter().map(|(s, a)| (s.as_str(), *a)).collect::<Vec<_>>());
            return Err(err);
        }
    }
    #[cfg(not(windows))]
    let _ = &app;
    state.save_settings(&settings)?;
    Ok(settings)
}

// ----- moving items ---------------------------------------------------------

#[tauri::command]
pub async fn move_items(app: AppHandle, state: State<'_, AppState>, item_ids: Vec<String>, vault_id: String) -> AppResult<usize> {
    state.touch();
    items::move_items(&app, &item_ids, &vault_id).await
}

#[tauri::command]
pub async fn tag_to_vault(app: AppHandle, state: State<'_, AppState>, tag: String, vault_id: String, untag: bool) -> AppResult<items::TagMoved> {
    state.touch();
    items::tag_to_vault(&app, &tag, &vault_id, untag).await
}

#[tauri::command]
pub async fn move_vault_items(app: AppHandle, state: State<'_, AppState>, from_vault: String, to_vault: String, delete_source: bool) -> AppResult<usize> {
    state.touch();
    items::move_vault_items(&app, &from_vault, &to_vault, delete_source).await
}

// ----- devices --------------------------------------------------------------

#[tauri::command]
pub async fn list_devices(app: AppHandle, state: State<'_, AppState>) -> AppResult<Vec<crate::devices::DeviceView>> {
    state.touch();
    crate::devices::list(&app).await
}

#[tauri::command]
pub async fn revoke_device(app: AppHandle, state: State<'_, AppState>, id: String) -> AppResult<()> {
    state.touch();
    crate::devices::revoke(&app, &id).await
}

#[tauri::command]
pub async fn sign_out_other_devices(app: AppHandle, state: State<'_, AppState>) -> AppResult<()> {
    state.touch();
    crate::devices::sign_out_others(&app).await
}

// ----- setting up a new device ------------------------------------------------

#[tauri::command]
pub async fn request_device_setup(app: AppHandle, email: String) -> AppResult<()> {
    crate::device_setup::request(&app, &email).await
}

#[tauri::command]
pub async fn poll_device_setup(app: AppHandle) -> AppResult<crate::device_setup::SetupProgress> {
    crate::device_setup::poll(&app).await
}

#[tauri::command]
pub async fn cancel_device_setup(app: AppHandle) -> AppResult<()> {
    crate::device_setup::cancel(&app).await;
    Ok(())
}

/// A QR code for a signed-in phone to read: its request id and SVG.
#[tauri::command]
pub async fn start_qr_sign_in(app: AppHandle) -> AppResult<crate::device_setup::SignInQr> {
    crate::device_setup::qr_start(&app).await
}

#[tauri::command]
pub async fn poll_qr_sign_in(app: AppHandle, id: String) -> AppResult<crate::device_setup::SetupProgress> {
    crate::device_setup::qr_poll(&app, &id).await
}

#[tauri::command]
pub async fn cancel_qr_sign_in(app: AppHandle, id: String) -> AppResult<()> {
    crate::device_setup::qr_cancel(&app, &id).await;
    Ok(())
}

/// A pasted setup link; returns its email.
#[tauri::command]
pub fn use_setup_link(state: State<'_, AppState>, link: String) -> AppResult<String> {
    crate::device_setup::use_link(&state, &Zeroizing::new(link))
}

/// A setup code read from the screen, the clipboard or a file (picture or
/// Emergency Kit PDF); returns its email.
#[tauri::command]
pub async fn scan_setup_code(app: AppHandle, source: String, dialog: Option<DialogText>) -> AppResult<String> {
    crate::device_setup::scan(&app, &source, &dialog.unwrap_or_default()).await
}

#[tauri::command]
pub fn clear_setup_code(state: State<'_, AppState>) {
    crate::device_setup::clear_received(&state);
}

#[tauri::command]
pub async fn pending_device_setups(app: AppHandle) -> AppResult<Vec<crate::device_setup::SetupRequestView>> {
    crate::device_setup::pending(&app).await
}

#[tauri::command]
pub async fn answer_device_setup(app: AppHandle, state: State<'_, AppState>, id: String) -> AppResult<()> {
    state.touch();
    crate::device_setup::answer(&app, &id).await
}

#[tauri::command]
pub async fn approve_device_setup(app: AppHandle, state: State<'_, AppState>, id: String, code: String) -> AppResult<()> {
    state.touch();
    crate::device_setup::approve(&app, &id, &code).await
}

#[tauri::command]
pub async fn deny_device_setup(app: AppHandle, state: State<'_, AppState>, id: String) -> AppResult<()> {
    state.touch();
    crate::device_setup::deny(&app, &id).await
}

/// The account's setup code (QR and link), after the master password.
#[tauri::command]
pub async fn account_setup_code(state: State<'_, AppState>, master_password: String) -> AppResult<crate::device_setup::SetupQr> {
    state.touch();
    crate::device_setup::account_qr(&state, Zeroizing::new(master_password)).await
}

/// The setup code an Emergency Kit prints.
#[tauri::command]
pub fn kit_setup_code(email: String, secret_key: String) -> AppResult<crate::device_setup::SetupQr> {
    crate::device_setup::kit_qr(&email, &Zeroizing::new(secret_key))
}

#[tauri::command]
pub async fn save_emergency_kit(
    app: AppHandle,
    labels: crate::kit_pdf::KitLabels,
    email: String,
    secret_key: String,
    dialog: DialogText,
) -> AppResult<()> {
    crate::device_setup::save_kit(&app, labels, email, secret_key, &dialog).await
}

// ----- account credentials ------------------------------------------------------

#[tauri::command]
pub async fn change_secret_key(app: AppHandle, state: State<'_, AppState>, master_password: String) -> AppResult<String> {
    state.touch();
    auth::change_secret_key(&app, Zeroizing::new(master_password)).await
}

#[tauri::command]
pub async fn change_email(app: AppHandle, state: State<'_, AppState>, master_password: String, new_email: String) -> AppResult<String> {
    state.touch();
    auth::change_email(&app, Zeroizing::new(master_password), &new_email).await
}

/// The email a change is waiting to confirm (after following the change
/// made meanwhile, if any).
#[tauri::command]
pub async fn email_change_status(app: AppHandle) -> AppResult<Option<String>> {
    auth::sync_email(&app).await
}

#[tauri::command]
pub async fn list_passkeys(app: AppHandle) -> AppResult<Vec<crate::devices::PasskeyView>> {
    crate::devices::passkeys(&app).await
}

#[tauri::command]
pub async fn remove_passkey(app: AppHandle, state: State<'_, AppState>, id: String) -> AppResult<()> {
    state.touch();
    crate::devices::remove_passkey(&app, &id).await
}

/// Opens the web vault (where passkeys are added) in the system browser.
#[tauri::command]
pub fn open_web_vault(app: AppHandle) -> AppResult<()> {
    app.opener()
        .open_url(crate::config::WEB_VAULT_URL, None::<&str>)
        .map_err(|e| AppError::Invalid(Msg::new("open_url_failed").with("detail", e)))
}
