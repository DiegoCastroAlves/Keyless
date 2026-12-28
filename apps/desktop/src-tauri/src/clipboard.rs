//! Clipboard with automatic clearing.
//!
//! Copied secrets are marked so clipboard managers skip them (KDE Klipper via
//! `x-kde-passwordManagerHint`, Windows clipboard history and cloud sync), and
//! are cleared after a timeout, but only if the clipboard still holds what
//! Keyless put there.

use std::{
    sync::Mutex,
    time::Duration,
};

use zeroize::Zeroizing;

use crate::error::{AppError, AppResult, Msg};

#[derive(Default)]
pub struct ClipboardGuard {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    /// Kept alive: on X11 the clipboard owner must stay around to serve the
    /// contents.
    clipboard: Option<arboard::Clipboard>,
    /// What we last copied, to avoid clearing something the user copied
    /// afterwards.
    last: Option<Zeroizing<String>>,
    generation: u64,
}

impl ClipboardGuard {
    /// Copies `text` and returns a generation number for [`Self::clear_if`].
    pub fn copy(&self, text: Zeroizing<String>, sensitive: bool) -> AppResult<u64> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.clipboard.is_none() {
            inner.clipboard = Some(arboard::Clipboard::new().map_err(|e| AppError::Invalid(Msg::new("clipboard_unavailable").with("detail", e)))?);
        }
        let clipboard = inner.clipboard.as_mut().expect("initialized above");
        let set = clipboard.set();
        #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
        let set = if sensitive {
            use arboard::SetExtLinux;
            set.exclude_from_history()
        } else {
            set
        };
        #[cfg(target_os = "windows")]
        let set = if sensitive {
            use arboard::SetExtWindows;
            set.exclude_from_history().exclude_from_cloud()
        } else {
            set
        };
        #[cfg(target_os = "macos")]
        let _ = sensitive;
        set.text(text.as_str())
            .map_err(|e| AppError::Invalid(Msg::new("clipboard_failed").with("detail", e)))?;
        inner.generation += 1;
        inner.last = Some(text);
        Ok(inner.generation)
    }

    /// Clears the clipboard if it still contains what copy `generation` put
    /// there. False when that has to be tried again: the clipboard could not
    /// be read or cleared (another program was using it).
    pub fn clear_if(&self, generation: u64) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.generation != generation || Self::clear_locked(&mut inner)
    }

    /// Clears the clipboard if it still contains anything Keyless copied,
    /// before Keyless quits: a few tries, as there is no later.
    pub fn clear_before_quitting(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for _ in 0..5 {
            if Self::clear_locked(&mut inner) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn generation(&self) -> u64 {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).generation
    }

    /// What was copied is only forgotten once it is gone from the clipboard.
    fn clear_locked(inner: &mut Inner) -> bool {
        let (Some(last), Some(clipboard)) = (inner.last.as_ref(), inner.clipboard.as_mut()) else { return true };
        let done = match holds(clipboard.get_text().map(Zeroizing::new), last) {
            Some(true) => clipboard.clear().is_ok(),
            Some(false) => true,
            None => false,
        };
        if done {
            inner.last = None;
        }
        done
    }
}

/// Whether the clipboard, as just read, holds `last`. `None`: it could not
/// be read.
fn holds(current: Result<Zeroizing<String>, arboard::Error>, last: &str) -> Option<bool> {
    match current {
        Ok(current) => Some(current.as_str() == last),
        // Empty, or something else than text: copied afterwards.
        Err(arboard::Error::ContentNotAvailable) => Some(false),
        Err(_) => None,
    }
}

/// Clears what copy `generation` put in the clipboard, `after` that long;
/// again for a minute if it cannot be cleared then.
pub fn schedule_clear(app: tauri::AppHandle, generation: u64, after: Duration) {
    use tauri::Manager;
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(after).await;
        for _ in 0..30 {
            if app.try_state::<crate::state::AppState>().is_none_or(|state| state.clipboard.clear_if(generation)) {
                return;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        log::warn!("could not clear the clipboard");
    });
}

/// Clears whatever Keyless copied, now (or as soon as it can).
pub fn clear(app: &tauri::AppHandle) {
    use tauri::Manager;
    let clipboard = &app.state::<crate::state::AppState>().clipboard;
    let generation = clipboard.generation();
    if !clipboard.clear_if(generation) {
        schedule_clear(app.clone(), generation, Duration::from_millis(200));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_a_failed_read_from_something_else_copied() {
        let text = |text: &str| Ok(Zeroizing::new(text.to_string()));
        assert_eq!(holds(text("secret"), "secret"), Some(true));
        assert_eq!(holds(text("other"), "secret"), Some(false));
        assert_eq!(holds(Err(arboard::Error::ContentNotAvailable), "secret"), Some(false));
        // Tried again.
        assert_eq!(holds(Err(arboard::Error::ClipboardOccupied), "secret"), None);
    }

    /// On an X server of its own, as it changes the clipboard:
    /// `env -u WAYLAND_DISPLAY xvfb-run -a cargo test clears_only -- --ignored`.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "changes the clipboard"]
    fn clears_only_what_it_copied() {
        let copy = |guard: &ClipboardGuard, text: &str| guard.copy(Zeroizing::new(text.into()), true).unwrap();
        let guard = ClipboardGuard::default();
        let mut other = arboard::Clipboard::new().unwrap();

        let old = copy(&guard, "first");
        let new = copy(&guard, "second");
        // The first copy's time is up: the second stays.
        assert!(guard.clear_if(old));
        assert_eq!(other.get_text().unwrap(), "second");
        assert!(guard.clear_if(new));
        assert!(other.get_text().is_err());

        // Something the user copied since.
        copy(&guard, "third");
        other.set_text("the user's").unwrap();
        guard.clear_before_quitting();
        assert_eq!(other.get_text().unwrap(), "the user's");
        assert!(guard.inner.lock().unwrap().last.is_none());
    }
}
