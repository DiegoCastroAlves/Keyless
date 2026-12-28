//! Automatic locking: after inactivity (of the computer, or of Keyless only),
//! when the computer sleeps and when the screen is locked.

use std::time::{Duration, SystemTime};

use tauri::{AppHandle, Manager};

use crate::{auth, state::AppState, system_unlock::{self, LockReason}};

pub fn start(app: AppHandle) {
    start_idle_watch(app.clone());
    #[cfg(target_os = "linux")]
    linux::start(app);
    #[cfg(windows)]
    windows::start(app);
}

async fn lock_for_system_event(app: &AppHandle, reason: LockReason) {
    let state = app.state::<AppState>();
    // Keys kept for system unlock never survive sleep, whatever the setting.
    if reason == LockReason::Sleep {
        system_unlock::forget(&state);
    }
    if state.settings().lock_on_sleep {
        auth::lock_for(app, reason).await;
    }
}

fn start_idle_watch(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        let mut last_tick = SystemTime::now();
        loop {
            interval.tick().await;
            let state = app.state::<AppState>();
            let now = SystemTime::now();
            // A large jump in wall-clock time between ticks means the
            // machine was suspended (should the system not have told).
            let slept = now.duration_since(last_tick).unwrap_or_default() > Duration::from_secs(60);
            last_tick = now;
            if slept {
                lock_for_system_event(&app, LockReason::Sleep).await;
                continue;
            }
            if state.session.lock().await.is_none() {
                continue;
            }
            let settings = state.settings();
            if settings.auto_lock_minutes == 0 {
                continue;
            }
            let timeout = Duration::from_secs(settings.auto_lock_minutes as u64 * 60);
            // Using the computer counts, where the system tells; Keyless's own
            // use (and the browser extension's) always does.
            let mut idle = state.idle_for();
            if !settings.auto_lock_app_only
                && let Some(system) = crate::idle::system_idle().await
            {
                idle = idle.min(system);
            }
            if idle >= timeout {
                auth::lock_for(&app, LockReason::Idle).await;
            }
        }
    });
}

#[cfg(target_os = "linux")]
mod linux {
    use std::time::{Duration, Instant};

    use futures_lite::{FutureExt, StreamExt};
    use tauri::AppHandle;
    use zbus::{Connection, MatchRule, MessageStream, message::Type, zvariant::OwnedFd};

    use crate::system_unlock::LockReason;

    /// How long to wait before watching a bus again: a little at first,
    /// longer each time it fails right away.
    const FIRST_RETRY: Duration = Duration::from_secs(1);
    const LAST_RETRY: Duration = Duration::from_secs(5 * 60);

    /// The interfaces that say the screen was locked: KDE's and others', and
    /// GNOME's own (its `org.freedesktop.ScreenSaver` has no signal).
    const SCREEN_SAVERS: [&str; 2] = ["org.freedesktop.ScreenSaver", "org.gnome.ScreenSaver"];

    pub fn start(app: AppHandle) {
        let lock = {
            let app = app.clone();
            move |reason| {
                let app = app.clone();
                async move { super::lock_for_system_event(&app, reason).await }
            }
        };
        let (on_system, on_session) = (lock.clone(), lock);
        tauri::async_runtime::spawn(keep_watching("sleep", move || {
            let lock = on_system.clone();
            async move { watch_system(&Connection::system().await?, lock).await }
        }));
        tauri::async_runtime::spawn(keep_watching("the screen lock", move || {
            let lock = on_session.clone();
            async move { watch_session(&Connection::session().await?, lock).await }
        }));
    }

    /// Runs `watch` for as long as Keyless runs: again when the bus is not
    /// there (yet) or went away.
    async fn keep_watching<F: Future<Output = zbus::Result<()>>>(what: &str, watch: impl Fn() -> F) {
        let mut wait = FIRST_RETRY;
        loop {
            let started = Instant::now();
            match watch().await {
                Ok(()) => log::warn!("the connection watching for {what} ended"),
                Err(err) => log::warn!("could not watch for {what}: {err}"),
            }
            wait = if started.elapsed() > LAST_RETRY { FIRST_RETRY } else { wait };
            tokio::time::sleep(wait).await;
            wait = next_wait(wait);
        }
    }

    fn next_wait(wait: Duration) -> Duration {
        (wait * 2).min(LAST_RETRY)
    }

    async fn signals(bus: &Connection, interface: &'static str, member: &'static str) -> zbus::Result<MessageStream> {
        let rule = MatchRule::builder().msg_type(Type::Signal).interface(interface)?.member(member)?.build();
        MessageStream::for_match_rule(rule, bus, None).await
    }

    /// Asks logind to wait for Keyless before the computer sleeps (a few
    /// seconds at most), until the answer is dropped. Without it the
    /// computer can be asleep before Keyless locks.
    async fn delay_sleep(bus: &Connection) -> Option<OwnedFd> {
        let ask = async {
            let reply = bus
                .call_method(
                    Some("org.freedesktop.login1"),
                    "/org/freedesktop/login1",
                    Some("org.freedesktop.login1.Manager"),
                    "Inhibit",
                    &("sleep", "Keyless", "Locking before the computer sleeps", "delay"),
                )
                .await?;
            reply.body().deserialize::<OwnedFd>()
        };
        ask.await.inspect_err(|err| log::warn!("the computer will not wait for Keyless to lock before it sleeps: {err}")).ok()
    }

    /// logind: the computer goes to sleep, or the session is locked. Ends
    /// when the bus does.
    async fn watch_system<F: Future<Output = ()>>(bus: &Connection, lock: impl Fn(LockReason) -> F) -> zbus::Result<()> {
        let mut sleep = signals(bus, "org.freedesktop.login1.Manager", "PrepareForSleep").await?;
        let mut session_lock = signals(bus, "org.freedesktop.login1.Session", "Lock").await?;
        let mut delay = delay_sleep(bus).await;
        loop {
            tokio::select! {
                msg = sleep.next() => {
                    let Some(msg) = msg.transpose()? else { return Ok(()) };
                    match msg.body().deserialize::<bool>() {
                        Ok(true) => {
                            lock(LockReason::Sleep).await;
                            // Locked: the computer may sleep now.
                            delay = None;
                        }
                        // Awake again: the next time too.
                        Ok(false) if delay.is_none() => delay = delay_sleep(bus).await,
                        _ => {}
                    }
                }
                msg = session_lock.next() => {
                    if msg.transpose()?.is_none() {
                        return Ok(());
                    }
                    lock(LockReason::ScreenLock).await;
                }
            }
        }
    }

    /// The desktop's screen lock. Ends when the bus does.
    async fn watch_session<F: Future<Output = ()>>(bus: &Connection, lock: impl Fn(LockReason) -> F) -> zbus::Result<()> {
        let [freedesktop, gnome] = SCREEN_SAVERS;
        let mut freedesktop = signals(bus, freedesktop, "ActiveChanged").await?;
        let mut gnome = signals(bus, gnome, "ActiveChanged").await?;
        loop {
            let Some(msg) = freedesktop.next().or(gnome.next()).await.transpose()? else { return Ok(()) };
            if msg.body().deserialize::<bool>().unwrap_or(false) {
                lock(LockReason::ScreenLock).await;
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use std::{
            io::{BufRead, BufReader},
            process::{Child, Command, Stdio},
        };

        use tokio::sync::mpsc;

        use super::*;

        /// A bus of its own, so nothing here reaches the desktop's.
        struct Bus {
            daemon: Child,
            address: String,
        }

        impl Bus {
            fn start() -> Option<Bus> {
                let mut daemon = Command::new("dbus-daemon")
                    .args(["--session", "--nofork", "--nopidfile", "--print-address=1"])
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                    .ok()?;
                let mut address = String::new();
                BufReader::new(daemon.stdout.take()?).read_line(&mut address).ok()?;
                Some(Bus { daemon, address: address.trim().to_string() })
            }

            async fn connect(&self) -> Connection {
                zbus::connection::Builder::address(self.address.as_str()).unwrap().build().await.unwrap()
            }
        }

        impl Drop for Bus {
            fn drop(&mut self) {
                let _ = self.daemon.kill();
                let _ = self.daemon.wait();
            }
        }

        /// logind's `Inhibit`: hands out one end of a pipe and keeps the
        /// other, which closes when Keyless lets the computer sleep.
        struct Logind(mpsc::UnboundedSender<(String, std::io::PipeReader)>);

        #[zbus::interface(name = "org.freedesktop.login1.Manager")]
        impl Logind {
            fn inhibit(&self, what: String, _who: String, _why: String, mode: String) -> OwnedFd {
                let (reader, writer) = std::io::pipe().unwrap();
                self.0.send((format!("{what} {mode}"), reader)).unwrap();
                std::os::fd::OwnedFd::from(writer).into()
            }
        }

        async fn within<T>(what: impl Future<Output = T>) -> T {
            tokio::time::timeout(Duration::from_secs(10), what).await.expect("nothing came")
        }

        /// Whether Keyless still holds its end.
        async fn held(reader: &std::io::PipeReader) -> bool {
            let mut reader = reader.try_clone().unwrap();
            let read = tokio::task::spawn_blocking(move || std::io::Read::read(&mut reader, &mut [0u8; 1]));
            tokio::time::timeout(Duration::from_millis(300), read).await.is_err()
        }

        #[tokio::test]
        async fn locks_before_the_computer_sleeps() {
            let Some(bus) = Bus::start() else {
                eprintln!("no dbus-daemon here; skipped");
                return;
            };
            let (asked, mut asks) = mpsc::unbounded_channel();
            let logind = bus.connect().await;
            logind.object_server().at("/org/freedesktop/login1", Logind(asked)).await.unwrap();
            logind.request_name("org.freedesktop.login1").await.unwrap();
            let signal = |member: &'static str, interface: &'static str, body: Option<bool>| {
                let logind = logind.clone();
                async move {
                    match body {
                        Some(body) => logind.emit_signal(None::<&str>, "/org/freedesktop/login1", interface, member, &body).await.unwrap(),
                        None => logind.emit_signal(None::<&str>, "/org/freedesktop/login1", interface, member, &()).await.unwrap(),
                    }
                }
            };

            // Locking waits for the test, to see that sleep waits for it.
            let (locked, mut locks) = mpsc::unbounded_channel();
            let (finish, finished) = mpsc::unbounded_channel::<()>();
            let finished = std::sync::Arc::new(tokio::sync::Mutex::new(finished));
            let app = bus.connect().await;
            let watching = tokio::spawn(async move {
                watch_system(&app, move |reason| {
                    locked.send(reason).unwrap();
                    let finished = finished.clone();
                    async move {
                        finished.lock().await.recv().await;
                    }
                })
                .await
            });

            let (what, first) = within(asks.recv()).await.unwrap();
            assert_eq!(what, "sleep delay");
            signal("PrepareForSleep", "org.freedesktop.login1.Manager", Some(true)).await;
            assert_eq!(within(locks.recv()).await, Some(LockReason::Sleep));
            assert!(held(&first).await);
            finish.send(()).unwrap();
            // Its end closes once locked.
            within(tokio::task::spawn_blocking(move || std::io::Read::read(&mut &first, &mut [0u8; 1]).unwrap())).await.unwrap();

            // Awake: asked again, and it works for the next sleep.
            signal("PrepareForSleep", "org.freedesktop.login1.Manager", Some(false)).await;
            let (_, second) = within(asks.recv()).await.unwrap();
            assert!(held(&second).await);
            finish.send(()).unwrap();
            signal("Lock", "org.freedesktop.login1.Session", None).await;
            assert_eq!(within(locks.recv()).await, Some(LockReason::ScreenLock));
            assert!(held(&second).await);

            // The bus went away: the watch ends, to be started again.
            drop(bus);
            assert!(within(watching).await.is_ok());
        }

        #[tokio::test]
        async fn locks_with_the_screen() {
            let Some(bus) = Bus::start() else {
                eprintln!("no dbus-daemon here; skipped");
                return;
            };
            let (locked, mut locks) = mpsc::unbounded_channel();
            let app = bus.connect().await;
            let watching = tokio::spawn(async move {
                watch_session(&app, move |reason| {
                    locked.send(reason).unwrap();
                    async {}
                })
                .await
            });
            let desktop = bus.connect().await;
            for interface in SCREEN_SAVERS {
                // Until the watch has its match rules on the bus.
                loop {
                    desktop.emit_signal(None::<&str>, "/ScreenSaver", interface, "ActiveChanged", &true).await.unwrap();
                    if let Ok(reason) = tokio::time::timeout(Duration::from_millis(200), locks.recv()).await {
                        assert_eq!(reason, Some(LockReason::ScreenLock));
                        break;
                    }
                }
                while tokio::time::timeout(Duration::from_millis(200), locks.recv()).await.is_ok() {}
                // Unlocked: nothing to do.
                desktop.emit_signal(None::<&str>, "/ScreenSaver", interface, "ActiveChanged", &false).await.unwrap();
                assert!(tokio::time::timeout(Duration::from_millis(200), locks.recv()).await.is_err());
            }
            drop(bus);
            assert!(within(watching).await.is_ok());
        }

        #[test]
        fn waits_longer_each_time() {
            assert_eq!(next_wait(FIRST_RETRY), Duration::from_secs(2));
            assert_eq!(next_wait(LAST_RETRY - Duration::from_secs(1)), LAST_RETRY);
            assert_eq!(next_wait(LAST_RETRY), LAST_RETRY);
        }

        #[tokio::test]
        async fn watches_again() {
            let times = std::cell::Cell::new(0);
            let watch = || {
                times.set(times.get() + 1);
                async { Err(zbus::Error::InterfaceNotFound) }
            };
            let _ = tokio::time::timeout(Duration::from_millis(1500), keep_watching("a test", watch)).await;
            assert_eq!(times.get(), 2);
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::{ffi::c_void, time::Duration};

    use tauri::AppHandle;
    use windows_sys::Win32::{
        System::{
            Power::{DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, PowerRegisterSuspendResumeNotification},
            StationsAndDesktops::{CloseDesktop, OpenInputDesktop},
        },
        UI::WindowsAndMessaging::{DEVICE_NOTIFY_CALLBACK, PBT_APMSUSPEND},
    };

    use crate::system_unlock::LockReason;

    const DESKTOP_SWITCHDESKTOP: u32 = 0x0100;
    /// Windows gives programs about two seconds before it sleeps.
    const BEFORE_SLEEP: Duration = Duration::from_millis(1800);

    /// The input desktop cannot be opened while the workstation is locked
    /// (Win+L) or the secure desktop is showing.
    fn workstation_locked() -> bool {
        // SAFETY: plain Win32 calls; the handle is closed when valid.
        unsafe {
            let desktop = OpenInputDesktop(0, 0, DESKTOP_SWITCHDESKTOP);
            if desktop.is_null() {
                return true;
            }
            CloseDesktop(desktop);
            false
        }
    }

    /// Windows calls this as the computer goes to sleep or hibernates (and
    /// as it wakes up), and waits for it: locked by the time it returns.
    unsafe extern "system" fn on_power_event(app: *const c_void, event: u32, _setting: *const c_void) -> u32 {
        if event == PBT_APMSUSPEND {
            // SAFETY: the handle `watch_sleep` gave, which is never freed.
            let app = unsafe { &*app.cast::<AppHandle>() }.clone();
            let (locked, wait) = std::sync::mpsc::channel();
            tauri::async_runtime::spawn(async move {
                super::lock_for_system_event(&app, LockReason::Sleep).await;
                let _ = locked.send(());
            });
            let _ = wait.recv_timeout(BEFORE_SLEEP);
        }
        0
    }

    fn watch_sleep(app: AppHandle) {
        // For as long as Keyless runs: neither is freed.
        let app: &'static AppHandle = Box::leak(Box::new(app));
        let recipient: &'static mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS =
            Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS { Callback: Some(on_power_event), Context: std::ptr::from_ref(app).cast_mut().cast() }));
        let mut registration = std::ptr::null_mut();
        // SAFETY: with DEVICE_NOTIFY_CALLBACK the recipient is a pointer to
        // these parameters; they and the context live until the end.
        let error = unsafe { PowerRegisterSuspendResumeNotification(DEVICE_NOTIFY_CALLBACK, std::ptr::from_mut(recipient).cast(), &mut registration) };
        if error != 0 {
            log::warn!("could not watch for sleep: error {error}");
        }
    }

    pub fn start(app: AppHandle) {
        watch_sleep(app.clone());
        tauri::async_runtime::spawn(async move {
            let mut was_locked = false;
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            loop {
                interval.tick().await;
                let locked = workstation_locked();
                if locked && !was_locked {
                    super::lock_for_system_event(&app, LockReason::ScreenLock).await;
                }
                was_locked = locked;
            }
        });
    }
}
