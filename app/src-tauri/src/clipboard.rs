//! Copying secrets. On Windows the value is excluded from clipboard history
//! and cloud clipboard; on Linux it carries the password-manager hint that clipboard managers
//! (KDE Klipper and others) honour. It's cleared after a delay, on lock and on quit, each time
//! only if the clipboard still holds exactly what LocalPass put there (L-16).

// Android and iOS copy through their own plugin: the keyed-hash check below is desktop only. On
// Android the Kotlin plugin decides "still ours" by a per-copy token (`ClipOwnership.kt`).
#![cfg_attr(not(desktop), allow(dead_code))]

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use zeroize::Zeroizing;

/// Increments on every copy so an older clear timer doesn't wipe a newer value.
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// What LocalPass last put on the clipboard, as a keyed hash: enough to tell whether the clipboard
/// still holds it, without keeping the secret itself in memory. Taken (and so forgotten) by the
/// clear after the delay, on lock and on quit.
static OURS: Mutex<Option<Ours>> = Mutex::new(None);

/// The fingerprint of one copied value: HMAC-SHA256 under a random key made for that copy.
pub struct Ours {
    generation: u64,
    key: Zeroizing<[u8; 32]>,
    mac: [u8; 32],
}

impl Ours {
    pub fn new(generation: u64, text: &str) -> Result<Self, String> {
        let key = Zeroizing::new(lp_core::crypto::random_bytes::<32>().map_err(|e| e.to_string())?);
        let mac = lp_core::crypto::hmac_sha256(&key[..], &[text.as_bytes()]);
        Ok(Self {
            generation,
            key,
            mac,
        })
    }

    /// Whether `now` (what the clipboard holds) is the value we copied. Constant time.
    pub fn matches(&self, now: &str) -> bool {
        let mac = lp_core::crypto::hmac_sha256(&self.key[..], &[now.as_bytes()]);
        lp_core::crypto::ct_eq(&mac, &self.mac)
    }
}

/// The text side of a clipboard, so the "only if still ours" rule can be tested with a fake.
pub trait TextClipboard {
    /// The text on the clipboard, if there is text and it can be read.
    fn text(&mut self) -> Option<Zeroizing<String>>;
    fn clear(&mut self) -> Result<(), String>;
}

/// Empties the clipboard if it still holds the value `ours` describes; anything copied since
/// (from LocalPass or elsewhere), or a clipboard that cannot be read, is left alone. Returns
/// whether it cleared.
pub fn clear_if_ours(cb: &mut dyn TextClipboard, ours: &Ours) -> bool {
    let still_ours = cb.text().is_some_and(|now| ours.matches(&now));
    still_ours && cb.clear().is_ok()
}

fn remember(ours: Ours) {
    *OURS.lock().unwrap_or_else(|e| e.into_inner()) = Some(ours);
}

/// Takes what we copied; with `Some(generation)` only if that copy is still the newest.
fn take_ours(generation: Option<u64>) -> Option<Ours> {
    let mut slot = OURS.lock().unwrap_or_else(|e| e.into_inner());
    if generation.is_some_and(|g| slot.as_ref().is_none_or(|o| o.generation != g)) {
        return None;
    }
    slot.take()
}

/// On X11 (and XWayland, which is what GNOME offers) the program that copied has to keep serving
/// the value for as long as it should be pasteable, so the one `Clipboard` of the process lives
/// as long as the process.
#[cfg(target_os = "linux")]
static CLIPBOARD: std::sync::Mutex<Option<arboard::Clipboard>> = std::sync::Mutex::new(None);

#[cfg(desktop)]
fn with_clipboard<T>(
    f: impl FnOnce(&mut arboard::Clipboard) -> Result<T, String>,
) -> Result<T, String> {
    #[cfg(target_os = "linux")]
    {
        let mut slot = CLIPBOARD.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_none() {
            *slot = Some(arboard::Clipboard::new().map_err(|e| e.to_string())?);
        }
        f(slot.as_mut().expect("just created"))
    }
    #[cfg(not(target_os = "linux"))]
    f(&mut arboard::Clipboard::new().map_err(|e| e.to_string())?)
}

#[cfg(desktop)]
impl TextClipboard for arboard::Clipboard {
    fn text(&mut self) -> Option<Zeroizing<String>> {
        self.get_text().ok().map(Zeroizing::new)
    }

    fn clear(&mut self) -> Result<(), String> {
        arboard::Clipboard::clear(self).map_err(|e| e.to_string())
    }
}

/// Clears the system clipboard if it still holds the value of the newest copy (with
/// `Some(generation)`: only if that copy is still the newest).
#[cfg(desktop)]
fn clear_system(generation: Option<u64>) -> bool {
    let Some(ours) = take_ours(generation) else {
        return false;
    };
    with_clipboard(|cb| Ok(clear_if_ours(cb, &ours))).unwrap_or(false)
}

/// On lock and on quit: removes what LocalPass copied if it is still on the clipboard, and
/// forgets it either way. Something the user copied later stays. Returns whether it cleared.
#[cfg(desktop)]
pub fn clear_ours_now() -> bool {
    let cleared = clear_system(None);
    if cleared {
        tracing::info!("cleared a copied secret from the clipboard");
    }
    cleared
}

/// The app handle of the copy, so a lock can reach the Kotlin plugin; set by the first copy (no copy,
/// nothing to clear).
#[cfg(target_os = "android")]
static ANDROID_APP: std::sync::OnceLock<tauri::AppHandle> = std::sync::OnceLock::new();

/// On lock (and quit): asks the Kotlin plugin to clear the newest copy if the clipboard still holds
/// it (`LpMobilePlugin.clearIfOurs`, rule in `ClipOwnership.kt`). Android lets only the app with
/// the focus read the clipboard, so in the background the plugin waits and checks when LocalPass
/// has the focus again. The plugin call blocks until the UI thread answers, so it runs on a thread
/// of its own; the answer is only logged, and this returns false.
#[cfg(target_os = "android")]
pub fn clear_ours_now() -> bool {
    use tauri::Manager;
    let Some(app) = ANDROID_APP.get().cloned() else {
        return false;
    };
    std::thread::spawn(move || {
        match app
            .state::<crate::mobile::MobileBridge<tauri::Wry>>()
            .clear_if_ours()
        {
            Ok(result) => tracing::info!(%result, "clipboard check on lock"),
            Err(e) => tracing::warn!(error = %e, "clipboard check on lock failed"),
        }
    });
    false
}

#[cfg(target_os = "ios")]
pub fn clear_ours_now() -> bool {
    false
}

#[cfg(desktop)]
pub fn copy_secret(
    _app: &tauri::AppHandle,
    text: Zeroizing<String>,
    clear_after: Duration,
) -> Result<(), String> {
    let generation = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    let ours = Ours::new(generation, &text)?;
    with_clipboard(|cb| {
        #[cfg(windows)]
        {
            use arboard::SetExtWindows;
            cb.set()
                .exclude_from_history()
                .exclude_from_cloud()
                .exclude_from_monitoring()
                .text(text.as_str())
                .map_err(|e| e.to_string())
        }
        #[cfg(target_os = "linux")]
        {
            use arboard::SetExtLinux;
            cb.set()
                .exclude_from_history()
                .text(text.as_str())
                .map_err(|e| e.to_string())
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        cb.set_text(text.as_str()).map_err(|e| e.to_string())
    })?;
    // The secret itself is wiped here; only its fingerprint stays until the clear.
    drop(text);
    remember(ours);

    if !clear_after.is_zero() {
        std::thread::spawn(move || {
            std::thread::sleep(clear_after);
            // Only if no newer copy was made, and only if the user hasn't copied something else
            // since.
            clear_system(Some(generation));
        });
    }
    Ok(())
}

/// A picture on the clipboard, as RGBA. The pixels may show a 2FA secret, so they are wiped on drop.
#[cfg(desktop)]
pub struct ClipImage {
    pub width: usize,
    pub height: usize,
    pub rgba: Zeroizing<Vec<u8>>,
}

/// The picture the user copied (a screenshot of a QR code), or a message saying there is none.
#[cfg(desktop)]
pub fn read_image() -> Result<ClipImage, String> {
    with_clipboard(|cb| {
        match cb.get_image() {
        Ok(image) => Ok(ClipImage {
            width: image.width,
            height: image.height,
            rgba: Zeroizing::new(image.bytes.into_owned()),
        }),
        Err(arboard::Error::ContentNotAvailable) => Err(
            "There is no picture on the clipboard. Copy a screenshot of the QR code first (for example PrtSc, Win+Shift+S, or \"Copy\" in your browser's screenshot tool), then paste it here."
                .into(),
        ),
        Err(e) => Err(format!("Could not read a picture from the clipboard: {e}")),
    }
    })
}

/// Empties the clipboard if it still holds exactly this picture, so the secret does not stay in it.
/// Returns whether it did. Something else the user copied in the meantime is left alone.
#[cfg(desktop)]
pub fn clear_if_image(image: &ClipImage) -> bool {
    with_clipboard(|cb| {
        let same = cb.get_image().is_ok_and(|now| {
            now.width == image.width
                && now.height == image.height
                && now.bytes[..] == image.rgba[..]
        });
        if same {
            // An older "clear the copied password" timer must not clear something newer than
            // this, and what we copied before is no longer on the clipboard.
            GENERATION.fetch_add(1, Ordering::SeqCst);
            take_ours(None);
            // On GNOME Wayland an X11 client cannot drop a picture that a Wayland program (the
            // browser, the screenshot tool) put there: a bare `clear()` left it in place
            // (measured). Owning the clipboard with empty text replaces it, and a `clear()` a
            // moment later, once the desktop has taken that over, drops our own claim as well. With
            // no pause the second step ran first and the picture stayed.
            #[cfg(target_os = "linux")]
            if cb.set().text("").is_ok() {
                std::thread::sleep(Duration::from_millis(300));
            }
            cb.clear().map_err(|e| e.to_string())?;
        }
        Ok(same)
    })
    .unwrap_or(false)
}

#[cfg(target_os = "android")]
pub fn copy_secret(
    app: &tauri::AppHandle,
    text: Zeroizing<String>,
    clear_after: Duration,
) -> Result<(), String> {
    use tauri::Manager;
    GENERATION.fetch_add(1, Ordering::SeqCst);
    // The Kotlin plugin remembers this copy's token and clears it after the delay, on lock (through
    // `clear_ours_now`) and on leaving with Back, each time only if it is still on the clipboard.
    let _ = ANDROID_APP.set(app.clone());
    app.state::<crate::mobile::MobileBridge<tauri::Wry>>()
        .copy_sensitive(&text, clear_after.as_millis() as u64)
}

#[cfg(target_os = "ios")]
pub fn copy_secret(
    _app: &tauri::AppHandle,
    _text: Zeroizing<String>,
    _clear_after: Duration,
) -> Result<(), String> {
    Err("copying is not supported on this platform yet".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A clipboard in memory, so tests never touch the real one.
    struct Fake {
        text: Option<String>,
        readable: bool,
        clears: usize,
    }

    impl Fake {
        fn holding(text: &str) -> Self {
            Self {
                text: Some(text.into()),
                readable: true,
                clears: 0,
            }
        }
    }

    impl TextClipboard for Fake {
        fn text(&mut self) -> Option<Zeroizing<String>> {
            if !self.readable {
                return None;
            }
            self.text.clone().map(Zeroizing::new)
        }

        fn clear(&mut self) -> Result<(), String> {
            self.clears += 1;
            self.text = None;
            Ok(())
        }
    }

    #[test]
    fn the_still_ours_decision_compares_the_exact_value() {
        let ours = Ours::new(1, "hunter2-secret").unwrap();
        assert!(ours.matches("hunter2-secret"));
        assert!(!ours.matches("hunter2-secreT"));
        assert!(!ours.matches("hunter2-secret "));
        assert!(!ours.matches(""));
        // Two copies of the same value get different keys, and both still recognise it.
        let again = Ours::new(2, "hunter2-secret").unwrap();
        assert_ne!(again.mac, ours.mac);
        assert!(again.matches("hunter2-secret"));
    }

    #[test]
    fn only_our_own_value_is_cleared() {
        let ours = Ours::new(1, "s3cret").unwrap();
        let mut cb = Fake::holding("s3cret");
        assert!(clear_if_ours(&mut cb, &ours));
        assert_eq!((cb.text.as_deref(), cb.clears), (None, 1));

        // The user copied something else since: it stays.
        let mut cb = Fake::holding("a note the user copied");
        assert!(!clear_if_ours(&mut cb, &ours));
        assert_eq!(cb.text.as_deref(), Some("a note the user copied"));
        assert_eq!(cb.clears, 0);

        // A clipboard without text (a picture) or one that cannot be read is left alone too.
        let mut cb = Fake::holding("s3cret");
        cb.readable = false;
        assert!(!clear_if_ours(&mut cb, &ours));
        assert_eq!(cb.clears, 0);
    }

    /// The only test that uses the process-wide `OURS` slot (no real clipboard is touched).
    #[test]
    fn an_older_timer_does_not_take_a_newer_copy() {
        remember(Ours::new(10, "first").unwrap());
        remember(Ours::new(11, "second").unwrap());
        // The timer of the first copy finds nothing to clear.
        assert!(take_ours(Some(10)).is_none());
        // Lock or quit takes the newest one, once.
        let newest = take_ours(None).expect("the second copy");
        assert!(newest.matches("second"));
        assert!(take_ours(None).is_none());
        assert!(take_ours(Some(11)).is_none());
    }
}
