//! Make V8's ICU use the process `TZ` as its default time zone.
//!
//! On Linux and macOS ICU reads `TZ`, so the CLI's `TZ=Europe/Berlin` (or
//! `OBSCURA_TIMEZONE`) drives both `Date` and `Intl.DateTimeFormat`. On Windows
//! ICU asks the OS for the zone and ignores `TZ`, so pages saw the host zone
//! instead of the configured one. Setting ICU's default zone explicitly fixes
//! that for every isolate created afterwards.

/// Run [`apply_tz_env`] once per process. Must run after V8 is initialized
/// (ICU data loaded): before that ICU cannot resolve zone ids and falls back to
/// "Etc/Unknown" (UTC).
pub fn apply_tz_env_once() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        apply_tz_env();
    });
}

/// Apply `TZ` to ICU's default time zone. Returns the zone applied, or `None`
/// when `TZ` is unset/empty or the platform already honors it.
pub fn apply_tz_env() -> Option<String> {
    let tz = std::env::var("TZ").ok()?;
    let tz = tz.trim();
    if tz.is_empty() {
        return None;
    }
    set_icu_default_timezone(tz).then(|| tz.to_string())
}

#[cfg(windows)]
fn set_icu_default_timezone(zone: &str) -> bool {
    // ICU C API from the ICU build linked into rusty_v8 (Chromium renames
    // symbols with the ICU major version). A rusty_v8 upgrade that changes the
    // ICU version fails at link time here rather than silently.
    unsafe extern "C" {
        fn ucal_setDefaultTimeZone_74(zone_id: *const u16, status: *mut i32);
    }
    let wide: Vec<u16> = zone.encode_utf16().chain(std::iter::once(0)).collect();
    let mut status: i32 = 0; // U_ZERO_ERROR; > 0 means failure
    // SAFETY: `wide` is a NUL-terminated UTF-16 buffer alive for the call and
    // `status` is a valid out-pointer. ICU copies the zone id.
    unsafe { ucal_setDefaultTimeZone_74(wide.as_ptr(), &mut status) };
    if status > 0 {
        tracing::warn!("ICU rejected time zone {:?} (status {})", zone, status);
        return false;
    }
    true
}

#[cfg(not(windows))]
fn set_icu_default_timezone(_zone: &str) -> bool {
    // ICU reads TZ itself on these platforms.
    false
}
