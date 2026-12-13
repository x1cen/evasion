//! Async structured logger for evasion.
//!
//! Architecture
//! ------------
//! Hot path: `log_*!()` checks `logger::enabled()` before formatting →
//! pushes onto a bounded MPSC channel (non-blocking, drop-on-full) → returns.
//!
//! Writer thread: drains queued records in batches → writes to active drivers
//! (console, file) → flushes once per batch → rotates file when size limit is
//! crossed → exits cleanly on `LogMsg::Shutdown`.

use std::borrow::Cow;
use std::fmt::Write as FmtWrite;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use crossbeam_channel::{bounded, Receiver, Sender, TrySendError};

use crate::config::LoggerSettings;

// ---- Level ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(i32)]
pub enum Level {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Fatal = 5,
}

impl Level {
    /// Strict parser used by API / CLI validation.
    pub fn parse_strict(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "trace" => Some(Self::Trace),
            "debug" => Some(Self::Debug),
            "info" => Some(Self::Info),
            "warn" | "warning" => Some(Self::Warn),
            "error" => Some(Self::Error),
            "fatal" => Some(Self::Fatal),
            _ => None,
        }
    }

    /// Lenient parser for config files (unknown strings default to `Info`).
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Self {
        Self::parse_strict(s).unwrap_or(Self::Info)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO ",
            Self::Warn => "WARN ",
            Self::Error => "ERROR",
            Self::Fatal => "FATAL",
        }
    }

    pub fn canonical_name(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Fatal => "fatal",
        }
    }
}

// ---- Format ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
}

// ---- Driver mask ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Driver {
    Console,
    File,
    Both,
}

// ---- Record ----

const RING_CAP: usize = 65536; // messages in the async channel

#[derive(Debug)]
struct Record {
    level: Level,
    file: &'static str,
    line: u32,
    #[allow(dead_code)]
    func: &'static str,
    ts_ns: u64,
    msg: Box<str>,
}

#[derive(Debug)]
enum LogMsg {
    Record(Record),
    Shutdown,
}

// ---- Global state ----

static G_LEVEL: AtomicI32 = AtomicI32::new(Level::Info as i32);
static G_RUNNING: AtomicBool = AtomicBool::new(false);
pub static G_EMITTED: AtomicU64 = AtomicU64::new(0);
pub static G_DROPPED: AtomicU64 = AtomicU64::new(0);
static G_WRITTEN: AtomicU64 = AtomicU64::new(0);
static G_SENDER: OnceLock<Sender<LogMsg>> = OnceLock::new();

struct GlobalLogger {
    tx: Option<Sender<LogMsg>>,
    sync_w: Option<Mutex<SyncWriter>>,
    handle: Option<thread::JoinHandle<()>>,
}

static LOGGER: OnceLock<Mutex<GlobalLogger>> = OnceLock::new();

fn logger() -> &'static Mutex<GlobalLogger> {
    LOGGER.get_or_init(|| {
        Mutex::new(GlobalLogger {
            tx: None,
            sync_w: None,
            handle: None,
        })
    })
}

// ---- Writer (file + console) ----

struct SyncWriter {
    driver: Driver,
    format: Format,
    name: String,
    file: Option<RotatingFile>,
}

impl SyncWriter {
    fn write(&mut self, rec: &Record, flush_immediately: bool) {
        let line = format_record(rec, self.format, &self.name);
        if self.driver != Driver::File {
            let _ = write!(std::io::stderr(), "{}", line);
        }
        if self.driver != Driver::Console {
            if let Some(ref mut rf) = self.file {
                rf.write(line.as_bytes());
                if flush_immediately || rec.level >= Level::Error {
                    rf.flush();
                }
            }
        }
    }

    fn flush(&mut self) {
        if let Some(ref mut rf) = self.file {
            rf.flush();
        }
    }
}

struct RotatingFile {
    path: PathBuf,
    max_bytes: u64,
    keep: usize,
    current: BufWriter<File>,
    written: u64,
}

impl RotatingFile {
    fn open(path: &Path, max_bytes: u64, keep: usize) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let f = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let written = f.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path: path.to_owned(),
            max_bytes,
            keep,
            current: BufWriter::with_capacity(65536, f),
            written,
        })
    }

    fn write(&mut self, data: &[u8]) {
        let _ = self.current.write_all(data);
        self.written += data.len() as u64;
        if self.max_bytes > 0 && self.written >= self.max_bytes {
            self.rotate();
        }
    }

    fn rotate(&mut self) {
        let _ = self.current.flush();
        // shift: .log.4 → drop, .log.3 → .log.4, …, .log → .log.1
        for i in (1..=self.keep).rev() {
            let old = if i == 1 {
                self.path.to_string_lossy().into_owned()
            } else {
                format!("{}.{}", self.path.to_string_lossy(), i - 1)
            };
            let new = format!("{}.{}", self.path.to_string_lossy(), i);
            let _ = fs::rename(&old, &new);
        }
        // remove oldest if over keep limit
        let oldest = format!("{}.{}", self.path.to_string_lossy(), self.keep + 1);
        let _ = fs::remove_file(&oldest);

        match OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.path)
        {
            Ok(f) => {
                self.current = BufWriter::with_capacity(65536, f);
                self.written = 0;
            }
            Err(e) => {
                eprintln!(
                    "evasion: logger rotate reopen '{}' failed: {}",
                    self.path.display(),
                    e
                );
                // Reset counter to prevent every subsequent line from re-rotating backups.
                self.written = 0;
            }
        }
    }

    fn flush(&mut self) {
        let _ = self.current.flush();
    }
}

// ---- Formatting ----

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

fn sanitize_text_msg(msg: &str) -> Cow<'_, str> {
    if !msg.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Cow::Borrowed(msg);
    }
    let mut out = String::with_capacity(msg.len() + 8);
    for c in msg.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7F => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

fn format_record(rec: &Record, fmt: Format, name: &str) -> String {
    let ts = rec.ts_ns;
    let secs = ts / 1_000_000_000;
    let millis = (ts % 1_000_000_000) / 1_000_000;

    // Convert seconds → human-readable (simple UTC)
    let (y, mo, d, h, mi, s) = secs_to_datetime(secs);

    match fmt {
        Format::Text => {
            let safe_msg = sanitize_text_msg(&rec.msg);
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03} {} [{}] {}:{} - {}\n",
                y,
                mo,
                d,
                h,
                mi,
                s,
                millis,
                rec.level.as_str(),
                name,
                rec.file,
                rec.line,
                safe_msg
            )
        }
        Format::Json => {
            let escaped = rec
                .msg
                .chars()
                .fold(String::with_capacity(rec.msg.len()), |mut s, c| {
                    match c {
                        '\\' => s.push_str("\\\\"),
                        '"' => s.push_str("\\\""),
                        '\n' => s.push_str("\\n"),
                        '\r' => s.push_str("\\r"),
                        '\t' => s.push_str("\\t"),
                        c if (c as u32) < 0x20 => {
                            let _ = write!(s, "\\u{:04x}", c as u32);
                        }
                        c => s.push(c),
                    }
                    s
                });
            format!(
                "{{\"ts\":\"{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z\",\
                 \"level\":\"{}\",\"logger\":\"{}\",\
                 \"file\":\"{}\",\"line\":{},\"msg\":\"{}\"}}\n",
                y,
                mo,
                d,
                h,
                mi,
                s,
                millis,
                rec.level.as_str(),
                name,
                rec.file,
                rec.line,
                escaped
            )
        }
    }
}

/// Minimal UTC decomposition — no libc dependency.
fn secs_to_datetime(secs: u64) -> (u32, u32, u32, u32, u32, u32) {
    let days = (secs / 86400) as u32;
    let time = (secs % 86400) as u32;
    let h = time / 3600;
    let m = (time % 3600) / 60;
    let s = time % 60;

    let z = days + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };

    (y, mo, d, h, m, s)
}

// ---- Public API ----

/// Initialise the global logger. Call once at startup.
pub fn init(settings: &LoggerSettings) {
    let level = Level::from_str(&settings.level);
    G_LEVEL.store(level as i32, Ordering::Relaxed);

    let driver = match settings.driver.to_lowercase().as_str() {
        "file" => Driver::File,
        "console+file" | "file+console" => Driver::Both,
        _ => Driver::Console,
    };

    let format = match settings.format.to_lowercase().as_str() {
        "json" => Format::Json,
        _ => Format::Text,
    };

    let rotate_file = if driver != Driver::Console && !settings.file_path.is_empty() {
        let max = settings.rotate_size_mb * 1024 * 1024;
        match RotatingFile::open(
            Path::new(&settings.file_path),
            max,
            settings.rotate_keep as usize,
        ) {
            Ok(rf) => Some(rf),
            Err(e) => {
                eprintln!(
                    "evasion: failed to open log file '{}': {}",
                    settings.file_path, e
                );
                None
            }
        }
    } else {
        None
    };

    let sync_writer = SyncWriter {
        driver,
        format,
        name: "evasion".into(),
        file: rotate_file,
    };

    let mut guard = logger().lock().unwrap_or_else(|e| e.into_inner());

    if settings.r#async {
        let (tx, rx) = bounded::<LogMsg>(RING_CAP);
        // Set G_SENDER so emit() can bypass the mutex on the hot path.
        let _ = G_SENDER.set(tx.clone());
        let handle = thread::Builder::new()
            .name("log-writer".into())
            .spawn(move || writer_loop(rx, sync_writer))
            .expect("failed to spawn log-writer thread");
        guard.tx = Some(tx);
        guard.handle = Some(handle);
        guard.sync_w = None;
    } else {
        guard.sync_w = Some(Mutex::new(sync_writer));
        guard.tx = None;
    }

    G_RUNNING.store(true, Ordering::Release);
}

/// Flush and stop the writer thread cleanly without deadlocking on `G_SENDER`.
pub fn shutdown() {
    G_RUNNING.store(false, Ordering::Release);
    let (tx, handle) = {
        let mut guard = logger().lock().unwrap_or_else(|e| e.into_inner());
        let tx = guard.tx.take();
        let handle = guard.handle.take();
        if let Some(ref sw) = guard.sync_w {
            if let Ok(mut w) = sw.lock() {
                w.flush();
            }
        }
        (tx, handle)
    };
    if let Some(tx) = tx {
        // Blocking send guarantees the sentinel is delivered even if the ring
        // was momentarily full while writer_loop drains it.
        let _ = tx.send(LogMsg::Shutdown);
    }
    if let Some(h) = handle {
        let _ = h.join();
    }
}

/// Flush without stopping (blocks until the ring drains or 200ms elapses).
#[allow(dead_code)]
pub fn flush() {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(200);
    while G_EMITTED.load(Ordering::Relaxed)
        > G_WRITTEN.load(Ordering::Relaxed) + G_DROPPED.load(Ordering::Relaxed)
        && std::time::Instant::now() < deadline
    {
        thread::yield_now();
    }
}

#[inline]
pub fn enabled(level: Level) -> bool {
    (level as i32) >= G_LEVEL.load(Ordering::Relaxed)
}

#[allow(dead_code)]
pub fn get_level() -> Level {
    let v = G_LEVEL.load(Ordering::Relaxed);
    match v {
        0 => Level::Trace,
        1 => Level::Debug,
        3 => Level::Warn,
        4 => Level::Error,
        5 => Level::Fatal,
        _ => Level::Info,
    }
}

pub fn set_level(lvl: Level) {
    G_LEVEL.store(lvl as i32, Ordering::Relaxed);
}

/// Hot-path emission function. Called by `log_*!` macros.
pub fn emit(level: Level, file: &'static str, line: u32, func: &'static str, msg: String) {
    if !enabled(level) {
        return;
    }

    G_EMITTED.fetch_add(1, Ordering::Relaxed);
    let rec = Record {
        level,
        file,
        line,
        func,
        ts_ns: now_ns(),
        msg: msg.into_boxed_str(),
    };

    if G_RUNNING.load(Ordering::Acquire) {
        if let Some(tx) = G_SENDER.get() {
            match tx.try_send(LogMsg::Record(rec)) {
                Ok(_) => {}
                Err(TrySendError::Full(_)) => {
                    G_DROPPED.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {}
            }
            return;
        }
    }

    let guard = logger().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref sw) = guard.sync_w {
        if let Ok(mut w) = sw.lock() {
            w.write(&rec, true);
            G_WRITTEN.fetch_add(1, Ordering::Relaxed);
        }
    } else {
        let line = format_record(&rec, Format::Text, "evasion");
        let _ = write!(std::io::stderr(), "{}", line);
        G_WRITTEN.fetch_add(1, Ordering::Relaxed);
    }
}

fn writer_loop(rx: Receiver<LogMsg>, mut sw: SyncWriter) {
    while let Ok(first) = rx.recv() {
        match first {
            LogMsg::Record(rec) => {
                sw.write(&rec, false);
                G_WRITTEN.fetch_add(1, Ordering::Relaxed);
            }
            LogMsg::Shutdown => break,
        }
        let mut should_stop = false;
        while let Ok(next) = rx.try_recv() {
            match next {
                LogMsg::Record(rec) => {
                    sw.write(&rec, false);
                    G_WRITTEN.fetch_add(1, Ordering::Relaxed);
                }
                LogMsg::Shutdown => {
                    should_stop = true;
                    break;
                }
            }
        }
        sw.flush();
        if should_stop {
            break;
        }
    }
    sw.flush();
}

// ---- Logging macros ----

#[macro_export]
macro_rules! log_trace {
    ($($arg:tt)*) => {
        if $crate::logger::enabled($crate::logger::Level::Trace) {
            $crate::logger::emit(
                $crate::logger::Level::Trace,
                file!(),
                line!(),
                "",
                format!($($arg)*),
            );
        }
    };
}

#[macro_export]
macro_rules! log_debug {
    ($($arg:tt)*) => {
        if $crate::logger::enabled($crate::logger::Level::Debug) {
            $crate::logger::emit(
                $crate::logger::Level::Debug,
                file!(),
                line!(),
                "",
                format!($($arg)*),
            );
        }
    };
}

#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => {
        if $crate::logger::enabled($crate::logger::Level::Info) {
            $crate::logger::emit(
                $crate::logger::Level::Info,
                file!(),
                line!(),
                "",
                format!($($arg)*),
            );
        }
    };
}

#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => {
        if $crate::logger::enabled($crate::logger::Level::Warn) {
            $crate::logger::emit(
                $crate::logger::Level::Warn,
                file!(),
                line!(),
                "",
                format!($($arg)*),
            );
        }
    };
}

#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => {
        if $crate::logger::enabled($crate::logger::Level::Error) {
            $crate::logger::emit(
                $crate::logger::Level::Error,
                file!(),
                line!(),
                "",
                format!($($arg)*),
            );
        }
    };
}

/// Log at Fatal level, flush, then abort.
#[macro_export]
macro_rules! log_fatal {
    ($($arg:tt)*) => {{
        $crate::logger::emit(
            $crate::logger::Level::Fatal,
            file!(),
            line!(),
            "",
            format!($($arg)*),
        );
        $crate::logger::flush();
        std::process::exit(1);
    }};
}

/// Rate-limited debug: at most once per `interval_ms` milliseconds.
#[macro_export]
macro_rules! log_debug_rate {
    ($interval_ms:expr, $($arg:tt)*) => {{
        if $crate::logger::enabled($crate::logger::Level::Debug) {
            use std::sync::atomic::{AtomicU64, Ordering};
            static LAST: AtomicU64 = AtomicU64::new(0);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64;
            let prev = LAST.load(Ordering::Relaxed);
            if now.saturating_sub(prev) >= $interval_ms
                && LAST
                    .compare_exchange_weak(prev, now, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                $crate::log_debug!($($arg)*);
            }
        }
    }};
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::time::Duration;

    #[test]
    fn test_level_parse_strict() {
        assert_eq!(Level::parse_strict("trace"), Some(Level::Trace));
        assert_eq!(Level::parse_strict("DEBUG"), Some(Level::Debug));
        assert_eq!(Level::parse_strict("warning"), Some(Level::Warn));
        assert_eq!(Level::parse_strict("info"), Some(Level::Info));
        assert_eq!(Level::parse_strict("error"), Some(Level::Error));
        assert_eq!(Level::parse_strict("fatal"), Some(Level::Fatal));
        assert_eq!(Level::parse_strict("bogus"), None);
    }

    #[test]
    fn test_format_record_text_escapes_newlines_and_ansi() {
        let rec = Record {
            level: Level::Warn,
            file: "test.rs",
            line: 42,
            func: "",
            ts_ns: 0,
            msg: "ok\nFAKE\rLINE\x1b[31m".into(),
        };
        let out = format_record(&rec, Format::Text, "evasion");
        assert_eq!(
            out.matches('\n').count(),
            1,
            "must contain only trailing newline"
        );
        assert!(!out.contains('\r'), "must escape CR");
        assert!(!out.contains('\x1b'), "must escape ANSI ESC");
        assert!(out.contains("\\nFAKE\\rLINE\\x1b[31m"));
    }

    #[test]
    fn test_writer_loop_exits_on_shutdown_with_extra_sender_alive() {
        let (tx, rx) = bounded::<LogMsg>(8);
        let _leaked_sender = tx.clone(); // simulates OnceLock G_SENDER
        let (done_tx, done_rx) = bounded::<()>(1);

        let sw = SyncWriter {
            driver: Driver::Console,
            format: Format::Text,
            name: "test".into(),
            file: None,
        };
        let handle = thread::spawn(move || {
            writer_loop(rx, sw);
            let _ = done_tx.send(());
        });

        for i in 0..3 {
            tx.send(LogMsg::Record(Record {
                level: Level::Info,
                file: "test.rs",
                line: i,
                func: "",
                ts_ns: 0,
                msg: format!("msg {}", i).into_boxed_str(),
            }))
            .unwrap();
        }
        tx.send(LogMsg::Shutdown).unwrap();
        drop(tx);

        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("writer_loop deadlocked on Shutdown sentinel");
        handle.join().unwrap();
    }

    #[test]
    fn test_global_async_init_emit_and_shutdown_does_not_deadlock() {
        let settings = LoggerSettings {
            level: "info".into(),
            driver: "console".into(),
            file_path: String::new(),
            format: "text".into(),
            rotate_size_mb: 0,
            rotate_keep: 1,
            r#async: true,
        };
        init(&settings);
        emit(Level::Info, file!(), line!(), "", "shutdown test".into());

        let (done_tx, done_rx) = bounded::<()>(1);
        let h = thread::spawn(move || {
            shutdown();
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("logger::shutdown deadlocked");
        h.join().unwrap();
        assert!(!G_RUNNING.load(Ordering::Acquire));
    }

    #[test]
    fn test_rotating_file_mode_written_and_symlink_rejection() {
        let base = std::env::temp_dir().join(format!("evasion_log_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let log_path = base.join("app.log");
        {
            let mut rf = RotatingFile::open(&log_path, 1024 * 1024, 2).unwrap();
            rf.write(b"hello world\n");
            rf.flush();
        }
        let meta = fs::metadata(&log_path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600, "log file mode must be 0600");

        let reopened = RotatingFile::open(&log_path, 1024 * 1024, 2).unwrap();
        assert_eq!(
            reopened.written, 12,
            "reopen must seed written from file size"
        );

        let link_path = base.join("link.log");
        std::os::unix::fs::symlink(&log_path, &link_path).unwrap();
        assert!(
            RotatingFile::open(&link_path, 1024, 2).is_err(),
            "O_NOFOLLOW must reject symlinks"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
