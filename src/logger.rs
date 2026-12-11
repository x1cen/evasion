//! Async structured logger for evasion.
//!
//! Architecture
//! ------------
//! Hot path: any thread calls `log!()` → format into a stack buffer →
//! push onto an MPSC channel (non-blocking, drop-on-full) → return immediately.
//!
//! Writer thread: drain channel in batches → write to all active drivers
//! (console, file) → rotate file when size limit is crossed.
//!
//! JSON config shape
//! -----------------
//! ```json
//! "logger": {
//!   "level":  "info",          // trace | debug | info | warn | error
//!   "driver": "console",       // console | file | console+file
//!   "file":   "/var/log/evasion.log",
//!   "format": "text",          // text | json
//!   "rotate": {
//!     "max_size_mb": 100,      // rotate when file reaches this size (0 = off)
//!     "keep": 5                // number of rotated files to keep
//!   },
//!   "async":  true             // false → synchronous (useful for debugging)
//! }
//! ```

use std::fmt::Write as FmtWrite;

use crate::config::LoggerSettings;
use crossbeam_channel::{bounded, Receiver, Sender, TrySendError};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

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
    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "trace" => Self::Trace,
            "debug" => Self::Debug,
            "warn" | "warning" => Self::Warn,
            "error" => Self::Error,
            "fatal" => Self::Fatal,
            _ => Self::Info,
        }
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

const MAX_MSG: usize = 2048;
const RING_CAP: usize = 65536; // messages in the async channel

#[derive(Debug)]
struct Record {
    level: Level,
    file: &'static str,
    line: u32,
    func: &'static str,
    ts_ns: u64,
    msg: Box<str>,
}

// ---- Global state ----

static G_LEVEL: AtomicI32 = AtomicI32::new(Level::Info as i32);
static G_RUNNING: AtomicBool = AtomicBool::new(false);
pub static G_EMITTED: AtomicU64 = AtomicU64::new(0);
pub static G_DROPPED: AtomicU64 = AtomicU64::new(0);
static G_WRITTEN: AtomicU64 = AtomicU64::new(0);
static G_SENDER: OnceLock<Sender<Record>> = OnceLock::new();

struct GlobalLogger {
    tx: Option<Sender<Record>>,
    sync_w: Option<Mutex<SyncWriter>>,
    handle: Option<thread::JoinHandle<()>>,
}

static LOGGER: std::sync::OnceLock<Mutex<GlobalLogger>> = std::sync::OnceLock::new();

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
    fn write(&mut self, rec: &Record) {
        let line = format_record(rec, self.format, &self.name);
        if self.driver != Driver::File {
            let _ = write!(std::io::stderr(), "{}", line);
        }
        if self.driver != Driver::Console {
            if let Some(ref mut rf) = self.file {
                rf.write(line.as_bytes());
            }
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
            fs::create_dir_all(parent)?;
        }
        let f = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            path: path.to_owned(),
            max_bytes,
            keep,
            current: BufWriter::with_capacity(65536, f),
            written: 0,
        })
    }

    fn write(&mut self, data: &[u8]) {
        let _ = self.current.write_all(data);
        self.written += data.len() as u64;
        if self.max_bytes > 0 && self.written >= self.max_bytes {
            let _ = self.current.flush();
            self.rotate();
        }
    }

    fn rotate(&mut self) {
        // shift: .log.4 → drop, .log.3 → .log.4, …, .log → .log.1
        for i in (1..=self.keep).rev() {
            let _old = self
                .path
                .with_extension(format!("log.{}", i - 1))
                .to_string_lossy()
                .into_owned();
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

        if let Ok(f) = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&self.path)
        {
            self.current = BufWriter::with_capacity(65536, f);
            self.written = 0;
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

fn format_record(rec: &Record, fmt: Format, name: &str) -> String {
    let ts = rec.ts_ns;
    let secs = ts / 1_000_000_000;
    let millis = (ts % 1_000_000_000) / 1_000_000;

    // Convert seconds → human-readable (simple UTC)
    let (y, mo, d, h, mi, s) = secs_to_datetime(secs);

    match fmt {
        Format::Text => format!(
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
            rec.msg
        ),
        Format::Json => {
            let escaped = rec
                .msg
                .chars()
                .fold(String::with_capacity(rec.msg.len()), |mut s, c| {
                    match c {
                        '\\' => {
                            s.push_str("\\\\");
                        }
                        '"' => {
                            s.push_str("\\\"");
                        }
                        '\n' => {
                            s.push_str("\\n");
                        }
                        '\r' => {
                            s.push_str("\\r");
                        }
                        '\t' => {
                            s.push_str("\\t");
                        }
                        c if (c as u32) < 0x20 => {
                            let _ = write!(s, "\\u{:04x}", c as u32);
                        }
                        c => {
                            s.push(c);
                        }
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
    // days since epoch
    let days = (secs / 86400) as u32;
    let time = (secs % 86400) as u32;
    let h = time / 3600;
    let m = (time % 3600) / 60;
    let s = time % 60;

    // Gregorian calendar from Julian day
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
        RotatingFile::open(
            Path::new(&settings.file_path),
            max,
            settings.rotate_keep as usize,
        )
        .ok()
    } else {
        None
    };

    let sync_writer = SyncWriter {
        driver,
        format,
        name: "evasion".into(),
        file: rotate_file,
    };

    let mut guard = logger().lock().unwrap();

    if settings.r#async {
        let (tx, rx) = bounded::<Record>(RING_CAP);
        // Set G_SENDER so emit() can bypass the mutex on the hot path.
        G_SENDER.set(tx.clone()).ok();
        let handle = {
            let sw = sync_writer;
            thread::Builder::new()
                .name("log-writer".into())
                .spawn(move || writer_loop(rx, sw))
                .expect("failed to spawn log-writer thread")
        };
        guard.tx = Some(tx);
        guard.handle = Some(handle);
        guard.sync_w = None;
    } else {
        guard.sync_w = Some(Mutex::new(sync_writer));
        guard.tx = None;
    }

    G_RUNNING.store(true, Ordering::Release);
}

/// Flush and stop the writer thread.
pub fn shutdown() {
    let mut guard = logger().lock().unwrap();
    // Drop the sender → writer thread's recv loop exits
    guard.tx = None;
    if let Some(h) = guard.handle.take() {
        let _ = h.join();
    }
    if let Some(ref sw) = guard.sync_w {
        if let Ok(mut w) = sw.lock() {
            if let Some(ref mut rf) = w.file {
                rf.flush();
            }
        }
    }
    G_RUNNING.store(false, Ordering::Release);
}

/// Flush without stopping (blocks until the ring drains).
pub fn flush() {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(200);
    while G_EMITTED.load(Ordering::Relaxed) > G_WRITTEN.load(Ordering::Relaxed)
        && std::time::Instant::now() < deadline
    {
        thread::yield_now();
    }
}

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

/// Hot-path emission function.  Called by macros below.
pub fn emit(level: Level, file: &'static str, line: u32, func: &'static str, msg: String) {
    let raw = G_LEVEL.load(Ordering::Relaxed);
    if (level as i32) < raw {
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

    if let Some(tx) = G_SENDER.get() {
        match tx.try_send(rec) {
            Ok(_) => {}
            Err(TrySendError::Full(_)) => {
                G_DROPPED.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {}
        }
        return;
    }
    let guard = logger().lock().unwrap();
    if let Some(ref sw) = guard.sync_w {
        if let Ok(mut w) = sw.lock() {
            w.write(&rec);
            G_WRITTEN.fetch_add(1, Ordering::Relaxed);
        }
    } else {
        let line = format_record(&rec, Format::Text, "evasion");
        let _ = write!(std::io::stderr(), "{}", line);
        G_WRITTEN.fetch_add(1, Ordering::Relaxed);
    }
}

fn writer_loop(rx: Receiver<Record>, mut sw: SyncWriter) {
    for rec in rx.iter() {
        sw.write(&rec);
        G_WRITTEN.fetch_add(1, Ordering::Relaxed);
    }
    // Channel closed → flush
    if let Some(ref mut rf) = sw.file {
        rf.flush();
    }
}

// ---- Logging macros ----

#[macro_export]
macro_rules! log_trace {
    ($($arg:tt)*) => {
        $crate::logger::emit(
            $crate::logger::Level::Trace,
            file!(), line!(), "",
            format!($($arg)*),
        )
    };
}

#[macro_export]
macro_rules! log_debug {
    ($($arg:tt)*) => {
        $crate::logger::emit(
            $crate::logger::Level::Debug,
            file!(), line!(), "",
            format!($($arg)*),
        )
    };
}

#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => {
        $crate::logger::emit(
            $crate::logger::Level::Info,
            file!(), line!(), "",
            format!($($arg)*),
        )
    };
}

#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => {
        $crate::logger::emit(
            $crate::logger::Level::Warn,
            file!(), line!(), "",
            format!($($arg)*),
        )
    };
}

#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => {
        $crate::logger::emit(
            $crate::logger::Level::Error,
            file!(), line!(), "",
            format!($($arg)*),
        )
    };
}

/// Log at Fatal level, flush, then abort.
#[macro_export]
macro_rules! log_fatal {
    ($($arg:tt)*) => {{
        $crate::logger::emit(
            $crate::logger::Level::Fatal,
            file!(), line!(), "",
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
        use std::sync::atomic::{AtomicU64, Ordering};
        static LAST: AtomicU64 = AtomicU64::new(0);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let prev = LAST.load(Ordering::Relaxed);
        if now.saturating_sub(prev) >= $interval_ms {
            if LAST.compare_exchange_weak(prev, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
                $crate::log_debug!($($arg)*);
            }
        }
    }};
}
