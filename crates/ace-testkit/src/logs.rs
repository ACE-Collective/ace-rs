//! What `tracing` logs while a test runs, as the fmt subscriber writes it without colour.
//!
//! ```text
//! let (loaded, logs) = ace_testkit::capture_logs(|| load(dir));
//! assert!(logs.contains("WARN"), "{logs}");
//!
//! let logs = ace_testkit::LogCapture::this_thread();  // across awaits, on a current-thread runtime
//! run(&task).await;
//! assert!(logs.text().contains("killed"), "{}", logs.text());
//! ```
//!
//! A capture of this thread sets the capture subscriber as the thread's own while it is open. A
//! capture of all threads needs it as the global subscriber, which the first such capture installs.
//! It formats every event at every level, and writes it to the captures open on its thread and to
//! those open on all threads.
//!
//! `tracing` caches, per callsite, whether any subscriber wants it, when the callsite is first
//! reached. While only one subscriber is alive in the process, it asks only the subscriber of the
//! thread that got there first. So a test with no subscriber, reaching a log line first while
//! another test's capture is the one subscriber alive, switched that line off for good, and the
//! capturing test missed it, under `cargo test`, the doctests and `make coverage`, where tests share
//! a process. The captures share one subscriber, made once, and keep a second alive beside it, so
//! the process never has just one, and a callsite's first reach asks the capture subscriber too.

use std::cell::RefCell;
use std::io;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use tracing::Dispatch;
use tracing::dispatcher::DefaultGuard;
use tracing::subscriber::Interest;
use tracing_subscriber::Layer;
use tracing_subscriber::filter::dynamic_filter_fn;
use tracing_subscriber::layer::SubscriberExt;

type Buffer = Arc<Mutex<Vec<u8>>>;

thread_local! {
    /// The captures open on this thread.
    static THIS_THREAD: RefCell<Vec<Buffer>> = const { RefCell::new(Vec::new()) };
}

/// The captures open on all threads.
static ALL_THREADS: Mutex<Vec<Buffer>> = Mutex::new(Vec::new());

/// Runs `f` and returns what it logged on this thread, as one string of formatted lines.
pub fn capture_logs<T>(f: impl FnOnce() -> T) -> (T, String) {
    let capture = LogCapture::this_thread();
    let value = f();
    (value, capture.text())
}

/// Keeps what's logged from when it's made until it drops.
///
/// It isn't `Send`: a capture of one thread's events is dropped on that thread, and captures open
/// on one thread drop in the reverse of the order they were made, as `tracing`'s own guards do. A
/// test on a tokio runtime with worker threads catches their events only with
/// [`LogCapture::all_threads`].
#[must_use = "a capture keeps what's logged only until it drops"]
pub struct LogCapture {
    buffer: Buffer,
    /// The capture's own subscriber on this thread; none for a capture of all threads.
    scoped: Option<DefaultGuard>,
    _not_send: PhantomData<*const ()>,
}

impl LogCapture {
    /// Keeps what this thread logs.
    pub fn this_thread() -> Self {
        let buffer = Buffer::default();
        THIS_THREAD.with(|open| open.borrow_mut().push(buffer.clone()));
        LogCapture {
            buffer,
            scoped: Some(tracing::dispatcher::set_default(subscriber())),
            _not_send: PhantomData,
        }
    }

    /// Keeps what every thread logs, other tests' running in the same process included.
    ///
    /// # Panics
    ///
    /// When the process has another global subscriber, set before the first capture of all threads.
    pub fn all_threads() -> Self {
        static GLOBAL: OnceLock<bool> = OnceLock::new();
        let global = GLOBAL
            .get_or_init(|| tracing::dispatcher::set_global_default(subscriber().clone()).is_ok());
        assert!(
            *global,
            "another global subscriber is set in this test process, so a capture can't hear every thread"
        );
        let buffer = Buffer::default();
        all_threads().push(buffer.clone());
        LogCapture {
            buffer,
            scoped: None,
            _not_send: PhantomData,
        }
    }

    /// What has been logged so far, one formatted line per event.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&lock(&self.buffer)).into_owned()
    }

    /// Forgets what has been logged so far.
    pub fn clear(&self) {
        lock(&self.buffer).clear();
    }
}

impl Drop for LogCapture {
    fn drop(&mut self) {
        let mine = |open: &Buffer| !Arc::ptr_eq(open, &self.buffer);
        if self.scoped.is_none() {
            all_threads().retain(mine);
        } else if let Err(gone) = THIS_THREAD.try_with(|open| open.borrow_mut().retain(mine)) {
            // a thread being torn down has already dropped its list, and this capture with it
            eprintln!("a log capture outlived its thread's list: {gone}");
        }
    }
}

/// The capture subscriber, which formats each event a capture is open for, at every level, without
/// colour.
fn subscriber() -> &'static Dispatch {
    // the second is never set anywhere: it is alive so that the process never has just one
    static SUBSCRIBERS: OnceLock<[Dispatch; 2]> = OnceLock::new();
    let make = || {
        let layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(|| Writer)
            // decided per event, never cached per callsite: `filter_fn` would cache the first
            // thread's answer for every thread
            .with_filter(
                dynamic_filter_fn(|_, _| capturing())
                    .with_callsite_filter(|_| Interest::sometimes()),
            );
        Dispatch::new(tracing_subscriber::registry().with(layer))
    };
    &SUBSCRIBERS.get_or_init(|| [make(), make()])[0]
}

/// Whether an event on this thread has a capture to go to.
fn capturing() -> bool {
    let here = THIS_THREAD
        .try_with(|open| !open.borrow().is_empty())
        .unwrap_or(false);
    here || !all_threads().is_empty()
}

fn all_threads() -> MutexGuard<'static, Vec<Buffer>> {
    // a test that panicked holding the list left it whole: each change is one push or retain
    ALL_THREADS.lock().unwrap_or_else(PoisonError::into_inner)
}

fn lock(buffer: &Buffer) -> MutexGuard<'_, Vec<u8>> {
    // a test that panicked while an event was written leaves at worst a part of that line
    buffer.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Writes each formatted event to the captures open on its thread and on all threads.
struct Writer;

impl io::Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let append = |buffer: &Buffer| lock(buffer).extend_from_slice(bytes);
        // a thread being torn down has no captures of its own left to write to
        if let Err(gone) = THIS_THREAD.try_with(|open| open.borrow().iter().for_each(append)) {
            eprintln!("a log line on a thread being torn down: {gone}");
        }
        all_threads().iter().for_each(append);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A capture keeps its own thread's events at every level, from when it's made until it drops,
    /// and not another thread's.
    #[test]
    fn a_capture_keeps_its_threads_events_while_it_is_open() {
        tracing::info!("before any capture");
        let (value, logs) = capture_logs(|| {
            tracing::warn!(path = "/rulesets/aa", "a warning");
            tracing::trace!("a trace line");
            std::thread::spawn(|| tracing::error!("another thread's error"))
                .join()
                .expect("the thread ends");
            7
        });
        assert_eq!(value, 7);
        let lines: Vec<&str> = logs.lines().collect();
        assert_eq!(lines.len(), 2, "{logs}");
        assert!(lines[0].contains("WARN"), "{logs}");
        assert!(
            lines[0].contains("a warning path=\"/rulesets/aa\""),
            "{logs}"
        );
        assert!(lines[1].contains("TRACE"), "{logs}");
        assert!(!logs.contains('\u{1b}'), "no colour: {logs}");

        tracing::info!("after it dropped");
        let (_, logs) = capture_logs(|| ());
        assert_eq!(logs, "");
    }

    /// Captures on one thread nest, each with what was logged while it was open, and one cleared
    /// starts again.
    #[test]
    fn nested_captures_each_keep_what_was_logged_while_they_were_open() {
        let outer = LogCapture::this_thread();
        tracing::info!("first");
        let inner = LogCapture::this_thread();
        tracing::info!("second");
        assert!(inner.text().contains("second"), "{}", inner.text());
        assert!(!inner.text().contains("first"), "{}", inner.text());
        drop(inner);
        tracing::info!("third");
        let text = outer.text();
        assert_eq!(text.lines().count(), 3, "{text}");
        outer.clear();
        assert_eq!(outer.text(), "");
    }

    /// A log line another thread reaches first, with no subscriber, while this thread's capture is
    /// open, is still captured here: `tracing` decides once per callsite, on its first reach, and
    /// with one subscriber alive it asks only the thread that got there.
    #[test]
    fn a_line_another_thread_reaches_first_is_still_captured() {
        let reach = || tracing::warn!("reached");
        let capture = LogCapture::this_thread();
        std::thread::spawn(reach).join().expect("the thread ends");
        reach();
        assert!(capture.text().contains("reached"), "{}", capture.text());
    }

    /// A capture keeps its thread's events whatever subscriber the thread had before it.
    #[test]
    fn a_capture_takes_its_threads_events_from_a_subscriber_set_before_it() {
        let _swallowing =
            tracing::subscriber::set_default(tracing::subscriber::NoSubscriber::new());
        let (_, logs) = capture_logs(|| tracing::warn!("heard"));
        assert!(logs.contains("heard"), "{logs}");
    }

    /// A capture of all threads keeps an event logged on a thread with no capture of its own.
    #[test]
    fn a_capture_of_all_threads_keeps_another_threads_events() {
        let all = LogCapture::all_threads();
        std::thread::spawn(|| tracing::error!("another thread's error"))
            .join()
            .expect("the thread ends");
        assert!(
            all.text().contains("another thread's error"),
            "{}",
            all.text()
        );
    }
}
