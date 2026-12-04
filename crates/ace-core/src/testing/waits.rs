//! The waits for a task that workers begin, as their `queue::WAITING` events say, for a test that
//! must act only once a worker waits: a task queued after a worker's wait began is one its claim
//! didn't find, however slowly the database answered (issues #43 and #50).
//!
//! ```text
//! let waits = Waits::new();
//! let claimed = tokio::spawn(waits.attach(async move { worker.next_task(&mut wakeups, fallback).await }));
//! waits.until(|wait| !wait.due, "the worker never waited").await;
//! // queue the task
//! ```
//!
//! The events come from the worker's task, which a test usually spawns and which may run on any of
//! the runtime's threads, so a capture of the test's thread (`ace_testkit::LogCapture`) wouldn't
//! hear them, and a global subscriber would clash with the one another test in the same process
//! installs. `Waits` is a subscriber of its own that a test attaches to the futures whose waits it
//! wants, and it keeps each event's fields, not its text.

use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tracing::field::{Field, Visit};
use tracing::instrument::{WithDispatch, WithSubscriber};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::Interest;
use tracing::{Dispatch, Event, Metadata};

use crate::queue::WAITING;

/// One wait, from its event's fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wait {
    /// The worker's name, `<pool>/<worker>` for a pool's lease request.
    pub worker: String,
    /// The worker's modules, as `Debug` writes the list: `["rdap_analyzer"]`.
    pub modules: String,
    /// How long it waits at most.
    pub wait: Duration,
    /// Whether the wait ends when a delayed task comes due, rather than at the fallback or the
    /// request's deadline.
    pub due: bool,
    /// For a pool's lease request, how many tasks it asked for.
    pub most: Option<u64>,
}

/// The waits begun by the futures it is attached to, in the order they began.
#[derive(Clone)]
pub struct Waits {
    seen: Arc<tokio::sync::watch::Sender<Vec<Wait>>>,
    dispatch: Dispatch,
}

impl std::fmt::Debug for Waits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Waits")
            .field("seen", &*self.seen.borrow())
            .finish_non_exhaustive()
    }
}

impl Default for Waits {
    fn default() -> Self {
        Self::new()
    }
}

impl Waits {
    pub fn new() -> Waits {
        // `tracing` decides, per callsite, whether any subscriber wants it when the callsite is
        // first reached; while only one subscriber exists in the process it asks only the reaching
        // thread's, which for a worker outside `attach` is none, and that answer would stand for
        // every later event. A second subscriber, alive for the whole process, makes it ask every
        // subscriber, this one included (`ace_testkit`'s `logs.rs` says more).
        static ANOTHER: OnceLock<Dispatch> = OnceLock::new();
        ANOTHER.get_or_init(|| Dispatch::new(tracing::subscriber::NoSubscriber::default()));
        let seen = Arc::new(tokio::sync::watch::Sender::new(Vec::new()));
        Waits {
            dispatch: Dispatch::new(Recorder(seen.clone())),
            seen,
        }
    }

    /// `future`, with the waits it begins kept here. Its other events go nowhere.
    pub fn attach<F: Future>(&self, future: F) -> WithDispatch<F> {
        future.with_subscriber(self.dispatch.clone())
    }

    /// The waits begun so far.
    pub fn seen(&self) -> Vec<Wait> {
        self.seen.borrow().clone()
    }

    /// The first wait, of those begun so far or later, that is `found`. Panics after a minute with
    /// `never`, the test's own words for a worker that never begins such a wait.
    pub async fn until(&self, found: impl Fn(&Wait) -> bool, never: &str) -> Wait {
        let mut seen = self.seen.subscribe();
        // hang guard: a worker begins its wait as soon as its claim and `next_due` have answered;
        // this only keeps one that never does from hanging the run
        let waits = tokio::time::timeout(
            Duration::from_secs(60),
            seen.wait_for(|waits| waits.iter().any(&found)),
        )
        .await
        .unwrap_or_else(|_| panic!("{never}: {:?}", self.seen()));
        let waits = waits.expect("the sender is this `Waits`'s own");
        waits
            .iter()
            .find(|wait| found(wait))
            .cloned()
            .expect("one was found")
    }
}

/// Keeps each `WAITING` event, and wants no other event or span.
struct Recorder(Arc<tokio::sync::watch::Sender<Vec<Wait>>>);

impl tracing::Subscriber for Recorder {
    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        if self.enabled(metadata) {
            Interest::always()
        } else {
            Interest::never()
        }
    }

    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.is_event() && metadata.target() == WAITING
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        // never called: no span is enabled
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        // an `Interest::always` from another subscriber can send any event here
        if !self.enabled(event.metadata()) {
            return;
        }
        let mut wait = Fields(Wait::default());
        event.record(&mut wait);
        self.0.send_modify(|waits| waits.push(wait.0));
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

struct Fields(Wait);

impl Visit for Fields {
    fn record_u64(&mut self, field: &Field, value: u64) {
        match field.name() {
            "wait_ms" => self.0.wait = Duration::from_millis(value),
            "most" => self.0.most = Some(value),
            _ => {}
        }
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        if field.name() == "due" {
            self.0.due = value;
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "worker" {
            value.clone_into(&mut self.0.worker);
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "modules" {
            self.0.modules = format!("{value:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wait that never comes fails the test with the test's own words, at the hang guard, which
    /// paused time reaches at once.
    #[tokio::test(start_paused = true)]
    #[should_panic(expected = "nobody waits")]
    async fn a_wait_that_never_comes_panics_with_the_tests_words() {
        Waits::new().until(|_| false, "nobody waits").await;
    }
}
