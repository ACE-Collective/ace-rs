//! Shared helpers for the `ace-site-example` integration tests.

pub(crate) use ace_core::testing::TestDb;
pub(crate) use serde_json::{Value, json};
pub(crate) use std::path::Path;
pub(crate) use std::process::{Child, Command, Stdio};
pub(crate) use std::time::{Duration, Instant};
pub(crate) use uuid::Uuid;

pub(crate) const POOL_TOKEN: &str = "ace-rs-site-test-lookups-token";

pub(crate) const BOUNDARY: &str = "ace-rs-site-test-boundary";

/// A process of the site's, killed when dropped, whose stderr goes to a file.
pub(crate) struct Process {
    pub(crate) child: Child,
    pub(crate) log: std::path::PathBuf,
}

impl Process {
    pub(crate) fn start(mut command: Command, log: &Path) -> Process {
        let file = std::fs::File::create(log).expect("a log file");
        let child = command
            .stdout(Stdio::null())
            .stderr(file)
            .spawn()
            .expect("the process starts");
        Process {
            child,
            log: log.to_owned(),
        }
    }

    /// Stops the process with SIGTERM, waits up to 30 seconds, and returns its log.
    pub(crate) fn stop(&mut self) -> String {
        let pid = i32::try_from(self.child.id()).unwrap_or_default();
        // SAFETY: kill takes integers only; the pid is this child's, not yet reaped
        unsafe { libc::kill(pid, libc::SIGTERM) };
        let started = Instant::now();
        while matches!(self.child.try_wait(), Ok(None))
            && started.elapsed() < Duration::from_secs(30)
        {
            std::thread::sleep(Duration::from_millis(50));
        }
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if let Err(e) = self.child.kill() {
            eprintln!("killing {}: {e}", self.log.display());
        }
        if let Err(e) = self.child.wait() {
            eprintln!("reaping {}: {e}", self.log.display());
        }
    }
}

/// The dev container's database URL with the test's database in place of its own.
pub(crate) fn database_url(name: &str) -> String {
    let url = std::env::var("ACE_RS_DATABASE_URL").expect("ACE_RS_DATABASE_URL");
    let (server, _) = url.rsplit_once('/').expect("a database in the URL");
    format!("{server}/{name}")
}

pub(crate) fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("a free port")
        .port()
}

/// Waits until `check` returns something, or fails the test after `within`.
pub(crate) async fn wait_for<T, F: std::future::Future<Output = Option<T>>>(
    what: &str,
    within: Duration,
    mut check: impl FnMut() -> F,
) -> T {
    let started = Instant::now();
    loop {
        if let Some(value) = check().await {
            return value;
        }
        assert!(started.elapsed() < within, "{what} within {within:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A hunt of the site's type that searches the ticket system (PLAN.md decision 40).
pub(crate) const TICKET_HUNT: &str = "\
rule:
  uuid: 00000000-0000-0000-0000-0000000e0001
  name: a high ticket on {{ host }}
  description: one alert a ticket
  type: example_tickets
  queue: soc
  enabled: true
  instance_types: [dev]
  frequency: '00:10:00'
  time_range: '00:10:00'
  full_coverage: false
  use_index_time: false
  alert_type: hunter - example - tickets
  alert_template: example/ticket.html
  query: priority:high
  query_suffix: 'state:open'
  observable_mapping:
    - field: host
      type: hostname
";
