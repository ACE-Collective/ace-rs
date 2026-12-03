//! What the equivalence tests record of each step, to compare with what an earlier commit wrote
//! (`tests/enqueue_batch.rs`, `tests/end_rows.rs`): the notifications on their channels, and rows
//! with their roots named by the order they were seen and their times by the step whose
//! transaction's `now()` they are.

use std::time::Duration;

use ace_core::db::{Db, Tx};
use ace_core::queue::{Task, Worker};
use serde_json::{Value, json};
use sqlx::postgres::PgListener;
use uuid::Uuid;

pub struct Recording {
    db: Db,
    listener: PgListener,
    /// The first channel, which marks where a step's notifications end.
    mark_channel: String,
    roots: Vec<Uuid>,
    steps: Vec<(String, String)>,
    pub text: String,
}

impl Recording {
    pub async fn new(db: &Db, channels: &[&str]) -> Recording {
        let mut listener = PgListener::connect_with(db.pool())
            .await
            .expect("connects a listener");
        listener
            .listen_all(channels.iter().copied())
            .await
            .expect("listens");
        Recording {
            db: db.clone(),
            listener,
            mark_channel: channels[0].to_owned(),
            roots: Vec::new(),
            steps: Vec::new(),
            text: String::new(),
        }
    }

    /// Records that a step began in `tx`, whose `now()` its rows' times are matched with.
    pub async fn begin(&mut self, tx: &mut Tx<'_>, name: &str) {
        let now: Value = sqlx::query_scalar("SELECT to_jsonb(now())")
            .fetch_one(tx.conn())
            .await
            .expect("reads now");
        self.steps
            .push((name.to_owned(), now.as_str().expect("a time").to_owned()));
    }

    /// The notifications sent since the last step's, as (channel, payload), once their
    /// transactions have committed.
    pub async fn notified(&mut self, name: &str) -> Vec<(String, String)> {
        // a notification of our own marks where the step ends: Postgres delivers them in order
        let mark = format!("--- {name}");
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(&self.mark_channel)
            .bind(&mark)
            .execute(self.db.pool())
            .await
            .expect("notifies");
        let mut notified = Vec::new();
        loop {
            // hang guard: the mark was sent above, so it arrives unless notifications are lost
            let notification = tokio::time::timeout(Duration::from_secs(30), self.listener.recv())
                .await
                .expect("the mark arrives")
                .expect("receives");
            if notification.payload() == mark {
                return notified;
            }
            notified.push((
                notification.channel().to_owned(),
                notification.payload().to_owned(),
            ));
        }
    }

    /// The root's name by the order roots were seen.
    pub fn root_name(&mut self, root: Uuid) -> String {
        let n = match self.roots.iter().position(|r| *r == root) {
            Some(n) => n,
            None => {
                self.roots.push(root);
                self.roots.len() - 1
            }
        };
        format!("root {n}")
    }

    /// `text` with each root's uuid in it named.
    pub fn named_roots(&mut self, text: &str) -> String {
        let mut out = text.to_owned();
        for word in text.split(['/', ' ']) {
            if let Ok(root) = word.parse::<Uuid>() {
                let name = self.root_name(root);
                out = out.replace(word, &name);
            }
        }
        out
    }

    /// A row with its root named, and each of its `times` named by the step whose transaction's
    /// `now()` it is, or `set` when it is another time.
    pub fn normal(&mut self, row: Value, times: &[&str]) -> String {
        let Value::Object(fields) = row else {
            panic!("a row is an object");
        };
        let mut out = serde_json::Map::new();
        for (key, value) in fields {
            let value = match &value {
                Value::String(root) if key == "root_id" => {
                    json!(self.root_name(root.parse().expect("a uuid")))
                }
                Value::String(time) if times.contains(&key.as_str()) => {
                    match self.steps.iter().find(|(_, now)| now == time) {
                        Some((step, _)) => json!(format!("now of {step}")),
                        None => json!("set"),
                    }
                }
                _ => value,
            };
            out.insert(key, value);
        }
        serde_json::to_string(&out).expect("serializes")
    }

    /// Compares what was recorded with `tests/<dir>/<name>.txt`, or writes it there when `write`
    /// is set in the environment. `from` names the commit the fixtures are of.
    pub fn check(&self, dir: &str, name: &str, write: &str, from: &str) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join(dir)
            .join(format!("{name}.txt"));
        if std::env::var_os(write).is_some() {
            std::fs::create_dir_all(path.parent().expect("a directory"))
                .expect("makes the directory");
            std::fs::write(&path, &self.text).expect("writes");
            return;
        }
        let expected =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let first = expected
            .lines()
            .zip(self.text.lines())
            .enumerate()
            .find(|(_, (e, a))| e != a);
        if let Some((line, (expected, actual))) = first {
            panic!(
                "{name}: what was recorded differs from what {from} recorded, first at line {}:\n\
                 expected {expected}\nactual   {actual}",
                line + 1
            );
        }
        assert_eq!(
            expected.lines().count(),
            self.text.lines().count(),
            "{name}: as many lines as {from}'s"
        );
    }
}

/// Claims the queued task of `worker`'s module on the observable `value` in `root`, giving back the
/// others it claims first.
pub async fn claim_on(db: &Db, worker: &Worker, root: Uuid, value: &str) -> Task {
    let id: i64 = sqlx::query_scalar(
        "SELECT t.id FROM queue.tasks t
         JOIN analysis.observables o ON o.root_id = t.root_id AND o.id = t.observable_id
         WHERE t.root_id = $1 AND o.value = $2 AND t.module = ANY($3) AND t.state = 'queued'",
    )
    .bind(root)
    .bind(value)
    .bind(worker.modules())
    .fetch_one(db.pool())
    .await
    .expect("a task");
    let mut released = Vec::new();
    let task = loop {
        let task = worker.claim().await.expect("claims").expect("a task");
        if task.id.0 == id {
            break task;
        }
        released.push(task.id);
    };
    for other in released {
        worker.release(other).await.expect("releases");
    }
    task
}
