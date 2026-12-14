//! Offline review packets. See docs/workspace-replay.md.

use super::*;
use ace_gui::workspace::{CLASSIC, REGISTERED};
use serde_json::json;
use uuid::Uuid;

fn dev_database(url: &str) -> bool {
    !url.contains(['?', '#'])
        && ace_core::DbConfig::parse(url, "replay").is_ok_and(|config| {
            let options = config.connect_options();
            options.get_host() == "postgres"
                && options.get_port() == 5432
                && options.get_socket().is_none()
                && options.get_database() == Some("ace_rs")
        })
}

#[test]
fn replay_refuses_external_database_destinations() {
    assert!(dev_database("postgres://dev:secret@postgres:5432/ace_rs"));
    for url in [
        "postgres://dev@db.example.org:5432/ace_rs",
        "postgres://dev@postgres:5432/ace_rs?host=db.example.org",
        "postgres://postgres:5432@db.example.org/ace_rs",
        "postgres://dev@postgres:5555/ace_rs",
    ] {
        assert!(!dev_database(url));
    }
}

#[test]
fn replay_scores_the_offline_exercise() {
    assert!(
        std::process::Command::new("timeout")
            .args(["30", "python3", "-B", "-m", "unittest", "test_replay"])
            .current_dir("tests")
            .status()
            .unwrap()
            .success()
    );
}

async fn review_cases(stack: &Stack, index: usize) -> (serde_json::Value, serde_json::Value) {
    let mut cards = serde_json::Map::new();
    let mut targets = serde_json::Map::new();
    let mut cases = [
        "repeat",
        "changed",
        "incomplete",
        "threat",
        "bulk/repeat",
        "bulk/threat",
    ];
    let shift = index % cases.len();
    cases.rotate_left(shift);
    let mut day = 2;
    for case in cases {
        let card = Uuid::new_v4().to_string();
        let mut ids = vec![];
        let evidence: &[&str] = match case {
            "bulk/repeat" => &["repeat", "repeat"],
            "bulk/threat" => &["repeat", "threat"],
            _ => &[case],
        };
        for &kind in evidence {
            let dst = if kind == "changed" {
                "other.example.org"
            } else {
                "store.example.org"
            };
            let alert = upload(stack, day, dst, 13).await;
            let label = if kind == "threat" {
                "Destination on block list"
            } else {
                "Scheduled transfer"
            };
            let observable = upload_lookup(stack, alert, dst, kind == "incomplete").await;
            sqlx::query(
                "INSERT INTO analysis.detections(root_id,observable_id,description)
                    VALUES ($1,$2,$3)",
            )
            .bind(alert)
            .bind(observable)
            .bind(label)
            .execute(stack.test_db.db().pool())
            .await
            .unwrap();
            ids.push(alert);
            day += 1;
        }
        cards.insert(card.clone(), json!(case));
        targets.insert(card, json!(ids));
    }
    (json!(cards), json!(targets))
}

#[tokio::test]
#[ignore = "requires pinned Chromium on the dev container's loopback, see docs/workspace-replay.md"]
async fn capture_review_packets() {
    assert!(
        dev_database(&std::env::var("ACE_RS_DATABASE_URL").unwrap()),
        "use the Compose dev database"
    );
    let names = std::env::var("ACE_RS_REPLAY_LAYOUTS")
        .unwrap_or_else(|_| "classic,workbench,recognition".into());
    let mut seen = BTreeSet::new();
    let mut key = serde_json::Map::new();
    let directory = format!("../../local/replay-{}", Uuid::new_v4());
    std::fs::create_dir_all("../../local").unwrap();
    std::fs::create_dir(&directory).unwrap();
    std::fs::create_dir(format!("{directory}/cards")).unwrap();

    for (index, name) in names.split(',').enumerate() {
        assert!(seen.insert(name), "repeated workspace {name}");
        let layout = std::iter::once(&CLASSIC)
            .chain(REGISTERED)
            .find(|w| w.id == name)
            .expect("unknown workspace");
        let stack = stack_from(|service| {
            Gui::new(service.with_actions(Default::default()), Transport::Plain)
                .with_workspace(stable("classic", REGISTERED))
        })
        .await;
        let reader = user(&stack, "alice").await;
        grant_alert_read(&stack, &reader).await;
        let owner = user(&stack, "bob").await;
        grant_alert_read(&stack, &owner).await;
        grant_to(&stack, &owner, "alert", "write").await;
        let prior = upload(&stack, 1, "store.example.org", 13).await;
        stack
            .service
            .disposition(
                &owner,
                prior,
                "FALSE_POSITIVE",
                None,
                Some("Scheduled upload to approved storage"),
            )
            .await
            .unwrap();
        let (cards, targets) = review_cases(&stack, index).await;
        index_uploads(&stack).await;
        let before = sqlx_count(&stack.test_db, "SELECT max(id) FROM service.audit").await;
        let status = browser_check(
            &stack,
            "tests/capture_replay.py",
            &[
                name,
                layout.queue().0.id,
                &directory,
                &cards.to_string(),
                &targets.to_string(),
            ],
        )
        .await
        .unwrap()
        .unwrap();
        assert!(status.success(), "{name} capture");
        let actions: Vec<String> =
            sqlx::query_scalar("SELECT action FROM service.audit WHERE id > $1 ORDER BY id")
                .bind(before)
                .fetch_all(stack.test_db.db().pool())
                .await
                .unwrap();
        assert_eq!(actions, ["login", "seed_saved_filters"]);
        assert_eq!(
            sqlx_count(
                &stack.test_db,
                "SELECT count(*) FROM workspace_metrics.events"
            )
            .await,
            0
        );
        assert_eq!(
            sqlx_count(&stack.test_db, "SELECT count(*) FROM queue.actions").await,
            0
        );
        key.insert(format!("{name} v{}", layout.version), cards);
    }
    std::fs::write(
        format!("{directory}/key.json"),
        serde_json::to_vec_pretty(&key).unwrap(),
    )
    .unwrap();
    eprintln!(
        "Review packet in {}",
        directory.trim_start_matches("../../")
    );
}
