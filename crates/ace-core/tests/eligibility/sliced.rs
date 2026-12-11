//! Issue #22: a landing's `pre` rules read the part of the tree their conditions can reach from
//! what the landing touched, not the root's whole tree, and match as they did on the whole tree.

use super::common::*;

/// Pre rules that reach every scope a part of the tree serves, and a `global` one that the
/// landing below doesn't reach (it takes a url). None of them matches that landing, so the
/// landing writes the same with and without them and only their reads differ.
const REACHING: &str = r#"
hooks:
  observable_modifier:
    rules:
      - {name: no tree, uuid: s1, phase: pre, conditions: {observable_types: [fqdn], value_pattern: '^never\.'}}
      - name: ancestors
        uuid: s2
        phase: pre
        conditions:
          observable_types: [fqdn]
          tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: ancestors, produces_observable: {type: url}}]
      - name: parent
        uuid: s3
        phase: pre
        conditions:
          observable_types: [fqdn]
          tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: parent, details_match: {matches: '^never'}}]
      - name: siblings
        uuid: s4
        phase: pre
        conditions:
          observable_types: [fqdn]
          tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: siblings, match_count: 2}]
      - {name: self, uuid: s5, phase: pre, conditions: {tree_conditions: [{analysis_type: rdap_analyzer, scope: self}]}}
      - name: descendants
        uuid: s6
        phase: pre
        conditions:
          observable_types: [fqdn]
          tree_conditions: [{scope: descendants, observable_match: {value: '^never'}}]
      - name: global
        uuid: s7
        phase: pre
        conditions:
          observable_types: [url]
          tree_conditions: [{scope: global, observable_match: {type: '^fqdn$'}}]
"#;

/// Makes the root larger away from what the landing touches: a result on its file that added
/// `n` fqdns, each with a result of its own and a task that ended with none, and `n` files that
/// nothing added, each with two paths. Counted as a landing counts what it adds. The files are
/// outside the walks down from the root's file, so the parts the tests below read don't hold
/// them; they are there for what a part reads of the touched observables' files, by observable.
async fn grow(db: &ace_core::db::Db, root: uuid::Uuid, file: ace_core::tree::ObservableId, n: i64) {
    sqlx::query(
        "WITH parent AS (
                 INSERT INTO analysis.results (root_id, observable_id, module, analysis_type,
                                               schema_version, details)
                 VALUES ($1, $2, 'filler', 'filler', 1, '{}') RETURNING id),
             added AS (
                 INSERT INTO analysis.observables (root_id, type, value)
                 SELECT $1, 'fqdn', 'filler' || g || '.example.com' FROM generate_series(1, $3) g
                 RETURNING id),
             own AS (
                 INSERT INTO analysis.results (root_id, observable_id, module, analysis_type,
                                               schema_version, details)
                 SELECT $1, id, 'filler', 'filler', 1, '{}' FROM added RETURNING id),
             nothing AS (
                 INSERT INTO queue.tasks (root_id, observable_id, module, state)
                 SELECT $1, id, 'found_nothing', 'done' FROM added),
             additions AS (
                 INSERT INTO analysis.result_additions (root_id, result_id, observable_id)
                 SELECT $1, parent.id, added.id FROM parent, added),
             files AS (
                 INSERT INTO analysis.observables (root_id, type, value)
                 SELECT $1, 'file', encode(sha256(('filler' || g)::bytea), 'hex')
                 FROM generate_series(1, $3) g
                 RETURNING id),
             paths AS (
                 INSERT INTO analysis.files (root_id, observable_id, path, depth, analyzed)
                 SELECT $1, id, 'filler/' || id || '/' || p, 1, p = 0
                 FROM files, generate_series(0, 1) p)
             UPDATE analysis.roots
             SET observables_added = observables_added + 2 * $3,
                 results_added = results_added + $3 + 1
             WHERE id = $1",
    )
    .bind(root)
    .bind(file)
    .bind(n)
    .execute(db.pool())
    .await
    .expect("grows the root");
}

/// What a YARA result's landing read, and what it logged.
struct Landing {
    /// Each table's rows read in the landing's transaction, before it commits
    /// (`pg_stat_xact_user_tables`): what a sequential scan read and what an index scan fetched.
    reads: i64,
    logs: String,
}

/// The rows a YARA result's landing reads, on a root grown by `filler`, with the observable
/// modifier's rules `yaml`. Each table's rows read in the landing's transaction, before it
/// commits (`pg_stat_xact_user_tables`), on a connection of its own: what a sequential scan read
/// and what an index scan fetched. The tables are analyzed first, and sequential and index-only scans are off in that
/// transaction, so the count is the rows the statements need, not what the planner chose for a
/// test's small tables.
async fn landing_reads(yaml: &str, filler: i64) -> i64 {
    landing(yaml, filler, None, false).await.reads
}

/// `landing_reads`, with `before` run on the root (`$1`) just before the landing, and what it
/// logged. With `again`, the result's `files` hold the root's file again, which the landing
/// touches a second time.
async fn landing(yaml: &str, filler: i64, before: Option<&'static str>, again: bool) -> Landing {
    let logs = ace_testkit::LogCapture::this_thread();
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = hooked(yaml);
    let (root, ids) = root_with(db, "hooks_test", &[(ObservableKind::File, EMAIL_SHA256)]).await;
    let mut tx = db.begin().await.expect("begins");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");
    grow(db, root, ids[0], filler).await;
    // statistics, as a running database has, so the plans are those it would choose
    sqlx::query("ANALYZE")
        .execute(db.pool())
        .await
        .expect("analyzes");

    let scanner = worker(
        &test_db,
        "yara",
        &["yara_scanner_v3_4"],
        Duration::from_secs(60),
    )
    .await;
    let task = scanner.claim().await.expect("claims").expect("a task");
    if let Some(before) = before {
        sqlx::query(before)
            .bind(root)
            .execute(db.pool())
            .await
            .expect("prepares the root");
    }
    // a connection that has done nothing else: a backend's counts include its earlier
    // transactions' until it reports them, which it does when it chooses
    let fresh = ace_core::db::Db::connect(test_db.config())
        .await
        .expect("connects");
    let mut tx = fresh.begin().await.expect("begins");
    // the landing's own records, not the start's
    logs.clear();
    for setting in [
        "SET LOCAL enable_seqscan = off",
        "SET LOCAL enable_indexonlyscan = off",
    ] {
        sqlx::query(setting).execute(tx.conn()).await.expect("sets");
    }
    let files: Vec<serde_json::Value> = if again {
        vec![json!({"path": "again.eml", "sha256": EMAIL_SHA256, "size": 1})]
    } else {
        Vec::new()
    };
    orchestrator
        .land_result(
            &mut tx,
            &scanner,
            &task,
            &result(json!({
                "analysis_type": "yara_scan_results",
                "schema_version": 1,
                "details": {"matches": ["evil_macro"]},
                "observables": [
                    {"type": "fqdn", "value": "evil.example.com"},
                    {"type": "fqdn", "value": "fine.example.com"},
                ],
                "files": files,
            })),
        )
        .await
        .expect("lands");
    let reads = sqlx::query_scalar(
        "SELECT COALESCE(sum(COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0)), 0)::bigint
             FROM pg_stat_xact_user_tables",
    )
    .fetch_one(tx.conn())
    .await
    .expect("reads the counts");
    Landing {
        reads,
        logs: logs.text(),
    }
}

/// What the pre rules read at a landing is the same on a root with a thousand more observables,
/// results, additions and tasks elsewhere, where reading the whole tree read each of them (about
/// 3,000 rows more on the code before issue #22).
#[tokio::test]
async fn a_landings_pre_rules_read_the_same_rows_however_large_the_root() {
    const NONE: &str = "{}";
    const FILLER: i64 = 1000;
    // the plans of a few lookups differ between the test's small root and the larger one by a
    // row or two each, with and without the rules alike; a read per row of the filler is 1,000s
    const PLANS: i64 = 10;
    let mut by_size = Vec::new();
    for filler in [0, FILLER] {
        let with = landing_reads(REACHING, filler).await;
        let without = landing_reads(NONE, filler).await;
        by_size.push(with - without);
    }
    assert!(by_size[0] > 0, "the pre rules read something: {by_size:?}");
    assert!(
        by_size[1] <= by_size[0] + PLANS,
        "rows the pre rules read at a landing, on the root alone and with {FILLER} more \
             observables: {by_size:?}"
    );
}

/// Where the part can't answer as the whole tree would, the whole tree is read, as before: a root
/// whose counts are unknown (made before migration 0097) or past the caps the whole tree is read
/// to, and a rule that reaches a `global` condition.
#[tokio::test]
async fn the_whole_tree_is_read_where_a_part_can_t_answer() {
    const FILLER: i64 = 1000;
    let part = landing_reads(REACHING, FILLER).await - landing_reads("{}", FILLER).await;
    for before in [
        "UPDATE analysis.roots SET observables_added = NULL WHERE id = $1",
        "UPDATE analysis.roots SET results_added = NULL WHERE id = $1",
        "UPDATE analysis.roots SET observables_added = 20001 WHERE id = $1",
        "UPDATE analysis.roots SET results_added = 20001 WHERE id = $1",
    ] {
        let read = landing(REACHING, FILLER, Some(before), false).await.reads
            - landing("{}", FILLER, Some(before), false).await.reads;
        assert!(
            read > part + FILLER,
            "{before}: {read} rows, {part} over a part"
        );
    }
    // the same rules with one more that takes an fqdn and reads every result
    let global = format!(
        "{REACHING}      - {{name: any file, uuid: s8, phase: pre, conditions: {{observable_types: [fqdn], \
             tree_conditions: [{{scope: global, observable_match: {{type: '^file$'}}, negate: true}}]}}}}\n"
    );
    let global: &'static str = Box::leak(global.into_boxed_str());
    let read = landing_reads(global, FILLER).await - landing_reads("{}", FILLER).await;
    assert!(
        read > part + FILLER,
        "a global condition: {read} rows, {part} over a part"
    );
}

/// Pre rules that match through every scope a part serves, and an action of each kind that reads
/// the tree: an ignore scoped to the parent, a reset of a module that ended with no result, and
/// the `signature_id` a match adds, which the next round evaluates.
const MATCHING: &str = r#"
hooks:
  observable_modifier:
    rules:
      - name: under an evil match
        uuid: m1
        phase: pre
        conditions:
          observable_types: [fqdn]
          value_pattern: '^evil\.'
          tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: parent, details_match: {matches: '^evil_'}}]
        actions: {add_tags: [p_parent], add_detection_points: [under an evil match]}
      - name: beside what made evil
        uuid: m2
        phase: pre
        conditions:
          observable_types: [fqdn]
          value_pattern: '^other\.'
          tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: ancestors, produces_observable: {type: fqdn, value: '^evil\.'}}]
        actions: {add_tags: [p_ancestor]}
      - name: one yara beside
        uuid: m3
        phase: pre
        conditions:
          observable_types: [fqdn]
          tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: siblings, match_count: 1}]
        actions: {add_directives: [p_sibling]}
      - name: scanned
        uuid: m4
        phase: pre
        conditions: {observable_types: [file], tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: self}]}
        actions: {add_tags: [p_self]}
      - name: evil below
        uuid: m5
        phase: pre
        conditions: {observable_types: [file], tree_conditions: [{scope: descendants, observable_match: {value: '^evil\.'}}]}
        actions: {add_tags: [p_below]}
      - name: not under yara
        uuid: m6
        phase: pre
        conditions:
          observable_types: [fqdn]
          value_pattern: '^ignored\.'
          tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: parent}]
        actions: {ignore: true}
      - name: rdap again
        uuid: m7
        phase: pre
        conditions: {observable_types: [fqdn], has_tags: [again]}
        actions: {reset_analysis: [rdap_analyzer]}
      - name: no rdap for evil
        uuid: m8
        phase: pre
        conditions: {observable_types: [fqdn], value_pattern: '^evil\.'}
        actions: {exclude_analysis: [rdap_analyzer]}
      - name: nothing has this
        uuid: m9
        phase: pre
        conditions: {observable_types: [fqdn], tree_conditions: [{analysis_type: nothing_has_this, negate: true}]}
        actions: {add_tags: [p_negated]}
      - name: a rule's signature
        uuid: m10
        phase: pre
        conditions: {observable_types: [signature_id], tree_conditions: [{analysis_type: observable_modifier, scope: parent}]}
        actions: {add_tags: [p_signature]}
      - name: the submitter's tag
        uuid: m12
        phase: pre
        conditions:
          observable_types: [fqdn]
          value_pattern: '^evil\.'
          alert_tags: [submitted_tag]
          tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: parent}]
        actions: {add_tags: [p_alert_tag]}
      - name: the core's tag
        uuid: m13
        phase: pre
        conditions: {observable_types: [fqdn], value_pattern: '^evil\.', alert_tags: [core_tag, submitted_tag]}
        actions: {add_tags: [p_core_tag]}
      - name: alert type and queue
        uuid: m14
        phase: pre
        conditions:
          observable_types: [fqdn]
          value_pattern: '^other\.'
          alert_type: test_alert
          queue: test_queue
          tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: parent}]
        actions: {add_tags: [p_alert_type]}
      - name: another queue
        uuid: m15
        phase: pre
        conditions: {observable_types: [file], queue: other_queue, tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: self}]}
        actions: {add_tags: [p_other_queue]}
      - name: a file's name
        uuid: m16
        phase: pre
        conditions: {observable_types: [file], file_name_pattern: 'copy\.eml$', tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: self}]}
        actions: {add_tags: [p_file_name]}
      - name: another file name
        uuid: m17
        phase: pre
        conditions: {observable_types: [file], file_name_pattern: '\.zip$', tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: self}]}
        actions: {add_tags: [p_other_name]}
      - name: a file's YARA meta
        uuid: m18
        phase: pre
        conditions: {observable_types: [file], has_yara_meta_tags: [test_meta, other_meta], tree_conditions: [{scope: descendants, observable_match: {value: '^other\.'}}]}
        actions: {add_tags: [p_yara_meta]}
      - name: what the parent added
        uuid: m19
        phase: pre
        conditions:
          observable_types: [fqdn]
          value_pattern: '^other\.'
          tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: parent, produces_observable: {type: fqdn, value: '^evil\.'}}]
        actions: {add_tags: [p_parent_added]}
      - name: what a sibling added
        uuid: m20
        phase: pre
        conditions:
          observable_types: [fqdn]
          value_pattern: '^evil\.'
          tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: siblings, produces_observable: {type: fqdn, value: '^other\.'}}]
        actions: {add_tags: [p_sibling_added]}
      - name: what it added
        uuid: m21
        phase: pre
        conditions: {observable_types: [file], tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: self, produces_observable: {type: fqdn, value: '^fine\.'}}]}
        actions: {add_tags: [p_self_added]}
"#;

const READ_PART: &str = "the pre rules read part of the tree";
const READ_TOUCHED: &str = "the pre rules read what the landing touched";
const READ_WHOLE: &str = "the pre rules read the whole tree";
const READ_AGAIN: &str = "the pre rules are evaluated again over the whole tree";

/// What `landed` left.
struct Landed {
    form: serde_json::Value,
    tasks: Vec<(String, String, String)>,
    logs: String,
}

impl Landed {
    /// Whether the pre rules read a part of the tree.
    fn read_part(&self) -> bool {
        self.logs.contains(READ_PART) || self.logs.contains(READ_TOUCHED)
    }
}

/// What a submission's start and a YARA result's landing leave with the rules `yaml`: the root's
/// normal form, its tasks and what was logged. The root has an alert type, a queue, a
/// submitter's tag and the core's tags, and its file two paths with YARA meta tags, so the rules
/// read what the head and a file's rows give. Without `counted` the root's counts are unknown,
/// so the hooks read the whole tree at each landing, as before issue #22; with them, the counts
/// are the root's rows once it has landed, what the landing and the hooks added counted.
async fn landed(yaml: &str, counted: bool) -> Landed {
    let logs = ace_testkit::LogCapture::this_thread();
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let orchestrator = hooked(yaml);
    let (root, ids) = root_with(
        db,
        "hooks_test",
        &[
            (ObservableKind::File, EMAIL_SHA256),
            (ObservableKind::Fqdn, "fine.example.com"),
        ],
    )
    .await;
    sqlx::query(
        r#"UPDATE analysis.roots
               SET origin = '{"alert_type": "test_alert", "queue": "test_queue",
                              "tags": ["submitted_tag"]}',
                   tags = ARRAY['core_tag', 'submitted_tag']
               WHERE id = $1"#,
    )
    .bind(root)
    .execute(db.pool())
    .await
    .expect("gives the root a head");
    let mut tx = db.begin().await.expect("begins");
    for (path, meta) in [
        ("message.eml", vec!["test_meta".to_owned()]),
        (
            "attached/copy.eml",
            vec!["other_meta".to_owned(), "test_meta".to_owned()],
        ),
    ] {
        ace_core::tree::add_file(&mut tx, root, ids[0], path, &meta)
            .await
            .expect("gives the file a path");
    }
    tx.commit().await.expect("commits");
    if !counted {
        sqlx::query(
            "UPDATE analysis.roots SET observables_added = NULL, results_added = NULL
                 WHERE id = $1",
        )
        .bind(root)
        .execute(db.pool())
        .await
        .expect("forgets the counts");
    }
    let mut tx = db.begin().await.expect("begins");
    orchestrator.start(&mut tx, root).await.expect("starts");
    tx.commit().await.expect("commits");
    // RDAP ended on the fqdn with no result, before the YARA result adds it again
    sqlx::query(
        "INSERT INTO queue.tasks (root_id, observable_id, module, state)
             VALUES ($1, $2, 'rdap_analyzer', 'done')
             ON CONFLICT (root_id, observable_id, module) DO UPDATE SET state = 'done'",
    )
    .bind(root)
    .bind(ids[1])
    .execute(db.pool())
    .await
    .expect("ends RDAP");

    let scanner = worker(
        &test_db,
        "yara",
        &["yara_scanner_v3_4"],
        Duration::from_secs(60),
    )
    .await;
    let task = scanner.claim().await.expect("claims").expect("a task");
    let mut tx = db.begin().await.expect("begins");
    orchestrator
        .land_result(
            &mut tx,
            &scanner,
            &task,
            &result(json!({
                "analysis_type": "yara_scan_results",
                "schema_version": 1,
                "details": {"matches": ["evil_macro"]},
                "observables": [
                    {"type": "fqdn", "value": "evil.example.com"},
                    {"type": "fqdn", "value": "other.example.com"},
                    {"type": "fqdn", "value": "ignored.example.com"},
                    {"type": "fqdn", "value": "fine.example.com", "tags": ["again"]},
                ],
            })),
        )
        .await
        .expect("lands");
    tx.commit().await.expect("commits");
    let counts: (Option<i64>, Option<i64>, i64, i64) = sqlx::query_as(
        "SELECT observables_added, results_added,
                    (SELECT count(*) FROM analysis.observables o WHERE o.root_id = r.id),
                    (SELECT count(*) FROM analysis.results s WHERE s.root_id = r.id)
             FROM analysis.roots r WHERE id = $1",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("reads the counts");
    if counted {
        assert_eq!(
            (counts.0, counts.1),
            (Some(counts.2), Some(counts.3)),
            "the counts are the root's rows"
        );
    } else {
        assert_eq!((counts.0, counts.1), (None, None), "unknown counts stay so");
    }
    let form = ace_core::normal::normal_form(db.pool(), root)
        .await
        .expect("reads")
        .expect("a root");
    Landed {
        form,
        tasks: tasks_of(db, root).await,
        logs: logs.text(),
    }
}

/// The same submission and landing leave the same tree and tasks whether the pre rules read a
/// part of the tree or the whole of it.
#[tokio::test]
async fn over_a_part_the_pre_rules_do_what_they_did_over_the_whole_tree() {
    let part = landed(MATCHING, true).await;
    assert!(
        part.read_part() && !part.logs.contains(READ_AGAIN) && !part.logs.contains(READ_WHOLE),
        "the rules read a part, and nothing past it: {}",
        part.logs
    );
    let whole = landed(MATCHING, false).await;
    assert!(
        !whole.read_part(),
        "without counts the rules read the whole tree"
    );
    assert!(
        whole.logs.contains(READ_WHOLE) && whole.logs.contains(r#"reason="unknown counts""#),
        "{}",
        whole.logs
    );
    assert_eq!(part.form, whole.form);
    assert_eq!(part.tasks, whole.tasks);

    // each rule did what it does, or didn't where it mustn't, so the comparison compares something
    let form = &part.form;
    let tags = |value: &str| form["observables"][value]["tags"].clone();
    assert_eq!(
        tags("fqdn:evil.example.com"),
        json!({"p_alert_tag": true, "p_core_tag": true, "p_negated": true, "p_parent": true,
                   "p_sibling_added": true})
    );
    assert_eq!(
        tags("fqdn:other.example.com"),
        json!({"p_alert_type": true, "p_ancestor": true, "p_negated": true,
                   "p_parent_added": true})
    );
    assert_eq!(
        tags(&format!("file:{EMAIL_SHA256}")),
        json!({"p_below": true, "p_file_name": true, "p_self": true, "p_self_added": true,
                   "p_yara_meta": true})
    );
    assert_eq!(tags("signature_id:m1")["p_signature"], json!(true));
    let sibling = &form["observables"]["fqdn:fine.example.com"];
    assert!(
        sibling.to_string().contains("p_sibling"),
        "the sibling rule's directive: {sibling}"
    );
    let ignored = &form["observables"]["fqdn:ignored.example.com"];
    assert_eq!(
        ignored["directives"]["exclude_all"],
        json!(true),
        "{ignored}"
    );
    assert!(ignored.to_string().contains("not under yara"), "{ignored}");
    assert!(
        part.tasks.contains(&(
            "rdap_analyzer".to_owned(),
            "fine.example.com".to_owned(),
            "queued".to_owned()
        )),
        "the reset queued RDAP again: {:?}",
        part.tasks
    );
}

/// `produces_observable` at the parent, siblings and self scopes, each the only rule that reads
/// what a result added, so the part's additions for that scope come from its own load in
/// `hooks::slice`: the rule matches over the part, with no read past it, as over the whole tree.
#[tokio::test]
async fn what_a_parent_sibling_or_the_observable_itself_added_is_in_the_part() {
    for (rule, observable, tag) in [
        (
            "{name: what the parent added, uuid: o1, phase: pre, conditions: {observable_types: [fqdn], \
                 value_pattern: '^other\\.', tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: parent, \
                 produces_observable: {type: fqdn, value: '^evil\\.'}}]}, actions: {add_tags: [p_parent_added]}}",
            "fqdn:other.example.com".to_owned(),
            "p_parent_added",
        ),
        (
            "{name: what a sibling added, uuid: o2, phase: pre, conditions: {observable_types: [fqdn], \
                 value_pattern: '^evil\\.', tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: siblings, \
                 produces_observable: {type: fqdn, value: '^other\\.'}}]}, actions: {add_tags: [p_sibling_added]}}",
            "fqdn:evil.example.com".to_owned(),
            "p_sibling_added",
        ),
        (
            "{name: what it added, uuid: o3, phase: pre, conditions: {observable_types: [file], \
                 tree_conditions: [{analysis_type: yara_scanner_v3_4, scope: self, \
                 produces_observable: {type: fqdn, value: '^fine\\.'}}]}, actions: {add_tags: [p_self_added]}}",
            format!("file:{EMAIL_SHA256}"),
            "p_self_added",
        ),
    ] {
        let yaml = format!("hooks:\n  observable_modifier:\n    rules:\n      - {rule}\n");
        let part = landed(&yaml, true).await;
        assert!(
            part.read_part() && !part.logs.contains(READ_AGAIN) && !part.logs.contains(READ_WHOLE),
            "{tag}: the rule read a part, and nothing past it: {}",
            part.logs
        );
        assert_eq!(
            part.form["observables"][&observable]["tags"][tag],
            json!(true),
            "{tag}"
        );
        let whole = landed(&yaml, false).await;
        assert_eq!(part.form, whole.form, "{tag}");
    }
}

/// A rule that reaches a `global` condition reads past any part: the part's evaluation is thrown
/// away and made again over the whole tree, which does what it always did. Its rule is logged
/// when the rules are read, and the fallback with why, at DEBUG: a `global` condition is
/// expected, where a link the part lacks would be a WARN.
#[tokio::test]
async fn a_rule_reaching_past_the_part_is_evaluated_again_over_the_whole_tree() {
    let global = format!(
        "{MATCHING}      - {{name: any file, uuid: m11, phase: pre, conditions: {{value_pattern: '^other\\.', \
             tree_conditions: [{{scope: global, observable_match: {{type: '^file$'}}}}]}}, actions: {{add_tags: [p_global]}}}}\n"
    );
    let part = landed(&global, true).await;
    assert!(
        part.read_part(),
        "the rules read a part first: {}",
        part.logs
    );
    let again = part
        .logs
        .lines()
        .find(|line| line.contains(READ_AGAIN))
        .unwrap_or_else(|| panic!("the rules read the whole tree again: {}", part.logs));
    assert!(
        again.contains("DEBUG")
            && again.contains(r#"reason="global""#)
            && again.contains(r#"rule="any file""#),
        "{again}"
    );
    assert!(
        part.logs.lines().any(|line| line.contains("INFO")
            && line.contains("has a global condition")
            && line.contains(r#"rule=any file"#)),
        "{}",
        part.logs
    );
    let whole = landed(&global, false).await;
    assert_eq!(part.form, whole.form);
    assert_eq!(part.tasks, whole.tasks);
    assert_eq!(
        part.form["observables"]["fqdn:other.example.com"]["tags"]["p_global"],
        json!(true)
    );
}

/// A landing counts what it inserted in one update of the root's row, however many observables
/// it adds: an update per row would leave a version of the row per row, which each update after
/// walks. The root's row is updated as many times in a landing that adds one observable as in one
/// that adds two hundred, and the counts say what each inserted, an observable already there not.
#[tokio::test]
async fn a_landing_counts_what_it_adds_in_one_update() {
    async fn landing_of(n: usize) -> (i64, (i64, i64)) {
        let test_db = TestDb::new().await;
        let db = test_db.db();
        let orchestrator = hooked("{}");
        let (root, _) = root_with(
            db,
            "hooks_test",
            &[
                (ObservableKind::File, EMAIL_SHA256),
                (ObservableKind::Fqdn, "host0.example.com"),
            ],
        )
        .await;
        let mut tx = db.begin().await.expect("begins");
        orchestrator.start(&mut tx, root).await.expect("starts");
        tx.commit().await.expect("commits");
        let scanner = worker(
            &test_db,
            "yara",
            &["yara_scanner_v3_4"],
            Duration::from_secs(60),
        )
        .await;
        let task = scanner.claim().await.expect("claims").expect("a task");
        let observables: Vec<serde_json::Value> = (0..n)
            .map(|i| json!({"type": "fqdn", "value": format!("host{i}.example.com")}))
            .collect();
        // a connection of its own, whose counts are this transaction's alone
        let fresh = ace_core::db::Db::connect(test_db.config())
            .await
            .expect("connects");
        let mut tx = fresh.begin().await.expect("begins");
        orchestrator
            .land_result(
                &mut tx,
                &scanner,
                &task,
                &result(json!({
                    "analysis_type": "yara_scan_results",
                    "schema_version": 1,
                    "details": {"matches": []},
                    "observables": observables,
                    // a file new to the root, and the root's own again, which isn't counted
                    "files": [
                        {"path": "dropped.bin", "sha256": "ab".repeat(32), "size": 1},
                        {"path": "again.eml", "sha256": EMAIL_SHA256, "size": 1},
                    ],
                })),
            )
            .await
            .expect("lands");
        let updates: i64 = sqlx::query_scalar(
            "SELECT n_tup_upd FROM pg_stat_xact_user_tables
                 WHERE schemaname = 'analysis' AND relname = 'roots'",
        )
        .fetch_one(tx.conn())
        .await
        .expect("reads the updates");
        let counts: (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT observables_added, results_added,
                        (SELECT count(*) FROM analysis.observables o WHERE o.root_id = r.id),
                        (SELECT count(*) FROM analysis.results s WHERE s.root_id = r.id)
                 FROM analysis.roots r WHERE id = $1",
        )
        .bind(root)
        .fetch_one(tx.conn())
        .await
        .expect("reads the counts");
        assert_eq!(
            (counts.0, counts.1),
            (counts.2, counts.3),
            "the counts are the root's rows"
        );
        (updates, (counts.0, counts.1))
    }
    let (one, one_counted) = landing_of(1).await;
    let (many, many_counted) = landing_of(200).await;
    assert_eq!(
        one, many,
        "the root's row is updated as often for 1 as for 200"
    );
    // the email and host0 were there; the dropped file is new; the result is the landing's one
    assert_eq!(one_counted, (3, 1));
    assert_eq!(many_counted, (202, 1));
}

/// A part of the tree that would hold more than a share of the root's observables costs more
/// than the whole tree's read (`hooks::PART_SHARE`), so the whole tree is read instead, and
/// logged with why; a part as large on a root more than `PART_SHARE` times its size, or one of
/// up to `hooks::PART_ALWAYS` observables, is read as a part.
#[tokio::test]
async fn a_part_holding_most_of_the_root_is_read_as_the_whole_tree() {
    // a walk down from the file, which the YARA result lands on, reaches every filler
    let below_the_file = format!(
        "{REACHING}      - {{name: below the file, uuid: s9, phase: pre, conditions: {{observable_types: [file], \
             tree_conditions: [{{scope: descendants, observable_match: {{value: '^never'}}}}]}}}}\n"
    );
    let below_the_file: &'static str = Box::leak(below_the_file.into_boxed_str());
    let always = i64::try_from(ace_core::hooks::PART_ALWAYS).expect("fits");
    let share = i64::try_from(ace_core::hooks::PART_SHARE).expect("fits");
    const MOST: &str = r#"reason="most of the root""#;

    let large = landing(below_the_file, 2 * always, None, false).await;
    // given up at the walk down, which stops one row past the share, not later
    assert!(
        large.logs.contains(READ_WHOLE)
            && large.logs.contains(MOST)
            && large.logs.contains(r#"at="below""#),
        "{}",
        large.logs
    );
    assert!(!large.logs.contains(READ_PART), "{}", large.logs);
    let small = landing(below_the_file, always / 2, None, false).await;
    assert!(
        small.logs.contains(READ_PART) && !small.logs.contains(MOST),
        "{}",
        small.logs
    );
    // the same part on a root with more beside it, which the walk down doesn't reach
    let beside = format!(
        "UPDATE analysis.roots SET observables_added = observables_added + {} WHERE id = $1",
        2 * always * share
    );
    let beside: &'static str = Box::leak(beside.into_boxed_str());
    let larger = landing(below_the_file, 2 * always, Some(beside), false).await;
    assert!(
        larger.logs.contains(READ_PART) && !larger.logs.contains(MOST),
        "{}",
        larger.logs
    );

    // the root's file touched twice, as a result whose `files` hold it again does: the walk
    // down counts each observable it starts from once, so a part of exactly one past
    // `PART_ALWAYS` is read as the whole tree, and one of exactly `PART_ALWAYS` as a part
    const TOUCHED: i64 = 3; // the file and the result's two fqdns
    let past = landing(below_the_file, always + 1 - TOUCHED, None, true).await;
    assert!(
        past.logs.contains(READ_WHOLE)
            && past.logs.contains(MOST)
            && past.logs.contains(r#"at="below""#),
        "{}",
        past.logs
    );
    let within = landing(below_the_file, always - TOUCHED, None, true).await;
    assert!(
        within.logs.contains(READ_PART) && !within.logs.contains(MOST),
        "{}",
        within.logs
    );
}
