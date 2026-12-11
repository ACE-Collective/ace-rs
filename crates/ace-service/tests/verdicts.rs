use crate::common::*;

/// test_effective.py's `test_compute_effective`, every case of its table.
#[test]
fn compute_effective() {
    use DispositionClass::{Fp, Tp};
    use VerdictSource::{Explicit, InheritedMulti, InheritedSingle};
    let (tp, fp) = (Some(Verdict::Tp), Some(Verdict::Fp));
    for (class, stored, multi, unreviewed, expected) in [
        // unclassified: no verdict, stored ones included
        (None, None, false, false, (None, None)),
        (None, fp, true, false, (None, None)),
        // a test run that isn't reviewed: no verdict
        (Some(Tp), fp, true, true, (None, None)),
        (Some(Fp), None, false, true, (None, None)),
        // FP alert: every detection FP, stored verdicts masked, never unconfirmed
        (Some(Fp), None, false, false, (fp, Some(InheritedSingle))),
        (Some(Fp), None, true, false, (fp, Some(InheritedSingle))),
        (Some(Fp), tp, true, false, (fp, Some(InheritedSingle))),
        // TP alert: a stored verdict wins
        (Some(Tp), fp, true, false, (fp, Some(Explicit))),
        (Some(Tp), tp, true, false, (tp, Some(Explicit))),
        (Some(Tp), fp, false, false, (fp, Some(Explicit))),
        // TP alert, inherited: by the number of signatures
        (Some(Tp), None, false, false, (tp, Some(InheritedSingle))),
        (Some(Tp), None, true, false, (tp, Some(InheritedMulti))),
    ] {
        assert_eq!(
            effective_verdict(class, stored, multi, unreviewed),
            expected,
            "{class:?} {stored:?} {multi} {unreviewed}"
        );
    }
}

/// test_effective.py's `test_disposition_class_lists_follow_the_configuration`.
#[test]
fn disposition_class_lists_follow_the_configuration() {
    let (tp, fp) = DispositionClasses::ace3().lists();
    assert!(fp.contains(&"FALSE_POSITIVE".to_owned()) && tp.contains(&"DELIVERY".to_owned()));
    assert!(!tp.contains(&"OPEN".to_owned()) && !fp.contains(&"OPEN".to_owned()));
    let mut classes: Vec<(String, DispositionClass)> = tp
        .into_iter()
        .map(|name| (name, DispositionClass::Tp))
        .chain(fp.into_iter().map(|name| (name, DispositionClass::Fp)))
        .collect();
    classes.push(("REVIEWED".to_owned(), DispositionClass::Fp));
    let (_, fp) = DispositionClasses::new(classes, []).lists();
    assert!(fp.contains(&"REVIEWED".to_owned()));
}

/// test_effective.py's `test_sql_agrees_with_python`: the SQL the list reads agrees with
/// `effective_verdict` for one disposition of each class (and none), one and two signatures, with and
/// without a stored verdict, and with no test run, an unreviewed one and a reviewed one (7.10).
#[tokio::test]
async fn sql_agrees_with_rust() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let classes = DispositionClasses::ace3();
    for disposition in [None, Some("OPEN"), Some("FALSE_POSITIVE"), Some("DELIVERY")] {
        for detections in [ONE_SIGNATURE, TWO_SIGNATURES] {
            for with_override in [false, true] {
                for run_state in [None, Some(RunState::Ended), Some(RunState::Reviewed)] {
                    let (root, ids) = verdict_alert(db, detections, disposition).await;
                    if let Some(state) = run_state {
                        attribute_to_run(db, root, ids[0], state).await;
                    }
                    if with_override {
                        store_verdict(db, root, ids[0], "fp").await;
                    }
                    let rows = verdict_rows(&service, &actor, root).await;
                    assert_eq!(rows.len(), 2);
                    let multi = rows
                        .iter()
                        .map(|row| row.signature_uuid.clone())
                        .collect::<BTreeSet<_>>()
                        .len()
                        > 1;
                    for row in rows {
                        let expected = effective_verdict(
                            classes.class(disposition),
                            row.override_verdict,
                            multi,
                            run_state == Some(RunState::Ended),
                        );
                        assert_eq!(
                            (row.verdict, row.verdict_source),
                            expected,
                            "{disposition:?} {detections:?} {with_override} {run_state:?} {row:?}"
                        );
                        assert_eq!(
                            row.override_verdict,
                            (with_override && row.id == ids[0]).then_some(Verdict::Fp),
                            "a stored verdict is listed even where it's masked"
                        );
                    }
                }
            }
        }
    }
}

/// test_effective.py's `test_a_removed_attribution_gives_the_verdicts_back` (7.10): an alert attributed to
/// a run that isn't reviewed has no verdicts, its other detections included, until the attribution no
/// longer holds.
#[tokio::test]
async fn a_removed_attribution_gives_the_verdicts_back() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let (root, ids) = verdict_alert(db, ONE_SIGNATURE, Some("DELIVERY")).await;
    let run = attribute_to_run(db, root, ids[0], RunState::Ended).await;
    let verdicts = |rows: Vec<ace_service::DetectionPoint>| {
        rows.into_iter()
            .map(|row| row.verdict)
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(
        verdicts(verdict_rows(&service(db), &actor, root).await),
        BTreeSet::from([None])
    );
    sqlx::query(
        "UPDATE svs.attributions SET removed_at = now(), removed_by = $2::jsonb WHERE run_id = $1",
    )
    .bind(run.id)
    .bind(r#"{"kind": "user", "id": "alice"}"#)
    .execute(db.pool())
    .await
    .expect("removes the attribution");
    assert_eq!(
        verdicts(verdict_rows(&service(db), &actor, root).await),
        BTreeSet::from([Some(Verdict::Tp)])
    );
}

/// test_effective.py's `test_a_classification_change_relabels_at_read_time`.
#[tokio::test]
async fn a_classification_change_relabels_at_read_time() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let actor = admin(db).await;
    let (root, _) = verdict_alert(db, ONE_SIGNATURE, Some("REVIEWED")).await;
    let verdicts = |rows: Vec<ace_service::DetectionPoint>| {
        rows.into_iter()
            .map(|row| row.verdict)
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(
        verdicts(verdict_rows(&service(db), &actor, root).await),
        BTreeSet::from([None])
    );
    let (tp, fp) = DispositionClasses::ace3().lists();
    let classes = DispositionClasses::new(
        tp.into_iter()
            .map(|name| (name, DispositionClass::Tp))
            .chain(fp.into_iter().map(|name| (name, DispositionClass::Fp)))
            .chain([("REVIEWED".to_owned(), DispositionClass::Fp)]),
        [],
    );
    // the site overlay's sections, merged over ace3's
    let overlay =
        ace_sdk::Overlay::from_yaml("disposition_classification: {REVIEWED: fp}").expect("parses");
    let configured = Dispositions::configured(&overlay).expect("a good section");
    assert_eq!(configured.classes().lists(), classes.lists());
    assert_eq!(configured.classes().set_by_ace_list(), ["SIMULATED"]);
    let relabelled = service(db).with_dispositions(configured);
    assert_eq!(
        verdicts(verdict_rows(&relabelled, &actor, root).await),
        BTreeSet::from([Some(Verdict::Fp)])
    );
    // and moving a TP disposition to FP relabels its alerts' detections, a stored verdict masked
    let (delivery, ids) = verdict_alert(db, TWO_SIGNATURES, Some("DELIVERY")).await;
    store_verdict(db, delivery, ids[0], "tp").await;
    let sources = |rows: Vec<ace_service::DetectionPoint>| {
        rows.into_iter()
            .map(|row| (row.verdict, row.verdict_source))
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(
        sources(verdict_rows(&service(db), &actor, delivery).await),
        BTreeSet::from([
            (Some(Verdict::Tp), Some(VerdictSource::Explicit)),
            (Some(Verdict::Tp), Some(VerdictSource::InheritedMulti)),
        ])
    );
    let overlay =
        ace_sdk::Overlay::from_yaml("disposition_classification: {DELIVERY: fp}").expect("parses");
    let relabelled =
        service(db).with_dispositions(Dispositions::configured(&overlay).expect("good"));
    assert_eq!(
        sources(verdict_rows(&relabelled, &actor, delivery).await),
        BTreeSet::from([(Some(Verdict::Fp), Some(VerdictSource::InheritedSingle))])
    );
}

/// The overlay's disposition sections: ace3's dispositions and classification with none, each entry merged
/// over them, a site's own disposition added after ace3's in the file's order, and a bad section refused, as
/// `ace serve` refuses to start on it.
#[test]
fn the_overlay_configures_the_dispositions() {
    let configured =
        |yaml: &str| Dispositions::configured(&ace_sdk::Overlay::from_yaml(yaml).expect("parses"));
    let ace3 = Dispositions::ace3();
    assert_eq!(configured(""), Ok(ace3.clone()));
    assert_eq!(
        configured("disposition_classification: {}\ndispositions: {}"),
        Ok(ace3.clone())
    );
    assert_eq!(ace3.classes(), &DispositionClasses::ace3());
    assert_eq!(ace3.names().len(), 16);
    assert_eq!(
        ace3.selectable(),
        ace3.names()
            .into_iter()
            .filter(|name| name != "SIMULATED")
            .collect::<Vec<_>>()
    );
    let delivery = ace3.get("DELIVERY").expect("ace3's");
    assert_eq!(
        (
            delivery.rank,
            delivery.css.as_str(),
            delivery.show_save_to_event
        ),
        (100, "danger", true)
    );
    assert_eq!(ace3.css(None), "light", "OPEN's");
    assert_eq!(ace3.css(Some("GONE")), ace_service::DEFAULT_BADGE);
    // a merge: what isn't named keeps ace3's
    let site = configured(
        "disposition_classification: {GRAYWARE: fp, REVIEWED: tp, SITE_BAD: tp}\n\
         dispositions:\n  \
           SIMULATED: {analyst_selectable: true}\n  \
           DAMAGE: {analyst_selectable: false, css: dark}\n  \
           EXFIL: {}\n  \
           SITE_BAD: {rank: 170, css: site-Alarm_2, show_save_to_event: true}\n  \
           SITE_ARCHIVED: {rank: 1, css: light, analyst_selectable: false}\n  \
           OPEN: {css: secondary, rank: 0}\n",
    )
    .expect("good sections");
    let classes = site.classes();
    assert_eq!(classes.class(Some("GRAYWARE")), Some(DispositionClass::Fp));
    assert_eq!(classes.class(Some("REVIEWED")), Some(DispositionClass::Tp));
    assert_eq!(classes.class(Some("SITE_BAD")), Some(DispositionClass::Tp));
    assert_eq!(classes.class(Some("DELIVERY")), Some(DispositionClass::Tp));
    assert_eq!(
        classes.class(Some("FALSE_POSITIVE")),
        Some(DispositionClass::Fp)
    );
    assert_eq!(classes.class(Some("IGNORE")), None);
    assert_eq!(classes.class(Some("SITE_ARCHIVED")), None);
    assert_eq!(classes.set_by_ace_list(), ["DAMAGE", "SITE_ARCHIVED"]);
    assert!(!classes.set_by_ace(Some("SIMULATED")) && !classes.set_by_ace(Some("EXFIL")));
    assert_eq!(classes.refusal(Some("SIMULATED"), true), None);
    assert!(classes.refusal(Some("DAMAGE"), true).is_some());
    // the menus: in order, a site's own after ace3's in the file's order, without what only ACE sets
    let names = site.names();
    assert_eq!(names[names.len() - 2..], ["SITE_BAD", "SITE_ARCHIVED"]);
    let selectable = site.selectable();
    assert!(
        selectable.contains(&"SIMULATED".to_owned()) && selectable.contains(&"SITE_BAD".to_owned())
    );
    assert!(
        !selectable.contains(&"DAMAGE".to_owned())
            && !selectable.contains(&"SITE_ARCHIVED".to_owned())
    );
    assert_eq!(site.css(Some("DAMAGE")), "dark");
    assert_eq!(site.css(None), "secondary");
    // css is any class token, as ace3 takes any text: not only the stylesheet's eight
    assert_eq!(site.css(Some("SITE_BAD")), "site-Alarm_2");
    assert!(!ace_service::BADGE_STYLES.contains(&"site-Alarm_2"));
    assert_eq!(site.class("SITE_BAD"), Some(DispositionClass::Tp));
    assert_eq!(site.class("IGNORE"), None);
    assert_eq!(site.class("OPEN"), None);
    for css in ["red", "9", "-", "_", "text-bg-danger", &"a".repeat(64)] {
        assert!(ace_service::is_badge_class(css), "{css}");
    }
    assert!(site.show_save_to_event("SITE_BAD") && !site.show_save_to_event("SITE_ARCHIVED"));
    assert!(site.is_frozen(Some("DAMAGE")) && !site.is_frozen(Some("SIMULATED")));
    assert!(!site.is_frozen(None) && !site.is_frozen(Some("GONE")));
    assert_eq!(site.rank("SITE_BAD"), Some(170));
    for (yaml, said) in [
        (
            "disposition_classification: {BENIGN: fp}",
            "disposition_classification.BENIGN: not a disposition in dispositions",
        ),
        (
            "disposition_classification: {delivery: tp}",
            "disposition_classification.delivery: not a disposition in dispositions",
        ),
        (
            "disposition_classification: {OPEN: fp}",
            "disposition_classification.OPEN: OPEN is an alert with no disposition",
        ),
        (
            "dispositions: {OPEN: {analyst_selectable: false}}",
            "dispositions.OPEN.analyst_selectable: OPEN is an alert with no disposition",
        ),
        (
            "dispositions: {OPEN: {rank: 5}}",
            "dispositions.OPEN.rank: OPEN is an alert with no disposition",
        ),
        (
            "dispositions: {MALICIOUS: {analyst_selectable: false}}",
            "dispositions.MALICIOUS: a new disposition needs a rank and a css",
        ),
        (
            "dispositions: {MALICIOUS: {rank: 10}}",
            "dispositions.MALICIOUS: a new disposition needs a rank and a css",
        ),
        (
            "dispositions: {malicious: {rank: 10, css: danger}}",
            "dispositions.malicious: a disposition's name is up to 64",
        ),
        (
            "dispositions: {MAL-ICIOUS: {rank: 10, css: danger}}",
            "dispositions.MAL-ICIOUS: a disposition's name is up to 64",
        ),
        // css is one class token: nothing that ends the class, the attribute or the tag, or adds a class
        (
            "dispositions: {MALICIOUS: {rank: 10, css: 'danger current'}}",
            "dispositions.MALICIOUS.css: \"danger current\" isn't a badge class",
        ),
        (
            "dispositions: {MALICIOUS: {rank: 10, css: ''}}",
            "dispositions.MALICIOUS.css: \"\" isn't a badge class",
        ),
        (
            "dispositions: {DELIVERY: {css: 'x\" onmouseover=\"alert(1)'}}",
            "dispositions.DELIVERY.css: \"x\\\" onmouseover=\\\"alert(1)\" isn't a badge class",
        ),
        (
            "dispositions: {DELIVERY: {css: '\"><script>'}}",
            "dispositions.DELIVERY.css: ",
        ),
        (
            "dispositions: {DELIVERY: {css: \"a\\tb\"}}",
            "dispositions.DELIVERY.css: ",
        ),
        (
            "dispositions: {DELIVERY: {css: dangér}}",
            "dispositions.DELIVERY.css: ",
        ),
        (
            "dispositions: {DELIVERY: {css: 'a.b'}}",
            "dispositions.DELIVERY.css: ",
        ),
        (
            "dispositions: {DELIVERY: {rank: -1}}",
            "dispositions.DELIVERY.rank: -1 isn't a rank",
        ),
        (
            "dispositions: {DELIVERY: {rank: 1000000000}}",
            "dispositions.DELIVERY.rank: 1000000000 isn't a rank",
        ),
        // a classification names the configured set, a site's own included only once it's configured
        (
            "disposition_classification: {SITE_BAD: tp}",
            "disposition_classification.SITE_BAD: not a disposition in dispositions",
        ),
    ] {
        let err = configured(yaml).expect_err(yaml);
        assert!(err.starts_with(said), "{yaml}: {err}");
    }
    let long = "A".repeat(65);
    let err = configured(&format!("dispositions: {{{long}: {{rank: 1, css: info}}}}"))
        .expect_err("too long");
    assert!(err.contains("up to 64"), "{err}");
    let long = "a".repeat(65);
    let err = configured(&format!("dispositions: {{DELIVERY: {{css: {long}}}}}"))
        .expect_err("too long a css");
    assert!(err.contains("isn't a badge class"), "{err}");
    // a disposition can't be both TP and FP: it's one key, and a key written twice doesn't parse; and one
    // can't be removed, since an entry is a mapping
    for yaml in [
        "disposition_classification:\n  DELIVERY: tp\n  DELIVERY: fp\n",
        "dispositions: {DELIVERY: null}",
    ] {
        ace_sdk::Overlay::from_yaml(yaml).expect_err(yaml);
    }
}

/// The write takes the site's dispositions: one of its own, and not one it doesn't have; from an analyst,
/// not one only ACE sets, nor a change to an alert that has one, which ACE's own components can do (ace3's
/// `is_selectable_disposition` and `is_frozen_disposition`).
#[tokio::test]
async fn the_disposition_write_takes_the_sites_set() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let overlay = ace_sdk::Overlay::from_yaml(
        "dispositions:\n  SITE_OWN: {rank: 45, css: info}\n  \
         SITE_SWEEP: {rank: 5, css: dark, analyst_selectable: false}\n",
    )
    .expect("parses");
    let service = service(db).with_dispositions(Dispositions::configured(&overlay).expect("good"));
    let analyst = admin(db).await;
    let ace = component("svs:maintenance");
    may_disposition(
        db,
        &[Holder::Component(
            Component::new("svs:maintenance").expect("valid"),
        )],
    )
    .await;
    let root = alert(db).await;
    service
        .disposition(&analyst, root, "SITE_OWN", None, None)
        .await
        .expect("the site's own");
    assert_eq!(row(db, root).await.disposition.as_deref(), Some("SITE_OWN"));
    for (disposition, said) in [
        (
            "MALICIOUS",
            "MALICIOUS isn't one of this site's dispositions",
        ),
        ("SIMULATED", "only ACE sets the disposition SIMULATED"),
        ("SITE_SWEEP", "only ACE sets the disposition SITE_SWEEP"),
    ] {
        match service
            .disposition(&analyst, root, disposition, None, None)
            .await
        {
            Err(ServiceError::InvalidRequest(why)) => assert!(why.starts_with(said), "{why}"),
            other => panic!("{disposition}: {other:?}"),
        }
    }
    // ace3's default isn't taken from ACE either when the site doesn't have it
    assert!(matches!(
        service
            .disposition(&ace, root, "MALICIOUS", None, None)
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    assert_eq!(row(db, root).await.disposition.as_deref(), Some("SITE_OWN"));
    // ACE sets one only it sets, and then an analyst can't change the alert, but ACE can
    service
        .disposition(&ace, root, "SITE_SWEEP", None, None)
        .await
        .expect("ACE sets it");
    match service
        .disposition(&analyst, root, "FALSE_POSITIVE", None, None)
        .await
    {
        Err(ServiceError::Conflict(why)) => assert!(why.contains("SITE_SWEEP"), "{why}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        row(db, root).await.disposition.as_deref(),
        Some("SITE_SWEEP")
    );
    service
        .disposition(&ace, root, "IGNORE", None, None)
        .await
        .expect("ACE changes it");
    service
        .disposition(&analyst, root, "FALSE_POSITIVE", None, None)
        .await
        .expect("an analyst can again");
    // a disposition the site has stopped configuring stays on its alert, and an analyst can replace it
    sqlx::query("UPDATE analysis.roots SET disposition = 'RETIRED' WHERE id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("an old value");
    service
        .disposition(&analyst, root, "DELIVERY", None, None)
        .await
        .expect("replaces it");
}

/// test_effective.py's `test_override_survives_an_fp_round_trip`: TP to FP masks the stored verdict without
/// deleting it, and back to TP restores it.
#[tokio::test]
async fn an_override_survives_an_fp_round_trip() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let (root, ids) = verdict_alert(db, TWO_SIGNATURES, Some("DELIVERY")).await;
    store_verdict(db, root, ids[0], "fp").await;
    for (disposition, expected) in [
        ("FALSE_POSITIVE", VerdictSource::InheritedSingle),
        ("DELIVERY", VerdictSource::Explicit),
    ] {
        service
            .disposition(&actor, root, disposition, None, None)
            .await
            .expect("dispositions");
        let first = verdict_rows(&service, &actor, root).await.remove(0);
        assert_eq!(
            (first.verdict, first.verdict_source),
            (Some(Verdict::Fp), Some(expected))
        );
        assert_eq!(first.override_verdict, Some(Verdict::Fp));
    }
}

/// test_store.py's `test_set_change_and_clear_record_history`.
#[tokio::test]
async fn set_change_and_clear_record_history() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let (root, ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    let id = ids[0];
    assert!(
        service
            .set_detection_verdict(&actor, root, id, Verdict::Fp)
            .await
            .expect("sets")
    );
    assert_eq!(
        stored_verdicts(db, root).await,
        BTreeSet::from([(id, "fp".to_owned())])
    );
    let (signature, by): (Option<String>, Value) = sqlx::query_as(
        "SELECT signature_uuid, set_by::jsonb FROM analysis.detection_verdicts WHERE detection_id = $1",
    )
    .bind(id)
    .fetch_one(db.pool())
    .await
    .expect("reads");
    assert_eq!(signature.as_deref(), Some(SIG_A));
    assert_eq!(by, boss_json());
    // writing what's stored changes nothing and records nothing
    assert!(
        !service
            .set_detection_verdict(&actor, root, id, Verdict::Fp)
            .await
            .expect("finds it")
    );
    assert!(
        service
            .set_detection_verdict(&actor, root, id, Verdict::Tp)
            .await
            .expect("changes")
    );
    assert!(
        service
            .clear_detection_verdict(&actor, root, id)
            .await
            .expect("clears")
    );
    assert!(
        !service
            .clear_detection_verdict(&actor, root, id)
            .await
            .expect("finds none")
    );
    assert_eq!(stored_verdicts(db, root).await, BTreeSet::new());
    let some = |v: &str| Some(v.to_owned());
    assert_eq!(
        verdict_history(db, root).await,
        [
            (id, None, some("fp")),
            (id, some("fp"), some("tp")),
            (id, some("tp"), None),
        ]
    );
}

/// test_store.py's `test_the_effective_verdict_follows_the_override`, on a detection on the alert itself
/// too, which has no observable (7.6).
#[tokio::test]
async fn the_effective_verdict_follows_the_override() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let (root, ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    for id in [ids[0], ids[2]] {
        service
            .set_detection_verdict(&actor, root, id, Verdict::Fp)
            .await
            .expect("sets");
        let row = service
            .detection_point(&actor, root, id)
            .await
            .expect("reads");
        assert_eq!(
            (row.verdict, row.verdict_source, row.override_verdict),
            (
                Some(Verdict::Fp),
                Some(VerdictSource::Explicit),
                Some(Verdict::Fp)
            )
        );
        assert_eq!(
            row.override_by.and_then(|by| by.name).as_deref(),
            Some("alice")
        );
        assert!(row.override_set_at.is_some());
    }
    assert!(
        service
            .detection_point(&actor, root, ids[2])
            .await
            .expect("reads")
            .observable
            .is_none(),
        "the phish kit's is on the alert itself"
    );
}

/// test_store.py's `test_only_a_tp_alert_takes_verdicts`, for an FP alert and an open one.
#[tokio::test]
async fn only_a_tp_alert_takes_verdicts() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    for (disposition, why) in [
        (Some("FALSE_POSITIVE"), "correct its disposition"),
        (None, "the alert's disposition OPEN is unclassified"),
    ] {
        let (root, ids) = verdict_alert(db, MULTI, disposition).await;
        let refused = conflict(
            service
                .set_detection_verdict(&actor, root, ids[0], Verdict::Fp)
                .await,
        );
        assert!(refused.contains(why), "{refused}");
        conflict(service.confirm_detections(&actor, root).await);
        assert_eq!(stored_verdicts(db, root).await, BTreeSet::new());
        assert_eq!(verdict_history(db, root).await, []);
    }
}

/// test_store.py's `test_a_disposition_only_ace_sets_is_not_for_analysts`: ACE itself, here a component,
/// may.
#[tokio::test]
async fn a_disposition_only_ace_sets_is_not_for_analysts() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let (root, ids) = verdict_alert(db, MULTI, Some("SIMULATED")).await;
    let refused = conflict(
        service
            .set_detection_verdict(&actor, root, ids[0], Verdict::Fp)
            .await,
    );
    assert!(refused.contains("set by ACE, not by analysts"), "{refused}");
    let svs = Holder::Component(Component::new("svs").expect("a name"));
    grant(db, &svs, "alert", "write", Effect::Allow).await;
    assert!(
        service
            .set_detection_verdict(&component("svs"), root, ids[0], Verdict::Fp)
            .await
            .expect("ACE may")
    );
}

/// test_store.py's `test_unknown_detection`. A verdict that isn't one can't be passed; its text isn't one.
#[tokio::test]
async fn unknown_detection() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let (root, ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    let (other, _) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    for (alert, id) in [(root, i64::MAX), (other, ids[0]), (Uuid::nil(), ids[0])] {
        assert!(
            matches!(
                service
                    .set_detection_verdict(&actor, alert, id, Verdict::Fp)
                    .await,
                Err(ServiceError::NotFound(_))
            ),
            "{alert} {id}"
        );
    }
    assert!(matches!(
        service.confirm_detections(&actor, Uuid::nil()).await,
        Err(ServiceError::NotFound(_))
    ));
    assert_eq!(Verdict::parse("maybe"), None);
    assert_eq!(Verdict::parse("fp"), Some(Verdict::Fp));
}

/// test_store.py's `test_a_failed_write_leaves_nothing_behind`: the history's insert fails, and the verdict
/// written before it in the transaction goes with it.
#[tokio::test]
async fn a_failed_write_leaves_nothing_behind() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let (root, ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    sqlx::raw_sql(
        "ALTER TABLE analysis.detection_verdict_history ADD CONSTRAINT broken CHECK (false) NOT VALID",
    )
    .execute(db.pool())
    .await
    .expect("breaks the history");
    let audits = audit_rows(db).await.len();
    service
        .set_detection_verdict(&actor, root, ids[0], Verdict::Fp)
        .await
        .expect_err("fails");
    assert_eq!(stored_verdicts(db, root).await, BTreeSet::new());
    assert_eq!(audit_rows(db).await.len(), audits);
}

/// test_store.py's `test_confirm_upgrades_every_unconfirmed_detection`.
#[tokio::test]
async fn confirm_upgrades_every_unconfirmed_detection() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let (root, ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    assert_eq!(ids.len(), 3);
    let sources = |rows: Vec<ace_service::DetectionPoint>| {
        rows.into_iter()
            .map(|row| (row.id, (row.verdict, row.verdict_source)))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    assert!(
        sources(verdict_rows(&service, &actor, root).await)
            .values()
            .all(|v| *v == (Some(Verdict::Tp), Some(VerdictSource::InheritedMulti)))
    );
    // one was marked as noise: confirm leaves it alone
    service
        .set_detection_verdict(&actor, root, ids[0], Verdict::Fp)
        .await
        .expect("sets");
    assert_eq!(
        service
            .confirm_detections(&actor, root)
            .await
            .expect("confirms"),
        2
    );
    assert_eq!(
        service
            .confirm_detections(&actor, root)
            .await
            .expect("confirms"),
        0
    );
    let rows = sources(verdict_rows(&service, &actor, root).await);
    assert_eq!(
        rows[&ids[0]],
        (Some(Verdict::Fp), Some(VerdictSource::Explicit))
    );
    for id in &ids[1..] {
        assert_eq!(rows[id], (Some(Verdict::Tp), Some(VerdictSource::Explicit)));
    }
    let tp = Some("tp".to_owned());
    assert_eq!(
        verdict_history(db, root).await,
        [
            (ids[0], None, Some("fp".to_owned())),
            (ids[1], None, tp.clone()),
            (ids[2], None, tp)
        ]
    );
}

/// test_store.py's `test_confirm_on_a_single_signature_alert_confirms_nothing`.
#[tokio::test]
async fn confirm_on_a_single_signature_alert_confirms_nothing() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let (root, _) = verdict_alert(db, &MULTI[..2], Some("DELIVERY")).await;
    let audits = audit_rows(db).await.len();
    assert_eq!(
        service
            .confirm_detections(&actor, root)
            .await
            .expect("confirms"),
        0
    );
    assert_eq!(verdict_history(db, root).await, []);
    assert_eq!(audit_rows(db).await.len(), audits, "nothing changed");
}

/// test_store.py's `test_verdicts_and_history_go_with_the_alert`.
#[tokio::test]
async fn verdicts_and_history_go_with_the_alert() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let (root, ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    service
        .set_detection_verdict(&actor, root, ids[0], Verdict::Fp)
        .await
        .expect("sets");
    sqlx::query("DELETE FROM analysis.roots WHERE id = $1")
        .bind(root)
        .execute(db.pool())
        .await
        .expect("deletes the alert");
    let left: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM analysis.detection_verdicts WHERE root_id = $1),
                (SELECT count(*) FROM analysis.detection_verdict_history WHERE root_id = $1)",
    )
    .bind(root)
    .fetch_one(db.pool())
    .await
    .expect("counts");
    assert_eq!(left, (0, 0));
}

/// test_store.py's `test_a_batch_writes_what_it_can_and_says_why_not_the_rest`.
#[tokio::test]
async fn a_batch_writes_what_it_can_and_says_why_not_the_rest() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let rules = BatchRules::default();
    let (tp_alert, tp_ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    let (fp_alert, fp_ids) = verdict_alert(db, &MULTI[..1], Some("FALSE_POSITIVE")).await;
    let gone = (tp_alert, i64::MAX);
    let mut all = targets(fp_alert, &fp_ids);
    all.extend(targets(tp_alert, &tp_ids));
    all.push(gone);
    let batch = service
        .set_detection_verdicts(&actor, &all, Some(Verdict::Fp), &rules)
        .await
        .expect("writes");
    assert_eq!((batch.changed, batch.unchanged), (3, 0));
    let mut skipped: Vec<_> = batch.skipped.iter().map(|s| (s.alert, s.cause)).collect();
    skipped.sort();
    let mut expected = vec![(tp_alert, SkipCause::Gone), (fp_alert, SkipCause::Alert)];
    expected.sort();
    assert_eq!(skipped, expected);
    let refused = batch
        .skipped
        .iter()
        .find(|s| s.cause == SkipCause::Alert)
        .expect("the FP alert's");
    assert!(
        refused.reason.contains("correct its disposition"),
        "{refused:?}"
    );
    assert!(
        stored_verdicts(db, tp_alert)
            .await
            .iter()
            .all(|(_, v)| v == "fp")
    );
    assert_eq!(stored_verdicts(db, tp_alert).await.len(), 3);
    assert_eq!(stored_verdicts(db, fp_alert).await, BTreeSet::new());

    // again: nothing changes, and nothing is recorded twice
    let batch = service
        .set_detection_verdicts(
            &actor,
            &targets(tp_alert, &tp_ids),
            Some(Verdict::Fp),
            &rules,
        )
        .await
        .expect("writes");
    assert_eq!((batch.changed, batch.unchanged), (0, 3));
    assert_eq!(verdict_history(db, tp_alert).await.len(), 3);

    // None clears
    let batch = service
        .set_detection_verdicts(&actor, &targets(tp_alert, &tp_ids), None, &rules)
        .await
        .expect("clears");
    assert_eq!(batch.changed, 3);
    assert_eq!(stored_verdicts(db, tp_alert).await, BTreeSet::new());

    // a batch is bounded
    let many = vec![(tp_alert, 1); ace_service::MAX_VERDICT_TARGETS + 1];
    assert!(matches!(
        service
            .set_detection_verdicts(&actor, &many, None, &rules)
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
}

/// test_store.py's `test_a_failed_batch_writes_nothing`: the fourth write fails, and the three before it go.
#[tokio::test]
async fn a_failed_batch_writes_nothing() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let (first, first_ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    let (second, second_ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    let mut all = targets(first, &first_ids);
    all.extend(targets(second, &second_ids));
    // the batch writes in (alert, id) order, so the fourth is the first detection of the later alert
    let mut ordered = all.clone();
    ordered.sort();
    let fourth = ordered[3].1;
    // the id is a number this test read, so it can't inject anything
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE analysis.detection_verdict_history
         ADD CONSTRAINT broken CHECK (detection_id <> {fourth}) NOT VALID"
    )))
    .execute(db.pool())
    .await
    .expect("breaks the fourth write");
    service
        .set_detection_verdicts(&actor, &all, Some(Verdict::Fp), &BatchRules::default())
        .await
        .expect_err("fails");
    for root in [first, second] {
        assert_eq!(stored_verdicts(db, root).await, BTreeSet::new());
        assert_eq!(verdict_history(db, root).await, []);
    }
}

/// test_store.py's `test_only_source_never_overwrites_a_verdict_set_meanwhile`.
#[tokio::test]
async fn only_source_never_overwrites_a_verdict_set_meanwhile() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let (root, ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    // the caller read the three as unconfirmed; one was marked as noise before the batch locked it
    service
        .set_detection_verdict(&actor, root, ids[0], Verdict::Fp)
        .await
        .expect("sets");
    let rules = BatchRules {
        only_source: Some(VerdictSource::InheritedMulti),
        ..BatchRules::default()
    };
    let batch = service
        .set_detection_verdicts(&actor, &targets(root, &ids), Some(Verdict::Tp), &rules)
        .await
        .expect("writes");
    assert_eq!(batch.changed, 2);
    let skipped: Vec<_> = batch
        .skipped
        .iter()
        .map(|s| (s.detection, s.cause, s.reason.clone()))
        .collect();
    assert_eq!(
        skipped,
        [(
            ids[0],
            SkipCause::Source,
            "its verdict source is explicit, not inherited_multi".to_owned()
        )]
    );
    assert!(
        stored_verdicts(db, root)
            .await
            .contains(&(ids[0], "fp".to_owned()))
    );
}

/// test_store.py's `test_a_refused_cause_fails_the_whole_batch`, with the alert's disposition as the cause,
/// since ace-rs has no detection that predates detection identity (the module's docs).
#[tokio::test]
async fn a_refused_cause_fails_the_whole_batch() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    let (root, ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    let (open, open_ids) = verdict_alert(db, &MULTI[..1], None).await;
    let mut all = targets(root, &ids);
    all.extend(targets(open, &open_ids));
    let refuse = BatchRules {
        refuse: BTreeSet::from([SkipCause::Alert]),
        ..BatchRules::default()
    };
    conflict(
        service
            .set_detection_verdicts(&actor, &all, Some(Verdict::Fp), &refuse)
            .await,
    );
    assert_eq!(stored_verdicts(db, root).await, BTreeSet::new());
    let batch = service
        .set_detection_verdicts(&actor, &all, Some(Verdict::Fp), &BatchRules::default())
        .await
        .expect("writes");
    assert_eq!(batch.changed, 3);
    let skipped: Vec<_> = batch
        .skipped
        .iter()
        .map(|s| (s.detection, s.cause))
        .collect();
    assert_eq!(skipped, [(open_ids[0], SkipCause::Alert)]);
}

/// The detection points screen's verdict filters, each and its inverse, the alert list's Unconfirmed
/// Detections, and `changed_since` catching a verdict's change.
#[tokio::test]
async fn verdict_filters_match_what_they_say() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let actor = admin(db).await;
    // a multi-signature TP alert with one detection marked FP, an FP alert and an open one
    let (multi, multi_ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    let (fp, fp_ids) = verdict_alert(db, &MULTI[..1], Some("FALSE_POSITIVE")).await;
    let (open, open_ids) = verdict_alert(db, &MULTI[..1], None).await;
    let before = Utc::now();
    service
        .set_detection_verdict(&actor, multi, multi_ids[0], Verdict::Fp)
        .await
        .expect("sets");
    let listed = |filters: Vec<FilterEntry>, changed_since: Option<chrono::DateTime<Utc>>| {
        let service = &service;
        let actor = &actor;
        async move {
            let filter = DetectionPointFilter {
                filters,
                changed_since,
                ..DetectionPointFilter::default()
            };
            let ids: BTreeSet<i64> = service
                .detection_points(actor, &filter, None, None)
                .await
                .expect("lists")
                .detections
                .into_iter()
                .map(|d| d.id)
                .collect();
            let count = service
                .detection_point_count(actor, &filter, 100)
                .await
                .expect("counts");
            assert_eq!(count, ids.len() as i64, "{filter:?}");
            ids
        }
    };
    let every: BTreeSet<i64> = multi_ids
        .iter()
        .chain(&fp_ids)
        .chain(&open_ids)
        .copied()
        .collect();
    let set = |ids: &[i64]| ids.iter().copied().collect::<BTreeSet<_>>();
    for (name, values, matched) in [
        ("Verdict", vec!["TP"], set(&multi_ids[1..])),
        ("Verdict", vec!["fp"], set(&[multi_ids[0], fp_ids[0]])),
        ("Verdict", vec!["none"], set(&open_ids)),
        (
            "Verdict",
            vec!["fp", "none"],
            set(&[multi_ids[0], fp_ids[0], open_ids[0]]),
        ),
        ("Source", vec!["explicit"], set(&multi_ids[..1])),
        ("Source", vec!["inherited_multi"], set(&multi_ids[1..])),
        ("Source", vec!["inherited_single"], set(&fp_ids)),
        ("Has Override", vec!["true"], set(&multi_ids[..1])),
        (
            "Has Override",
            vec!["false"],
            &every - &set(&multi_ids[..1]),
        ),
        ("Has Override", vec!["true", "false"], every.clone()),
    ] {
        assert_eq!(
            listed(vec![text(name, false, &values)], None).await,
            matched,
            "{name} {values:?}"
        );
        let inverted = listed(vec![text(name, true, &values)], None).await;
        let expected = if values.len() == 2 && name == "Has Override" {
            // ace3's: both values match everything, so the inverse matches nothing
            BTreeSet::new()
        } else {
            &every - &matched
        };
        assert_eq!(inverted, expected, "!{name} {values:?}");
    }
    assert!(matches!(
        service
            .detection_point_count(
                &actor,
                &filtered_points(vec![text("Verdict", false, &["maybe"])]),
                10
            )
            .await,
        Err(ServiceError::InvalidRequest(_))
    ));
    // changed_since: a verdict's change counts, and so does a disposition
    assert_eq!(listed(Vec::new(), Some(Utc::now())).await, BTreeSet::new());
    let since = Utc::now();
    service
        .clear_detection_verdict(&actor, multi, multi_ids[0])
        .await
        .expect("clears");
    assert_eq!(
        listed(Vec::new(), Some(since)).await,
        set(&multi_ids[..1]),
        "a cleared verdict has only its history to say so"
    );
    let since = Utc::now();
    service
        .disposition(&actor, open, "DELIVERY", None, None)
        .await
        .expect("dispositions");
    assert_eq!(listed(Vec::new(), Some(since)).await, set(&open_ids));
    assert!(
        listed(Vec::new(), Some(before))
            .await
            .is_superset(&set(&multi_ids[..1]))
    );

    // the alert list's Unconfirmed Detections: the multi-signature alert has two
    let alerts = |values: &[&str], inverted: bool| {
        let service = &service;
        let actor = &actor;
        let filters = vec![text("Unconfirmed Detections", inverted, values)];
        async move {
            matching(service, actor, filters)
                .await
                .into_iter()
                .collect::<BTreeSet<_>>()
        }
    };
    let roots = BTreeSet::from([multi, fp, open]);
    assert_eq!(alerts(&["True"], false).await, BTreeSet::from([multi]));
    assert_eq!(alerts(&["false"], false).await, BTreeSet::from([fp, open]));
    assert_eq!(alerts(&["True", "False"], false).await, roots);
    assert_eq!(alerts(&["True"], true).await, BTreeSet::from([fp, open]));
    assert_eq!(alerts(&["False"], true).await, BTreeSet::from([multi]));
    service
        .confirm_detections(&actor, multi)
        .await
        .expect("confirms");
    assert_eq!(alerts(&["True"], false).await, BTreeSet::new());
}

fn filtered_points(filters: Vec<FilterEntry>) -> DetectionPointFilter {
    DetectionPointFilter {
        filters,
        ..DetectionPointFilter::default()
    }
}

pub(crate) async fn set_detection_verdict_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let (root, ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    service
        .set_detection_verdict(&actor, root, ids[0], Verdict::Fp)
        .await
        .expect("sets");
    let row = last_audit(db).await;
    let state = |verdict: Value| json!({"detection": ids[0], "alert": root, "signature_uuid": SIG_A, "verdict": verdict});
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "set_detection_verdict".to_owned(),
            target: ("detection".to_owned(), ids[0].to_string()),
            before: Some(state(Value::Null)),
            after: Some(state(json!("fp"))),
            details: json!({}),
        }
    );
    // what's stored already has no row
    let rows = audit_rows(db).await.len();
    service
        .set_detection_verdict(&actor, root, ids[0], Verdict::Fp)
        .await
        .expect("finds it");
    assert_eq!(audit_rows(db).await.len(), rows);
    row.action
}

pub(crate) async fn clear_detection_verdict_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let (root, ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    service
        .set_detection_verdict(&actor, root, ids[2], Verdict::Tp)
        .await
        .expect("sets");
    service
        .clear_detection_verdict(&actor, root, ids[2])
        .await
        .expect("clears");
    let row = last_audit(db).await;
    let state = |verdict: Value| json!({"detection": ids[2], "alert": root, "signature_uuid": SIG_B, "verdict": verdict});
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "clear_detection_verdict".to_owned(),
            target: ("detection".to_owned(), ids[2].to_string()),
            before: Some(state(json!("tp"))),
            after: Some(state(Value::Null)),
            details: json!({}),
        }
    );
    row.action
}

pub(crate) async fn set_detection_verdicts_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let (root, ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    let mut all = targets(root, &ids[..2]);
    all.push((root, i64::MAX));
    service
        .set_detection_verdicts(&actor, &all, Some(Verdict::Fp), &BatchRules::default())
        .await
        .expect("writes");
    let row = last_audit(db).await;
    let states = |verdict: Value| {
        json!({"verdicts": ids[..2].iter().map(|id| json!({
            "detection": id, "alert": root, "signature_uuid": SIG_A, "verdict": verdict,
        })).collect::<Vec<_>>()})
    };
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "set_detection_verdicts".to_owned(),
            target: ("detections".to_owned(), format!("{},{}", ids[0], ids[1])),
            before: Some(states(Value::Null)),
            after: Some(states(json!("fp"))),
            details: json!({"unchanged": 0, "skipped": 1}),
        }
    );
    row.action
}

pub(crate) async fn confirm_detections_records_its_row(db: &Db) -> String {
    let actor = admin(db).await;
    let service = service(db);
    let (root, ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    assert_eq!(
        service
            .confirm_detections(&actor, root)
            .await
            .expect("confirms"),
        3
    );
    let row = last_audit(db).await;
    let states = |verdict: Value| {
        json!({"verdicts": ids.iter().zip([SIG_A, SIG_A, SIG_B]).map(|(id, signature)| json!({
            "detection": id, "alert": root, "signature_uuid": signature, "verdict": verdict,
        })).collect::<Vec<_>>()})
    };
    assert_eq!(
        row,
        AuditRow {
            actor: boss_json(),
            action: "confirm_detections".to_owned(),
            target: ("root".to_owned(), root.to_string()),
            before: Some(states(Value::Null)),
            after: Some(states(json!("tp"))),
            details: json!({}),
        }
    );
    row.action
}

/// Every verdict write needs `alert:write`, as ace3's routes do: a reader is refused before anything is
/// read, with no row, and learns nothing of the alert.
#[tokio::test]
async fn verdict_writes_need_alert_write() {
    let test_db = TestDb::new().await;
    let db = test_db.db();
    let service = service(db);
    let (root, ids) = verdict_alert(db, MULTI, Some("DELIVERY")).await;
    let reader = Holder::User(UserId(Uuid::from_u128(0x7E1)));
    grant(db, &reader, "alert", "read", Effect::Allow).await;
    let reader = user(UserId(Uuid::from_u128(0x7E1)));
    let audits = audit_rows(db).await.len();
    for alert in [root, Uuid::nil()] {
        let refusals = [
            service
                .set_detection_verdict(&reader, alert, ids[0], Verdict::Fp)
                .await
                .map(|_| ()),
            service
                .clear_detection_verdict(&reader, alert, ids[0])
                .await
                .map(|_| ()),
            service
                .set_detection_verdicts(
                    &reader,
                    &targets(alert, &ids),
                    Some(Verdict::Fp),
                    &BatchRules::default(),
                )
                .await
                .map(|_| ()),
            service.confirm_detections(&reader, alert).await.map(|_| ()),
        ];
        for refused in refusals {
            assert!(
                matches!(
                    &refused,
                    Err(ServiceError::PermissionDenied { permission, .. }) if *permission == ALERT_WRITE
                ),
                "{refused:?}"
            );
        }
    }
    assert_eq!(audit_rows(db).await.len(), audits);
    assert_eq!(stored_verdicts(db, root).await, BTreeSet::new());
    assert_eq!(verdict_history(db, root).await, []);
    // the reader still reads them
    assert_eq!(verdict_rows(&service, &reader, root).await.len(), 3);
}
