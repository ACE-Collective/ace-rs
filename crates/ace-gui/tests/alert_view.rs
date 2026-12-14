use crate::common::*;

/// A result the analysis cache wrote in place of a task (PLAN.md decision 26) has a `cached` badge after
/// its summary, saying when the run it was kept from ended, as ace3's `from_cache_hit` and `cached_at`;
/// its page says the same above the details; a result a task made has neither.
#[test]
fn a_result_from_the_cache_says_so_and_when_it_ran() {
    let (mut tree, comments) = fixture_tree();
    let ran = chrono::DateTime::from_timestamp(1_790_000_000, 0).expect("a time");
    tree.observables[2].results[0].cached_at = Some(ran);
    let html = AlertTreeFragment {
        tree: tree_view(&tree, &comments, &ObservableActions::empty()),
    }
    .render()
    .expect("renders");
    let compact: String = html.lines().map(str::trim).collect();
    let line = r#"<li class="result" id="r11" data-module="rdap_analyzer"><a class="summary" href="/alerts/00000000-0000-0000-0000-000000005800/results/11" title="rdap_analyzer">rdap_analyzer</a> <span class="cached" title="From the analysis cache: the module's result from its run at 2026-09-21 14:13:20 UTC, not run again here">cached</span>"#;
    assert!(compact.contains(line), "{compact}");
    assert_eq!(compact.matches("class=\"cached\"").count(), 1, "{compact}");

    let layout = || Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/alerts/x");
    let page = ace_gui::alert::ResultPage::new(layout(), &tree, 11, &Views::builtin())
        .expect("the result")
        .render()
        .expect("renders");
    let compact: String = page.lines().map(str::trim).collect();
    let message = r#"<p class="cached-message"><span class="cached">cached</span> From the analysis cache: rdap_analyzer's result from its run at 2026-09-21 14:13:20 UTC, which this alert didn't run again.</p>"#;
    assert!(compact.contains(message), "{compact}");
    assert!(
        compact.find(message) < compact.find(r#"<div class="analysis-view">"#),
        "{compact}"
    );
    let page = ace_gui::alert::ResultPage::new(layout(), &tree, 10, &Views::builtin())
        .expect("the result")
        .render()
        .expect("renders");
    assert!(!page.contains("cached"), "{page}");
}

/// A failed analysis (ace3's `Analysis.error`, its 2b9fcd2c): a result whose module said it failed has
/// an `error` badge with the reason as its title, and the reason beside it when it has no summary; a
/// module whose task failed without a result is listed under its observable; and the result's page
/// shows the reason above the details. All of it is a module's text, so all of it is escaped.
#[test]
fn a_failed_analysis_has_a_badge_its_reason_and_its_place_under_the_observable() {
    let (mut tree, comments) = fixture_tree();
    let hostile = "exited 2: <img src=x onerror=alert(1)>";
    // the email's result has a summary, so the badge alone; the IP's has none, so the reason too
    tree.observables[0].results[0].error = Some(hostile.to_owned());
    let long = format!("{}<b>", "x".repeat(250));
    tree.observables[2].results[0].error = Some(long.clone());
    // on the fqdn: one module killed at its deadline, and one that recorded no reason
    tree.observables[3].failed = Some(vec![
        ace_service::FailedModule {
            module: "fqdn_analyzer".to_owned(),
            error: Some("the task ran past its <deadline>".to_owned()),
            task: 7,
        },
        ace_service::FailedModule {
            module: "nrd_analyzer".to_owned(),
            error: None,
            task: 8,
        },
    ]);
    let view = tree_view(&tree, &comments, &ObservableActions::empty());
    let html = AlertTreeFragment { tree: view }.render().expect("renders");
    let compact: String = html.lines().map(str::trim).collect();
    let escaped = "exited 2: &#60;img src=x onerror=alert(1)&#62;";
    let order = [
        // a summary says why already: the badge, whose title is the whole reason
        format!(
            r#"<li class="result" id="r10" data-module="email_analyzer"><span class="failure" title="The analysis module failed: {escaped}">error</span><a class="summary" href="/alerts/00000000-0000-0000-0000-000000005800/results/10" title="email_analyzer">Email &#60;b&#62;Analysis&#60;/b&#62;</a> <span class="tag">"#
        ),
        // no summary: the module's name, and the reason, cut to 200 characters
        format!(
            r#"<li class="result" id="r11" data-module="rdap_analyzer"><span class="failure" title="The analysis module failed: {}&#60;b&#62;">error</span><a class="summary" href="/alerts/00000000-0000-0000-0000-000000005800/results/11" title="rdap_analyzer">rdap_analyzer</a> <span class="failure-reason">{}…</span>"#,
            "x".repeat(250),
            "x".repeat(199)
        ),
        // the modules that failed on the fqdn without a result, under it
        r#"<li class="observable" id="o4"><b class="type">fqdn</b> : <span class="value">evil.example.com&#39;&#62;&#60;img src=x&#62;</span><ul><li class="result failed" data-module="fqdn_analyzer"><span class="failure" title="The analysis module failed: the task ran past its &#60;deadline&#62;">error</span><span class="module">fqdn_analyzer</span> <span class="failure-reason">the task ran past its &#60;deadline&#62;</span></li><li class="result failed" data-module="nrd_analyzer"><span class="failure" title="The analysis module failed: the analysis module failed">error</span><span class="module">nrd_analyzer</span> <span class="failure-reason">the analysis module failed</span></li></ul></li>"#.to_owned(),
    ];
    let mut at = 0;
    for part in &order {
        let found = compact[at..]
            .find(part.as_str())
            .unwrap_or_else(|| panic!("{part}\nisn't after byte {at} of\n{compact}"));
        at += found + part.len();
    }
    assert_eq!(
        compact.matches("<li").count(),
        compact.matches("</li>").count()
    );
    assert_eq!(
        compact.matches("<ul").count(),
        compact.matches("</ul>").count()
    );
    for raw in ["<img src=x onerror", "<deadline>", "x<b>"] {
        assert!(!html.contains(raw), "{raw} unescaped in {html}");
    }
    // a result that didn't fail has no badge, and an observable nothing failed on no such line
    let (clean, comments) = fixture_tree();
    let html = AlertTreeFragment {
        tree: tree_view(&clean, &comments, &ObservableActions::empty()),
    }
    .render()
    .expect("renders");
    assert!(!html.contains("failure"), "{html}");

    // the result's page: the reason above the details, whole, and none on a result that didn't fail
    let layout = || Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/alerts/x");
    let page = ace_gui::alert::ResultPage::new(layout(), &tree, 11, &Views::builtin())
        .expect("the result")
        .render()
        .expect("renders");
    let compact: String = page.lines().map(str::trim).collect();
    let message = format!(
        r#"<p class="warning failure-message" role="alert"><b>rdap_analyzer failed:</b> <span class="failure-text">{}&#60;b&#62;</span></p>"#,
        "x".repeat(250)
    );
    assert!(compact.contains(&message), "{compact}");
    assert!(
        compact.find(&message) < compact.find(r#"<div class="analysis-view">"#),
        "the reason comes before the details: {compact}"
    );
    assert!(!page.contains("x<b>"), "{page}");
    let page = ace_gui::alert::ResultPage::new(layout(), &clean, 11, &Views::builtin())
        .expect("the result")
        .render()
        .expect("renders");
    assert!(!page.contains("failure-message"), "{page}");
}

/// PLAN.md 5.8's Done check, its first part: the view function, called directly, draws a fixture tree as
/// ace3's walk does, with each module's text escaped and a display type in place of the type's name.
#[test]
fn the_view_function_draws_a_fixture_tree() {
    let (mut tree, comments) = fixture_tree();
    // Two paths from the email result share one line. The IP result keeps its reference.
    tree.additions.push(Addition {
        result: 10,
        observable: 2,
    });
    let view = tree_view(&tree, &comments, &ObservableActions::empty());
    let html = AlertTreeFragment { tree: view.clone() }
        .render()
        .expect("renders");
    let compact: String = html.lines().map(str::trim).collect();
    // the shape: the email at the top, its result, what that added, a jump back to the email, and the
    // IP's result with the fqdn and a reference to the sender, which has no analysis to jump to
    let order = [
        r#"<div id="alert-tree" class="tree">"#,
        r#"<li class="observable" id="o1"><b class="type">file</b> : <span class="value">email.rfc822</span>"#,
        r#"<li class="result" id="r10" data-module="email_analyzer"><a class="summary" href="/alerts/00000000-0000-0000-0000-000000005800/results/10" title="email_analyzer">Email &#60;b&#62;Analysis&#60;/b&#62;</a> <span class="tag">x&#34;onmouseover=&#34;y</span>"#,
        r#"<li class="observable" id="o2"><b class="type">Mail From (email_from)</b> : <span class="value">a@example.com</span> <span class="detection" title="a known &#60;bad&#62; sender">detection: a known &#60;bad&#62; sender</span> <span class="tag">&#60;script&#62;alert(1)&#60;/script&#62;</span></li>"#,
        r#"<li class="observable" id="o3"><b class="type">Source IP (ip)</b> : <span class="value">192.0.2.10</span>"#,
        r#"<li class="comment"><span class="author">Alice &#60;A&#62;</span> <span class="time">2026-10-26 07:33:20 UTC</span>: seen &#60;/li&#62;&#60;li&#62;before</li>"#,
        r#"<li class="result" id="r11" data-module="rdap_analyzer"><a class="summary" href="/alerts/00000000-0000-0000-0000-000000005800/results/11" title="rdap_analyzer">rdap_analyzer</a>"#,
        r#"<li class="observable" id="o4"><b class="type">fqdn</b> : <span class="value">evil.example.com&#39;&#62;&#60;img src=x&#62;</span></li>"#,
        r#"<li class="observable"><b class="type">Mail From (email_from)</b> : <span class="value">a@example.com</span>"#,
        r##"<li class="observable"><b class="type">file</b> : <span class="value">email.rfc822</span><ul><li class="jump"><a href="#o1">Jump To Analysis</a></li></ul></li>"##,
    ];
    let mut at = 0;
    for part in order {
        let found = compact[at..]
            .find(part)
            .unwrap_or_else(|| panic!("{part}\nisn't after byte {at} of\n{compact}"));
        at += found + part.len();
    }
    assert_eq!(compact.matches("a@example.com").count(), 2);
    assert_eq!(
        compact.matches(r#"id="o1""#).count(),
        1,
        "one place in full"
    );
    assert_eq!(
        compact.matches("<li").count(),
        compact.matches("</li>").count()
    );
    assert_eq!(
        compact.matches("<ul").count(),
        compact.matches("</ul>").count()
    );
    for raw in [
        "<b>Analysis",
        "<script>",
        "<img",
        "<bad>",
        "</li><li>before",
        "<A>",
    ] {
        assert!(!html.contains(raw), "{raw} unescaped in {html}");
    }

    // The page around it, with its details, its section and the stream it starts.
    let open = AlertPage::new(
        Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/alerts/x"),
        &tree,
        &comments,
        &ObservableActions::empty(),
        &std::collections::BTreeMap::new(),
    )
    .expect("a page");
    let version = open.version.clone();
    assert_eq!(version.len(), 16);
    // the page starts at the branches that carry a detection (the UI direction of 2026-11-15), so
    // its version is that tree's, and the whole tree's is another
    let branches = tree_view_in(
        &tree,
        &comments,
        &ObservableActions::empty(),
        TreeMode::Detections,
    );
    assert_eq!(
        AlertTreeFragment { tree: branches }
            .render_versioned()
            .expect("renders")
            .1,
        version,
        "the page's version is its tree's"
    );
    assert_ne!(
        AlertTreeFragment { tree: view }
            .render_versioned()
            .expect("renders")
            .1,
        version
    );
    let page = open.render().expect("renders");
    assert!(page.contains(&format!(
        r#"<section class="alert" data-init="@get('/alerts/{}/live?v={version}&amp;w=&amp;workspace=classic&amp;o=')">"#,
        tree.alert.summary.id
    )));
    // the ownership notice's place, empty and hidden until the stream fills it
    assert!(
        page.contains(r#"<p id="owner-notice" hidden></p>"#),
        "{page}"
    );
    assert!(
        page.contains("<h1>&#60;i&#62;Phish&#60;/i&#62;</h1>"),
        "{page}"
    );
    // a secondary section starts collapsed, with a line saying what it holds
    assert!(
        page.contains(r#"<details class="section" data-section-id="alert_details">"#),
        "{page}"
    );
    assert!(
        page.contains(
            r#"<summary>Alert Details <span class="hint">correlation mode · 4 observables · 1 detections · event time 2026-10-26 07:33:20 UTC (event)</span></summary>"#
        ),
        "{page}"
    );
    assert!(page.contains("Collapsed by default"));
    assert!(page.contains("<th>Submitted by</th><td>&#60;the submitter&#62;</td>"));
    // the alert's queue is among its details, as ace3's alert.html has it (PLAN.md 7.13), as text
    assert!(
        page.contains("<th>Queue</th><td>&#60;q&#62;ueue &#38; &#34;co&#34;</td>"),
        "{page}"
    );
    assert!(page.contains(r#"<div id="alert-tree" class="tree">"#));
    assert!(
        !page.contains("style="),
        "no inline style, which the policy refuses"
    );
    assert!(!page.contains("<script>"), "no inline script");
    // the viewer's pin opens it
    let pinned = AlertPage::new(
        Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/alerts/x"),
        &tree,
        &comments,
        &ObservableActions::empty(),
        &[("alert_details".to_owned(), true)].into_iter().collect(),
    )
    .expect("a page")
    .render()
    .expect("renders");
    assert!(pinned.contains(r#"<details class="section" data-section-id="alert_details" open>"#));
    assert!(pinned.contains("Open by default"));
}

/// Opening an investigation borrows the tree fragment to compute its version instead of cloning the
/// tree lines, and keeps the same version and rendered markup.
#[test]
fn opening_an_investigation_versions_the_tree_without_cloning_it() {
    use std::cell::Cell;

    use ace_gui::workspace::{Investigation, Workspace};

    thread_local! {
        static VERSIONED_LINES_PTR: Cell<usize> = const { Cell::new(0) };
    }

    const TRACKING: Workspace = Workspace {
        id: "tracking",
        name: "Tracking",
        version: 1,
        stylesheet: None,
        queue: None,
        preview: None,
        investigation: Some(Investigation {
            tree: |fragment| {
                VERSIONED_LINES_PTR.with(|ptr| ptr.set(fragment.tree.lines.as_ptr() as usize));
                fragment.render()
            },
            ..Investigation::CLASSIC
        }),
    };

    let (tree, comments) = fixture_tree();
    for (mode, option) in [
        (TreeMode::Detections, None),
        (TreeMode::Full, Some(TreeMode::Full)),
    ] {
        VERSIONED_LINES_PTR.with(|ptr| ptr.set(0));
        let mut layout = Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/alerts/x");
        layout.renderer = Some(&TRACKING);
        let page = AlertPage::with(
            layout,
            &tree,
            &comments,
            &ObservableActions::empty(),
            &std::collections::BTreeMap::new(),
            PageOptions {
                tree: option,
                ..PageOptions::default()
            },
        )
        .expect("a page");

        assert!(!page.tree.lines.is_empty(), "fixture draws lines");
        let rendered_ptr = VERSIONED_LINES_PTR.with(Cell::get);
        assert_eq!(
            rendered_ptr,
            page.tree.lines.as_ptr() as usize,
            "versioning borrowed the page's tree instead of a clone ({mode:?})"
        );
        let (expected_html, expected_version) = AlertTreeFragment {
            tree: tree_view_in(&tree, &comments, &ObservableActions::empty(), mode),
        }
        .render_versioned()
        .expect("renders");
        assert_eq!(page.version, expected_version);
        let page_html = page.render().expect("renders page");
        assert!(page_html.contains(&expected_html));
    }
}

/// PLAN.md 7.6: what the core's hooks did shows as ace3's alert page shows it: the alert's own
/// detections, the Observable Modifier Rules card with what a rule's `ignore` took out, a display value,
/// and an ignored observable left out of the tree, each module's text escaped.
#[test]
fn the_alert_shows_what_the_hooks_did() {
    let (mut tree, comments) = fixture_tree();
    tree.root_detections.push(AlertDetection {
        description: "tag <phish> is configured to be alertable".to_owned(),
        details: None,
        module: None,
    });
    let rule = |name: &str, uuid: &str, actions: serde_json::Value| serde_json::json!({"name": name, "uuid": uuid, "actions_applied": actions});
    let mut modifier = module_result(20, "observable_modifier", Some("Applied 1 rule(s)"));
    modifier.analysis_type = "observable_modifier_analysis".to_owned();
    modifier.details = serde_json::json!({"matched_rules": [
        rule("<b>hide</b>", "u1", serde_json::json!({"ignore": true})),
    ]});
    // the fqdn: hidden from the tree, and listed under the rule that hid it
    tree.observables[3].ignored = true;
    tree.observables[3].results.push(modifier.clone());
    // the IP: a display value, and a rule that only tagged it
    tree.observables[2].display_value = Some("the <bad> one".to_owned());
    let mut tagged = modifier;
    tagged.id = 21;
    tagged.details = serde_json::json!({"matched_rules": [
        rule("a tagger", "u2", serde_json::json!({"add_tags": ["x"], "set_display_value": "v"})),
    ]});
    tree.observables[2].results.push(tagged);
    let page = AlertPage::new(
        Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/alerts/x"),
        &tree,
        &comments,
        &ObservableActions::empty(),
        &std::collections::BTreeMap::new(),
    )
    .expect("a page");
    assert_eq!(page.ignored_count, 1);
    assert_eq!(
        page.modifier_rules
            .iter()
            .map(|r| (r.name.as_str(), r.observables, r.actions.as_str()))
            .collect::<Vec<_>>(),
        [
            ("<b>hide</b>", 1, "ignore"),
            ("a tagger", 1, "add_tags, set_display_value")
        ],
        "a rule that ignored something first"
    );
    let html = page.render().expect("renders");
    let compact: String = html.lines().map(str::trim).collect();
    assert!(
        compact.contains("detection: tag &#60;phish&#62; is configured to be alertable"),
        "{compact}"
    );
    assert!(
        compact
            .contains("Observable Modifier Rules (2 rules) <span class=\"badge\">1 ignored</span>")
    );
    assert!(compact.contains("&#60;b&#62;hide&#60;/b&#62;"));
    assert!(compact.contains("hidden from the analysis tree"));
    assert!(
        compact.contains(r#"<span class="value">the &#60;bad&#62; one (192.0.2.10)</span>"#),
        "{compact}"
    );
    assert!(
        !compact.contains(r#"id="o4""#),
        "an ignored observable isn't drawn in the tree"
    );
    assert!(!html.contains("<b>hide") && !html.contains("<bad>") && !html.contains("<phish>"));
    assert!(!html.contains("style="));
}

/// The owner's UI direction of 2026-11-15: the page leads with what decides the alert, its secondary
/// sections are collapsed, and its tree starts at the branches that carry a detection, with the whole
/// tree a link or a pin away and nothing removed.
#[test]
fn the_alert_page_leads_with_what_decides_the_alert() {
    let (tree, comments) = fixture_tree();
    let id = tree.alert.summary.id;
    let layout = || Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/alerts/x");
    let none = std::collections::BTreeMap::new();
    let page = AlertPage::new(
        layout(),
        &tree,
        &comments,
        &ObservableActions::empty(),
        &none,
    )
    .expect("a page");
    assert_eq!(
        page.fired
            .iter()
            .map(|f| (f.description.as_str(), f.on.as_str(), f.others))
            .collect::<Vec<_>>(),
        [("a known <bad> sender", "email_from: a@example.com", 0)]
    );
    assert!(!page.tree.full && page.tree.prunable);
    assert_eq!((page.tree.shown, page.tree.total), (3, 4));
    let html = drawn_safely(&page);
    let compact: String = html.lines().map(str::trim).collect();
    // the order of the page: the title, what it is and whose, what fired, the key observables, the
    // collapsed details, the tree
    let order = [
        "<h1>&#60;i&#62;Phish&#60;/i&#62;</h1>",
        r#"<dt>Disposition</dt><dd><span class="badge disposition-"#,
        r#"<dt>Owner</dt><dd><span class="muted">nobody</span></dd>"#,
        "<dt>Queue</dt><dd>&#60;q&#62;ueue &#38; &#34;co&#34;</dd>",
        r#"<h2 id="fired-title">What fired</h2>"#,
        r#"<span class="fired-what">a known &#60;bad&#62; sender</span>"#,
        "on email_from: a@example.com",
        r#"<h2 id="type-summary-title">Key observables</h2>"#,
        &format!(
            r#"<b class="type">Mail From (email_from)</b> <a class="value" href="/alerts/{id}?tree=full#o2">a@example.com</a> <span class="badge tone-bad">1 detection</span>"#
        ),
        &format!(
            r#"<b class="type">file</b> <a class="value" href="/alerts/{id}?tree=full#o1">email.rfc822</a>"#
        ),
        r#"<details class="section" data-section-id="alert_details">"#,
        r#"<section class="overview" id="analysis">"#,
        r##"<p class="tree-scope">The branches with a detection: 3 of 4 observables. <a href="?tree=full#analysis">Show the whole tree</a></p>"##,
        r#"<li class="observable" id="o1">"#,
        r#"<li class="observable" id="o2">"#,
        "Detections only by default",
    ];
    let mut at = 0;
    for part in order {
        let found = compact[at..]
            .find(part)
            .unwrap_or_else(|| panic!("{part}\nisn't after byte {at} of\n{compact}"));
        at += found + part.len();
    }
    // the branches: the email, its result, the sender with the detection, and the IP whose result
    // names the sender again; the fqdn carries nothing and leads to nothing
    assert!(compact.contains(r#"id="o3""#) && compact.contains(r#"id="r11""#));
    assert!(!compact.contains(r#"id="o4""#), "{compact}");
    assert!(!compact.contains(" open>"), "no section starts open");
    assert!(
        !compact.contains("t=full"),
        "the stream follows the page's tree"
    );

    // nothing is removed: the whole tree is a link away, and says how to come back
    let whole = drawn_safely(
        &AlertPage::with(
            layout(),
            &tree,
            &comments,
            &ObservableActions::empty(),
            &none,
            PageOptions {
                tree: Some(TreeMode::Full),
                ..PageOptions::default()
            },
        )
        .expect("a page"),
    );
    let whole: String = whole.lines().map(str::trim).collect();
    assert!(whole.contains(r#"id="o4""#), "{whole}");
    assert!(
        whole.contains(
            r##"<p class="tree-scope">The whole tree, 4 observables. <a href="?tree=detections#analysis">Show only the branches with a detection</a></p>"##
        ),
        "{whole}"
    );
    assert!(
        whole.contains("&amp;o=&#38;t=full')\">"),
        "the stream is told which tree the page drew: {whole}"
    );
    // or a pin away: the viewer's choice for every alert, which a page's own link still overrides
    let pinned: std::collections::BTreeMap<String, bool> =
        [("analysis_tree".to_owned(), true)].into_iter().collect();
    let by_pin = AlertPage::new(
        layout(),
        &tree,
        &comments,
        &ObservableActions::empty(),
        &pinned,
    )
    .expect("a page");
    assert!(by_pin.tree.full);
    assert!(drawn_safely(&by_pin).contains("Whole tree by default"));
    let asked = AlertPage::with(
        layout(),
        &tree,
        &comments,
        &ObservableActions::empty(),
        &pinned,
        PageOptions {
            tree: Some(TreeMode::Detections),
            ..PageOptions::default()
        },
    )
    .expect("a page");
    assert!(!asked.tree.full);

    // a tree with no detection on any observable is drawn whole, with nothing to choose
    let mut plain = tree.clone();
    for observable in &mut plain.observables {
        observable.detections.clear();
    }
    let plain = AlertPage::new(
        layout(),
        &plain,
        &comments,
        &ObservableActions::empty(),
        &none,
    )
    .expect("a page");
    assert!(plain.tree.full && !plain.tree.prunable && plain.fired.is_empty());
    let plain = drawn_safely(&plain);
    assert!(plain.contains(r#"id="o4""#) && !plain.contains("tree-scope"));
    assert!(plain.contains("No detection is recorded on this alert."));
    assert!(!plain.contains("Detections only by default"));
}

/// A site's summary for one kind of hunt, as `ace_app::App::alert_summary` registers one.
#[derive(Template)]
#[template(
    source = r#"<section class="type-summary cloud-summary">{{ note }}</section>"#,
    ext = "html"
)]
struct CloudSummaryView<'a> {
    note: &'a str,
}

struct CloudSummary;

impl ace_gui::AlertSummary for CloudSummary {
    const ALERT_TYPE: &'static str = "hunter - splunk - aws";
    type View<'a> = CloudSummaryView<'a>;

    fn view<'a>(alert: &ace_gui::SummaryInput<'a>) -> Option<CloudSummaryView<'a>> {
        alert.origin["details"]["note"]
            .as_str()
            .map(|note| CloudSummaryView { note })
    }
}

/// The page's summary is chosen by the alert's type, its origin's `alert_type`, as ace3 chooses a
/// template (`GUIAlertPresenter.template_path`): a mailbox alert's email, a hunt alert's hunt, a
/// site's own for the types it names, and the key observables for everything else. Each draws what
/// the submitter and the modules wrote as text.
#[test]
fn an_alert_s_summary_is_chosen_by_its_type() {
    let builtin = ace_gui::AlertSummaries::builtin();
    assert_eq!(builtin.types().collect::<Vec<_>>(), ["hunter", "mailbox"]);
    for (alert_type, chosen) in [
        ("mailbox", Some("mailbox")),
        ("hunter", Some("hunter")),
        ("hunter - splunk - v2", Some("hunter")),
        ("hunter - splunk - aws - prod", Some("hunter")),
        // a type is matched at its ` - ` parts, not by its letters
        ("hunters - splunk", None),
        ("mailboxes", None),
        ("manual", None),
        ("", None),
    ] {
        assert_eq!(builtin.chosen(alert_type), chosen, "{alert_type}");
    }
    let site = builtin
        .clone()
        .with(ace_gui::SummaryEntry::of::<CloudSummary>());
    assert_eq!(
        site.chosen("hunter - splunk - aws - prod"),
        Some("hunter - splunk - aws"),
        "the longest registered type"
    );
    assert_eq!(site.chosen("hunter - splunk - gcp"), Some("hunter"));

    let (fixture, comments) = fixture_tree();
    let id = fixture.alert.summary.id;
    let page_of = |tree: &AlertTree, options: PageOptions<'_>| {
        let html = drawn_safely(
            &AlertPage::with(
                Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/alerts/x"),
                tree,
                &comments,
                &ObservableActions::empty(),
                &std::collections::BTreeMap::new(),
                options,
            )
            .expect("a page"),
        );
        html.lines().map(str::trim).collect::<Vec<_>>().join("")
    };

    // no type: the default
    let default = page_of(&fixture, PageOptions::default());
    assert!(default.contains(r#"<h2 id="type-summary-title">Key observables</h2>"#));
    assert!(!default.contains("<dt>Type</dt>"));

    // a mailbox alert: the email, from what the mailbox module merged into the root's origin
    let mut mail = fixture.clone();
    mail.origin = serde_json::json!({"alert_type": "mailbox", "details": {"email": {
        "from": "\"<b>Billing</b>\" <billing@example.net>",
        "env_mail_from": "bounce@example.net",
        "to": ["pat@example.com"],
        "env_rcpt_to": ["pat@example.com", "sam@example.com"],
        "subject": "=?utf-8?q?raw?=",
        "decoded_subject": "<script>alert(1)</script> invoice",
        "message-id": " <m1@example.net> ",
        "spf_result": "pass",
        "dmarc_result": "fail",
        "authentication_failed": true,
        "headers": [["Date", "Mon, 26 Oct 2026 07:00:00 +0000"], ["X-<i>", "v</pre><b>"]],
        "log_entry": {
            "attachment_names": ["<img src=x>.html", "b.pdf"],
            "attachment_types": ["text/html"],
            "attachment_sizes": [10],
        },
    }}});
    // the email's result, and the body among the files it added
    mail.observables[0].results[0].analysis_type = "email_analysis".to_owned();
    let mut body = observable(5, "file", "b0");
    body.files.push(AlertFile {
        path: "email.rfc822.unknown_text_html_000.html".to_owned(),
        yara_meta: Vec::new(),
        role: None,
    });
    mail.observables.push(body);
    mail.additions.push(ace_service::Addition {
        result: 10,
        observable: 5,
    });
    let target = |recipient: &str, sources: &[&str]| ace_service::TargetCoverage {
        target: format!("<m1@example.net>|{recipient}"),
        sources: sources.iter().map(|s| (*s).to_owned()).collect(),
        failed: false,
        pending: false,
        remediating: false,
        not_found: false,
        attempted: !sources.is_empty(),
        undelivered: None,
        not_delivered: false,
    };
    let coverage = ace_service::RemediationTimeline {
        coverage: ace_service::Coverage {
            targets: vec![
                target("pat@example.com", &["ACE"]),
                target("<u>sam</u>@example.com", &[]),
            ],
        },
        ..ace_service::RemediationTimeline::default()
    };
    let page = page_of(
        &mail,
        PageOptions {
            remediation: Some(&coverage),
            ..PageOptions::default()
        },
    );
    contains_all(
        &page,
        &[
            r#"<section class="type-summary email-summary" aria-labelledby="type-summary-title">"#,
            r#"<p class="summary-lead">&#60;script&#62;alert(1)&#60;/script&#62; invoice</p>"#,
            r#"<span class="badge tone-bad">authentication failed</span>"#,
            r#"<span class="badge tone-ok">SPF: pass</span>"#,
            r#"<span class="badge tone-warn">DMARC: fail</span>"#,
            "<dt>From</dt><dd>&#34;&#60;b&#62;Billing&#60;/b&#62;&#34; &#60;billing@example.net&#62;</dd>",
            "<dt>Envelope sender</dt><dd>bounce@example.net</dd>",
            "<dt>To</dt><dd>pat@example.com</dd>",
            "<dt>Delivered to</dt><dd>pat@example.com, sam@example.com</dd>",
            "<dt>Date</dt><dd>Mon, 26 Oct 2026 07:00:00 +0000</dd>",
            "<dt>Message-ID</dt><dd>&#60;m1@example.net&#62;</dd>",
            &format!(
                r#"<dt>Body</dt><dd><a href="/alerts/{id}?tree=full#o5">email.rfc822.unknown_text_html_000.html</a>"#
            ),
            r#"<li>&#60;img src=x&#62;.html <span class="muted">text/html</span> <span class="muted">10 bytes</span></li>"#,
            "<li>b.pdf</li>",
            r#"<li>pat@example.com <span class="badge coverage-remediated">remediated</span> <span class="muted">by ACE</span></li>"#,
            r#"<li>&#60;u&#62;sam&#60;/u&#62;@example.com <span class="badge coverage-unremediated">not attempted</span></li>"#,
            &format!(r#"<a href="/remediations/targets?alert={id}">Remediation targets</a>"#),
            "X-&#60;i&#62;: v&#60;/pre&#62;&#60;b&#62;",
            // the header and the details say the type, and the alert's remediation has its panel
            "<dt>Type</dt><dd>mailbox</dd>",
            "<th>Alert type</th><td>mailbox</td>",
            r#"<details class="section remediation" id="remediation" data-section-id="remediation">"#,
        ],
    );
    assert!(!page.contains("Key observables"), "{page}");
    // a viewer who may not read remediation has the email, with no delivered copies and no panel
    let unread = page_of(&mail, PageOptions::default());
    assert!(
        unread.contains("email-summary")
            && !unread.contains("Delivered copies")
            && !unread.contains(r#"id="remediation""#),
        "{unread}"
    );
    // a mailbox alert with no email yet has the default
    let mut early = fixture.clone();
    early.origin = serde_json::json!({"alert_type": "mailbox"});
    assert!(page_of(&early, PageOptions::default()).contains("Key observables"));

    // a hunt alert: what the hunter submitted, the query with its window, and the matched event
    let mut hunt = fixture.clone();
    hunt.origin = serde_json::json!({
        "alert_type": "hunter - splunk - v2",
        "description": "<b>hunt</b>",
        "instructions": "look <i>here</i>",
        "tool": "hunter-splunk",
        "tool_instance": "splunk.example.com",
        "event_time": "2026-10-26T07:00:00+00:00",
        "event_time_source": "event",
        "queue": "default",
        "extensions": {"playbook_url": "https://wiki.example.com/playbook"},
        "details": {
            "search_link": "https://splunk.example.com/search?sid=1&x=<y>",
            "query": "search index=x earliest=10/26/2026:06:00:00 latest=10/26/2026:07:00:00 \"<script>\" | stats count",
            "events": [{"host": "<img src=x>", "n": 3, "list": ["a", "b"]}, {"host": "second"}],
        },
    });
    let page = page_of(&hunt, PageOptions::default());
    contains_all(
        &page,
        &[
            r#"<section class="type-summary hunt-summary" aria-labelledby="type-summary-title">"#,
            r#"<span class="muted">2 matched events</span>"#,
            r#"<p class="summary-note">look &#60;i&#62;here&#60;/i&#62;</p>"#,
            "<dt>Hunt</dt><dd>&#60;b&#62;hunt&#60;/b&#62;</dd>",
            "<dt>Alert type</dt><dd>hunter - splunk - v2</dd>",
            "<dt>Searched</dt><dd>hunter-splunk at splunk.example.com</dd>",
            "<dt>Event time</dt><dd>2026-10-26T07:00:00+00:00 (event)</dd>",
            "<dt>Time window</dt><dd><code>earliest=10/26/2026:06:00:00 latest=10/26/2026:07:00:00</code></dd>",
            r#"<a href="https://splunk.example.com/search?sid=1&#38;x=&#60;y&#62;" rel="noopener noreferrer" target="_blank">Open the search</a>"#,
            "&#34;&#60;script&#62;&#34; | stats count</pre>",
            "<dt>host</dt><dd>&#60;img src=x&#62;</dd>",
            "<dt>list</dt><dd>a, b</dd>",
            "<dt>n</dt><dd>3</dd>",
            "<summary>All 2 events</summary>",
        ],
    );
    // the playbook URL is kept but not shown, as ace3's alert page stopped showing it
    assert!(
        !page.contains("Playbook") && !page.contains("wiki.example.com"),
        "{page}"
    );
    assert!(!page.contains("Key observables"), "{page}");
    // an origin that names a hunter's type but holds neither a query nor an event has the default
    let mut thin = fixture.clone();
    thin.origin = serde_json::json!({"alert_type": "hunter - splunk", "tool": "hunter"});
    let thin = page_of(&thin, PageOptions::default());
    assert!(thin.contains("Key observables") && !thin.contains("hunt-summary"));

    // a site's summary takes the alerts of its type, and only those; an alert it has nothing to say
    // about has the default
    let mut cloud = hunt.clone();
    cloud.origin["alert_type"] = serde_json::json!("hunter - splunk - aws - prod");
    cloud.origin["details"]["note"] = serde_json::json!("<b>role</b> assumed");
    let options = || PageOptions {
        summaries: Some(&site),
        ..PageOptions::default()
    };
    let page = page_of(&cloud, options());
    assert!(
        page.contains(
            r#"<section class="type-summary cloud-summary">&#60;b&#62;role&#60;/b&#62; assumed</section>"#
        ) && !page.contains("hunt-summary"),
        "{page}"
    );
    assert!(page_of(&hunt, options()).contains("hunt-summary"));
    cloud.origin["details"]
        .as_object_mut()
        .expect("details")
        .remove("note");
    let page = page_of(&cloud, options());
    assert!(
        page.contains("Key observables") && !page.contains("cloud-summary"),
        "{page}"
    );
}

/// The page through the server: an alert's origin chooses its summary, a detection prunes its tree,
/// `?tree=full` draws the whole one, and each page's stream draws the tree its page did.
#[tokio::test]
async fn the_alert_page_reads_the_alert_s_type_and_draws_the_tree_asked_for() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let (root, fqdn) = splunk_alert(&stack).await;
    let db = stack.test_db.db().pool();
    sqlx::query("UPDATE analysis.roots SET origin = $2 WHERE id = $1")
        .bind(root)
        .bind(serde_json::json!({
            "alert_type": "hunter - splunk - proxy",
            "description": "Proxy <hunt>",
            "tool": "hunter-splunk",
            "tool_instance": "splunk.example.com",
            "details": {"query": "search index=proxy earliest=-1h latest=now", "events": [{"dest": "www.example.com"}]},
        }))
        .execute(db)
        .await
        .expect("an origin");
    sqlx::query(
        "INSERT INTO analysis.detections (root_id, observable_id, description) VALUES ($1, $2, $3)",
    )
    .bind(root)
    .bind(fqdn.0)
    .bind("hunt <Proxy> matched")
    .execute(db)
    .await
    .expect("a detection");
    let session = session_of(&stack, "alice").await;
    let page = |path: String| {
        let request = stack.get(&path).header("cookie", cookie(&session));
        async move {
            let response = request.send().await.expect("answered");
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            response.text().await.expect("a page")
        }
    };
    let start = page(format!("/alerts/{root}")).await;
    assert!(
        start.contains(r#"class="type-summary hunt-summary""#)
            && start.contains("<dt>Hunt</dt><dd>Proxy &#60;hunt&#62;</dd>")
            && start.contains("<dt>Time window</dt><dd><code>earliest=-1h latest=now</code></dd>")
            && start.contains("<dt>dest</dt><dd>www.example.com</dd>")
            && start.contains("<th>Alert type</th><td>hunter - splunk - proxy</td>")
            && start.contains("<th>Instance</th><td>splunk.example.com</td>"),
        "{start}"
    );
    assert!(
        start.contains(r#"<span class="fired-what">hunt &#60;Proxy&#62; matched</span>"#)
            && start.contains("on fqdn: www.example.com"),
        "{start}"
    );
    // the fqdn carries the detection; its module's result and what that added don't
    assert!(
        start.contains("The branches with a detection: 1 of ")
            && !start.contains(r#"data-module="proxy_domain_lookup""#)
            && !start.contains("t=full"),
        "{start}"
    );
    let whole = page(format!("/alerts/{root}?tree=full")).await;
    assert!(
        whole.contains(r#"data-module="proxy_domain_lookup""#)
            && whole.contains("The whole tree, ")
            && whole.contains("&#38;t=full')\""),
        "{whole}"
    );
    // a parameter that names no tree is the viewer's default
    let other = page(format!("/alerts/{root}?tree=%3Cb%3E")).await;
    assert!(!other.contains(r#"data-module="proxy_domain_lookup""#) && !other.contains("<b>"));

    // each page's stream draws its page's tree: a stream that has neither page's version sends the
    // tree its `t` names
    let within = std::time::Duration::from_secs(10);
    let mut branches = stack
        .open_stream(&format!("/alerts/{root}/live?v=none&o="), &session)
        .await;
    assert_eq!(branches.status(), StatusCode::OK);
    let (sent, _) = read_stream(&mut branches, within, |text| text.contains("\n\n")).await;
    assert!(
        sent.contains("The branches with a detection") && !sent.contains("proxy_domain_lookup"),
        "{sent}"
    );
    let mut full = stack
        .open_stream(&format!("/alerts/{root}/live?v=none&o=&t=full"), &session)
        .await;
    let (sent, _) = read_stream(&mut full, within, |text| text.contains("\n\n")).await;
    assert!(
        sent.contains("The whole tree") && sent.contains("proxy_domain_lookup"),
        "{sent}"
    );
    // and one that has its page's version is quiet
    let version = |page: &str| {
        page.split("/live?v=")
            .nth(1)
            .and_then(|rest| rest.split("&amp;o=").next())
            .expect("a version")
            .replace("&amp;", "&")
    };
    for (page, t) in [(&start, ""), (&whole, "&t=full")] {
        let mut stream = stack
            .open_stream(
                &format!("/alerts/{root}/live?v={}&o={t}", version(page)),
                &session,
            )
            .await;
        let (nothing, _) = read_stream(&mut stream, std::time::Duration::from_millis(600), |_| {
            false
        })
        .await;
        assert!(!nothing.contains("datastar-patch-elements"), "{nothing}");
    }
}

/// PLAN.md 5.8: the page reads its tree from Postgres through the service, under `alert:read`, and the
/// Splunk module's IP observables read as ace3's do, `Source IP` and `Destination IP`, by the labels in
/// ace3's own reference dump of the same search.
#[tokio::test]
async fn the_alert_page_draws_the_tree_from_postgres_with_ace3_s_display_types() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let _bob = user(&stack, "bob").await;
    let (root, _) = splunk_alert(&stack).await;
    let path = format!("/alerts/{root}");

    let alice_session = session_of(&stack, "alice").await;
    let response = stack
        .get(&path)
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(response.status(), StatusCode::OK);
    let policy = response.headers()["content-security-policy"]
        .to_str()
        .expect("text")
        .to_owned();
    let page = response.text().await.expect("a page");
    assert!(policy.contains("script-src 'self' 'nonce-"), "{policy}");
    assert!(
        page.contains("<h1>Proxy &#60;correlation&#62;</h1>"),
        "{page}"
    );
    assert!(
        page.contains(r#"<b class="type">fqdn</b> : <span class="value">www.example.com</span>"#)
    );
    assert!(page.contains(r#"data-module="proxy_domain_lookup""#));
    assert!(page.contains("Proxy correlation: (3 results)"));

    // Every IP observable ace3's dump labels, labelled the same, and none of them without.
    let dump: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(ace_testkit::manifest_dir().join(
            "../../tools/ace3/dumps/reference/proxy_domain_lookup/fqdn_www.example.com.json",
        ))
        .expect("ace3's dump reads"),
    )
    .expect("JSON");
    let mut labelled = 0;
    for observable in dump["analyses"][0]["observables"]
        .as_array()
        .expect("a list")
    {
        let (kind, value) = (
            observable["type"].as_str().expect("a type"),
            observable["value"].as_str().expect("a value"),
        );
        // ace3's Observable.display_type: "<label> (<type>)", or the type alone
        let label = match observable["display_type"].as_str() {
            Some(label) => {
                labelled += 1;
                format!("{label} ({kind})")
            }
            None => kind.to_owned(),
        };
        let drawn = format!(r#"<b class="type">{label}</b> : <span class="value">{value}</span>"#);
        assert!(page.contains(&drawn), "{drawn} isn't in {page}");
    }
    assert_eq!(labelled, 6, "the dump's six addresses");
    for label in ["Source IP (ip)", "Destination IP (ip)"] {
        assert!(page.contains(label));
    }

    // What the core's hooks write (PLAN.md 7.6): a detection on the alert itself, a display value, and
    // an observable an `ignore` took out, which the tree no longer draws.
    let db = stack.test_db.db().pool();
    sqlx::query(
        "INSERT INTO analysis.detections (root_id, description)
         VALUES ($1, 'tag <phish> is configured to be alertable')",
    )
    .bind(root)
    .execute(db)
    .await
    .expect("a root detection");
    sqlx::query(
        "UPDATE analysis.observables SET display_value = 'the <proxy> host'
         WHERE root_id = $1 AND value = 'www.example.com'",
    )
    .bind(root)
    .execute(db)
    .await
    .expect("a display value");
    let hidden: String = sqlx::query_scalar(
        "UPDATE analysis.result_additions a SET ignored = true FROM analysis.observables o
         WHERE a.root_id = $1 AND o.id = a.observable_id AND o.type = 'ip'
           AND a.id = (SELECT min(b.id) FROM analysis.result_additions b
                       JOIN analysis.observables p ON p.id = b.observable_id
                       WHERE b.root_id = $1 AND p.type = 'ip')
         RETURNING o.value",
    )
    .bind(root)
    .fetch_one(db)
    .await
    .expect("an ignored addition");
    // with no result left holding it, the hook takes it out of the tree
    sqlx::query("UPDATE analysis.observables SET ignored = true WHERE root_id = $1 AND value = $2")
        .bind(root)
        .bind(&hidden)
        .execute(db)
        .await
        .expect("ignored");
    let page = stack
        .get(&path)
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        page.contains("detection: tag &#60;phish&#62; is configured to be alertable"),
        "{page}"
    );
    assert!(
        page.contains(r#"<span class="value">the &#60;proxy&#62; host (www.example.com)</span>"#)
    );
    assert!(
        !page.contains(&format!(r#"<span class="value">{hidden}</span>"#)),
        "the addition an ignore took out isn't drawn: {hidden}"
    );

    // No alert:read, no such alert, not an id, and no session.
    let bob_session = session_of(&stack, "bob").await;
    let refused = stack
        .get(&path)
        .header("cookie", cookie(&bob_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(
        !refused
            .text()
            .await
            .expect("a page")
            .contains("www.example.com")
    );
    for missing in [
        format!("/alerts/{}", uuid::Uuid::nil()),
        "/alerts/x".to_owned(),
    ] {
        let response = stack
            .get(&missing)
            .header("cookie", cookie(&alice_session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{missing}");
    }
    let anonymous = stack.get(&path).send().await.expect("answered");
    assert_eq!(anonymous.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&anonymous),
        format!("/login?next=%2Falerts%2F{root}")
    );
}

/// PLAN.md 5.8: when Postgres notifies of a new result, the open page's stream sends the tree with it as
/// a Datastar fragment; a stream that opens behind the page catches up; and when the client goes, its
/// watch and its place go too.
#[tokio::test]
async fn a_result_that_lands_is_pushed_to_an_open_stream() {
    let stack = stack_with(LiveLimits {
        heartbeat: std::time::Duration::from_secs(60),
        ..LiveLimits::default()
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let (root, fqdn) = splunk_alert(&stack).await;
    let session = session_of(&stack, "alice").await;
    let version = stack.page_version(root, &session).await;
    let work = stack.page_work(root, &session).await;
    assert_eq!(stack.service.watching(), 0, "a page alone watches nothing");

    let mut stream = stack
        .open_stream(
            &format!("/alerts/{root}/live?v={version}&w={work}"),
            &session,
        )
        .await;
    assert_eq!(stream.status(), StatusCode::OK);
    assert_eq!(
        stream.headers()["content-type"].to_str().expect("text"),
        "text/event-stream"
    );
    assert!(stream.headers().contains_key("content-security-policy"));
    // the page has this version, so there's nothing to send yet
    let (quiet, _) = read_stream(&mut stream, std::time::Duration::from_millis(600), |_| {
        false
    })
    .await;
    assert_eq!(quiet, "", "nothing changed");
    assert_eq!(stack.service.watching(), 1);
    assert_eq!(stack.gui.open_streams(), 1);

    land(
        &stack,
        root,
        fqdn,
        "rdap_analyzer",
        &stub_result("rdap_analysis", "RDAP <lookup>"),
    )
    .await;
    let (pushed, ended) = read_stream(&mut stream, std::time::Duration::from_secs(10), |text| {
        text.contains("\n\n")
    })
    .await;
    assert!(!ended);
    assert!(
        pushed.starts_with("event: datastar-patch-elements\n"),
        "{pushed}"
    );
    assert!(
        pushed.contains(r#"data: elements <div id="alert-tree" class="tree">"#),
        "{pushed}"
    );
    assert!(
        pushed.contains(r#"data-module="rdap_analyzer""#),
        "{pushed}"
    );
    assert!(
        pushed.contains("RDAP &#60;lookup&#62;"),
        "escaped: {pushed}"
    );
    assert!(pushed.contains("Source IP (ip)"));
    let pushed_version = pushed
        .lines()
        .find_map(|line| line.strip_prefix("id: "))
        .expect("an id")
        .to_owned();
    assert_ne!(pushed_version, version);
    assert_eq!(
        stack.page_version(root, &session).await,
        pushed_version,
        "a reload draws what the stream sent"
    );

    // A stream behind the page, as after a landing it missed, sends the tree at once; one that says it
    // has the current version by Last-Event-ID, as Datastar's reconnect does, sends nothing.
    let mut behind = stack
        .open_stream(&format!("/alerts/{root}/live?v={version}"), &session)
        .await;
    let (caught_up, _) = read_stream(&mut behind, std::time::Duration::from_secs(10), |text| {
        text.contains("\n\n")
    })
    .await;
    assert!(
        caught_up.contains(&format!("id: {pushed_version}\n")),
        "{caught_up}"
    );
    let mut current = stack
        .get(&format!("/alerts/{root}/live?v={version}&w={work}"))
        .header("cookie", cookie(&session))
        .header("last-event-id", &pushed_version)
        .send()
        .await
        .expect("answered");
    let (nothing, _) = read_stream(&mut current, std::time::Duration::from_millis(600), |_| {
        false
    })
    .await;
    assert_eq!(nothing, "");
    assert_eq!(stack.service.watching(), 1, "three streams, one alert");
    assert_eq!(stack.gui.open_streams(), 3);

    drop((stream, behind, current));
    stack.wait_until_closed().await;
}

/// The stream checks its session at each heartbeat, so a logout ends it and logs `actor` and
/// `root` at DEBUG; and it refuses a visitor, an actor without `alert:read` and an alert that
/// isn't one.
#[tokio::test]
async fn a_stream_ends_with_its_session_and_checks_its_reader() {
    let captured = ace_testkit::LogCapture::this_thread();
    let stack = stack_with(LiveLimits {
        heartbeat: std::time::Duration::from_millis(200),
        ..LiveLimits::default()
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let _bob = user(&stack, "bob").await;
    let (root, _) = splunk_alert(&stack).await;
    let session = session_of(&stack, "alice").await;
    let version = stack.page_version(root, &session).await;
    let live = format!("/alerts/{root}/live?v={version}");

    captured.clear();
    let mut stream = stack.open_stream(&live, &session).await;
    // hang guard: two heartbeats come within half a second; a minute only keeps a stream that
    // sends none from hanging the run (5 s was short of a stall, issue #49)
    let (beats, ended) = read_stream(&mut stream, std::time::Duration::from_secs(60), |text| {
        text.matches(": heartbeat\n").count() >= 2
    })
    .await;
    assert!(!ended, "{beats}");
    let control_logs = captured.text();
    assert!(
        !control_logs.lines().any(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("an alert stream's session ended")
        }),
        "unexpected session-ended log before logout:\n{control_logs}"
    );
    captured.clear();
    let logout = stack
        .post("/logout", &[])
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(logout.status(), StatusCode::SEE_OTHER);
    // hang guard: the next heartbeat, 200 ms away, finds the session gone and ends the stream
    let (last, ended) =
        read_stream(&mut stream, std::time::Duration::from_secs(60), |_| false).await;
    assert!(ended, "the stream ended with the session");
    let notice = event_with(&last, "workspace-notice").expect("expiry patch");
    contains_all(
        notice,
        &[
            r#"data: elements <div id="workspace-notice""#,
            "Session expired",
            r#"<a href="">Reload to sign in.</a>"#,
        ],
    );
    stack.wait_until_closed().await;
    let logs = captured.text();
    let ended_logs: Vec<&str> = logs
        .lines()
        .filter(|line| {
            line.contains(&format!("actor={alice}"))
                && line.contains("an alert stream's session ended")
        })
        .collect();
    assert_eq!(
        ended_logs.len(),
        1,
        "expected one session-ended debug log in:\n{logs}"
    );
    let line = ended_logs[0];
    assert!(line.contains(" DEBUG "), "{line}");
    assert!(line.contains(&format!("root={root}")), "{line}");

    let anonymous = stack
        .get(&live)
        .header("datastar-request", "true")
        .send()
        .await
        .expect("answered");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    let bob = session_of(&stack, "bob").await;
    assert_eq!(
        stack.open_stream(&live, &bob).await.status(),
        StatusCode::FORBIDDEN
    );
    let alice_again = session_of(&stack, "alice").await;
    for missing in [
        format!("/alerts/{}/live", uuid::Uuid::nil()),
        "/alerts/x/live".to_owned(),
    ] {
        assert_eq!(
            stack.open_stream(&missing, &alice_again).await.status(),
            StatusCode::NOT_FOUND,
            "{missing}"
        );
    }
    stack.wait_until_closed().await;
}

/// The ownership-changed notice (the owner's decision of 2026-11-15, ace3's "Alert Ownership Changed!"):
/// its fragment names the new owner as text, and says nothing for an alert nobody owns or whose owner
/// the page knows.
#[test]
fn the_ownership_notice_names_the_new_owner_as_text() {
    let id = uuid::Uuid::from_u128(7);
    let at = chrono::DateTime::from_timestamp(1_793_000_000, 0).expect("a time");
    let mut alert = summary(id, "an alert");
    assert!(OwnerNoticeFragment::of(&alert, None).is_none(), "nobody's");
    alert.owner = Some(hostile_owner(9));
    alert.owned_at = Some(at);
    assert!(
        OwnerNoticeFragment::of(&alert, Some(uuid::Uuid::from_u128(9))).is_none(),
        "the owner the page was drawn with"
    );
    for known in [None, Some(uuid::Uuid::from_u128(8))] {
        let notice = OwnerNoticeFragment::of(&alert, known).expect("another owner");
        assert_eq!(notice.owner, HOSTILE);
        let html = notice.render().expect("renders");
        assert_eq!(
            html.trim_end(),
            format!(
                r#"<p id="owner-notice" class="notice owner-changed" role="alert"><strong>Alert Ownership Changed!</strong> <b>{HOSTILE_ESCAPED}</b> now owns this alert, since 2026-10-26 07:33:20 UTC. <a href="/alerts/{id}">Reload the page</a> to see it as it is now.</p>"#
            )
        );
        assert!(!html.contains("<script>") && inline_free(&html.replace(HOSTILE_ESCAPED, "")));
    }
    // an owner with no time is named without one
    alert.owned_at = None;
    let html = OwnerNoticeFragment::of(&alert, None)
        .expect("another owner")
        .render()
        .expect("renders");
    assert!(
        html.contains(&format!(
            "<b>{HOSTILE_ESCAPED}</b> now owns this alert. <a "
        )),
        "{html}"
    );
}

/// An open alert page learns that its alert changed hands, through the stream it already holds: a take,
/// an assignment and a disposition that takes the alert each send the notice, naming the owner as text,
/// once; the owner the page was drawn with and an alert that became nobody's send none; the tree isn't
/// sent again for it and the tree's version stays what a reconnect says; it opens no stream of its own;
/// and someone who can't read the alert never gets the owner: not at the door, and not on a stream
/// that was open when the permission went.
#[tokio::test]
async fn an_open_alert_page_is_told_when_its_owner_changes() {
    let stack = stack_with(LiveLimits {
        heartbeat: std::time::Duration::from_secs(60),
        ..LiveLimits::default()
    })
    .await;
    let db = stack.test_db.db();
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let jane = user(&stack, "jane").await;
    grant_alert_read(&stack, &jane).await;
    grant_to(&stack, &jane, "alert", "write").await;
    let bob = user(&stack, "bob").await;
    let id_of = |actor: &Actor| match actor {
        Actor::User { id, .. } => *id,
        _ => panic!("a user"),
    };
    let (alice_id, jane_id, bob_id) = (id_of(&alice), id_of(&jane), id_of(&bob));
    sqlx::query("UPDATE service.users SET display_name = $2 WHERE id = $1")
        .bind(jane_id.0)
        .bind(HOSTILE)
        .execute(db.pool())
        .await
        .expect("names her");
    let (root, _) = splunk_alert(&stack).await;
    let session = session_of(&stack, "alice").await;
    let page = |session: String| {
        let request = stack
            .get(&format!("/alerts/{root}"))
            .header("cookie", cookie(&session));
        async move {
            request
                .send()
                .await
                .expect("answered")
                .text()
                .await
                .expect("a page")
        }
    };
    // the page says in its stream's URL who owned the alert when it was drawn: nobody
    let drawn = page(session.clone()).await;
    let version = stack.page_version(root, &session).await;
    let work = stack.page_work(root, &session).await;
    let live = format!("/alerts/{root}/live?v={version}&w={work}&workspace=classic&o=");
    assert!(
        drawn.contains(&format!("@get('{}')", live.replace('&', "&amp;")))
            && drawn.contains(r#"<p id="owner-notice" hidden></p>"#),
        "{drawn}"
    );
    let notices = |text: &str| text.matches(r#"id="owner-notice""#).count();
    let quiet = std::time::Duration::from_millis(700);
    let within = std::time::Duration::from_secs(10);

    let mut stream = stack.open_stream(&live, &session).await;
    assert_eq!(stream.status(), StatusCode::OK);
    let (nothing, _) = read_stream(&mut stream, quiet, |_| false).await;
    assert_eq!(nothing, "", "nobody owns it, as the page says");
    assert_eq!(stack.gui.open_streams(), 1);

    // jane takes it: the open page is told, with her name as text, and nothing else is sent
    let change = |actor: &Actor, owner: Option<UserId>| {
        let (service, actor) = (stack.service.clone(), actor.clone());
        async move {
            service
                .change_alert_owner(&actor, &[root], owner, &Default::default())
                .await
                .expect("changes the owner")
        }
    };
    change(&jane, Some(jane_id)).await;
    let (told, ended) = read_stream(&mut stream, within, |text| text.contains("\n\n")).await;
    assert!(!ended, "{told}");
    assert!(
        told.starts_with("event: datastar-patch-elements\n")
            && told.contains(&format!(
                r#"data: elements <p id="owner-notice" class="notice owner-changed" role="alert"><strong>Alert Ownership Changed!</strong> <b>{HOSTILE_ESCAPED}</b> now owns this alert, since "#
            ))
            && told.contains(&format!(r#"<a href="/alerts/{root}">Reload the page</a>"#)),
        "{told}"
    );
    assert!(
        !told.contains("<script>alert") && !told.contains("alert-tree") && !told.contains("\nid:"),
        "her name is text, the tree isn't sent again, and the tree's version stays the stream's id: {told}"
    );
    assert_eq!(notices(&told), 1);
    let (again, _) = read_stream(&mut stream, quiet, |_| false).await;
    assert_eq!(again, "", "told once");
    assert_eq!(
        stack.gui.open_streams(),
        1,
        "the notice came on the page's one stream"
    );
    assert_eq!(stack.service.watching(), 1);

    // a reload draws her as the owner, and a stream from that page is quiet
    let reloaded = page(session.clone()).await;
    let hers = format!("{live}{}", jane_id.0);
    assert!(
        reloaded.contains(&format!("@get('{}')", hers.replace('&', "&amp;"))),
        "{reloaded}"
    );
    let mut current = stack.open_stream(&hers, &session).await;
    let (nothing, _) = read_stream(&mut current, quiet, |_| false).await;
    assert_eq!(nothing, "", "the page was drawn with this owner");
    drop(current);
    // a stream that opens behind the page, as after a change between its read and the stream, is told
    // as it opens; an `o` that isn't a uuid is nobody
    for behind in [
        live.clone(),
        format!("/alerts/{root}/live?v={version}&o=%3Cscript%3E"),
    ] {
        let mut late = stack.open_stream(&behind, &session).await;
        let (caught_up, _) = read_stream(&mut late, within, |text| text.contains("\n\n")).await;
        assert!(
            notices(&caught_up) == 1 && caught_up.contains(HOSTILE_ESCAPED),
            "{behind}: {caught_up}"
        );
        assert!(!caught_up.contains("<script>"), "{caught_up}");
    }

    // unassigned: nothing to say, as in ace3, whose poll ignores an alert with no owner
    change(&jane, None).await;
    let (nothing, _) = read_stream(&mut stream, quiet, |_| false).await;
    assert_eq!(nothing, "", "nobody owns it");
    // assigned to alice herself by jane: she is told it's hers
    change(&jane, Some(alice_id)).await;
    let (told, _) = read_stream(&mut stream, within, |text| text.contains("\n\n")).await;
    assert!(
        notices(&told) == 1 && told.contains("<b>alice</b> now owns this alert"),
        "{told}"
    );
    // a disposition that takes the alert: jane confirms taking it from alice
    stack
        .service
        .disposition(&jane, root, "FALSE_POSITIVE", Some(alice_id), None)
        .await
        .expect("dispositions and takes it");
    let (told, _) = read_stream(&mut stream, within, |text| text.contains("\n\n")).await;
    assert!(
        notices(&told) == 1 && told.contains(HOSTILE_ESCAPED),
        "{told}"
    );

    // bob can't read alerts: the stream refuses him, with nothing about the owner
    let bobs = session_of(&stack, "bob").await;
    let refused = stack.open_stream(&live, &bobs).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let body = refused.text().await.expect("a body");
    assert!(
        !body.contains("owner-notice") && !body.contains("jane") && !body.contains("alice"),
        "{body}"
    );
    let anonymous = stack
        .get(&live)
        .header("datastar-request", "true")
        .send()
        .await
        .expect("answered");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    // alice loses alert:read while her page is open, and then the alert changes hands: her stream ends
    // without saying whose it is now
    stack
        .service
        .grant(
            &bootstrap(),
            &Holder::User(alice_id),
            &PermissionPattern::new("alert", "read").expect("a pattern"),
            Effect::Deny,
        )
        .await
        .expect("denies");
    change(&jane, Some(bob_id)).await;
    let (last, ended) = read_stream(&mut stream, within, |_| false).await;
    assert!(ended, "the stream ended: {last}");
    assert!(
        !last.contains("owner-notice") && !last.contains("bob"),
        "{last}"
    );
    drop(stream);
    stack.wait_until_closed().await;
}

/// At most `per_user` streams for one user and `streams` in all; past either, 503, and a stream that
/// goes gives its place back.
#[tokio::test]
async fn streams_are_bounded_per_user_and_in_all() {
    let stack = stack_with(LiveLimits {
        streams: 2,
        per_user: 1,
        heartbeat: std::time::Duration::from_secs(60),
    })
    .await;
    let mut sessions = Vec::new();
    for name in ["alice", "bob", "carol"] {
        let actor = user(&stack, name).await;
        grant_alert_read(&stack, &actor).await;
        sessions.push(session_of(&stack, name).await);
    }
    let (root, _) = splunk_alert(&stack).await;
    let version = stack.page_version(root, &sessions[0]).await;
    let live = format!("/alerts/{root}/live?v={version}");

    let alice = stack.open_stream(&live, &sessions[0]).await;
    assert_eq!(alice.status(), StatusCode::OK);
    assert_eq!(
        stack.open_stream(&live, &sessions[0]).await.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "one each"
    );
    let bob = stack.open_stream(&live, &sessions[1]).await;
    assert_eq!(bob.status(), StatusCode::OK);
    assert_eq!(
        stack.open_stream(&live, &sessions[2]).await.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "two in all"
    );
    drop(alice);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let carol = loop {
        let carol = stack.open_stream(&live, &sessions[2]).await;
        if carol.status() == StatusCode::OK {
            break carol;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "alice's place never came back"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    };
    drop((bob, carol));
    stack.wait_until_closed().await;
}

/// The section pin sets the viewer's `alert_sections` through the service, with an audit row, and the
/// page starts the section that way.
#[tokio::test]
async fn a_section_pin_sets_how_it_starts() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let (root, _) = splunk_alert(&stack).await;
    let session = session_of(&stack, "alice").await;
    let path = format!("/alerts/{root}");
    let page = |stack: &Stack| {
        let request = stack.get(&path).header("cookie", cookie(&session));
        async move {
            request
                .send()
                .await
                .expect("answered")
                .text()
                .await
                .expect("a page")
        }
    };
    // a section starts collapsed until the viewer pins it open
    assert!(
        page(&stack)
            .await
            .contains(r#"data-section-id="alert_details">"#)
    );

    let audits = stack.audit_count().await;
    let pin = stack
        .post(
            "/preferences/alert-section",
            &[
                ("section", "alert_details"),
                ("open", "true"),
                ("next", &path),
            ],
        )
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(pin.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&pin), path);
    assert_eq!(stack.audit_count().await, audits + 1);
    assert!(
        page(&stack)
            .await
            .contains(r#"data-section-id="alert_details" open>"#)
    );
    assert_eq!(
        stack.service.alert_sections(&alice).await.expect("reads"),
        [("alert_details".to_owned(), true)].into_iter().collect()
    );

    for form in [
        [("section", "Alert Details"), ("open", "true")],
        [("section", "alert_details"), ("open", "yes")],
    ] {
        let refused = stack
            .post("/preferences/alert-section", &form)
            .header("cookie", cookie(&session))
            .send()
            .await
            .expect("answered");
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{form:?}");
    }
    let cross_site = stack
        .http
        .post(format!("{}/preferences/alert-section", stack.url))
        .header("cookie", cookie(&session))
        .header("origin", "http://evil.example")
        .form(&[("section", "alert_details"), ("open", "true")])
        .send()
        .await
        .expect("answered");
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);
    assert_eq!(stack.audit_count().await, audits + 1);
}

/// PLAN.md 5.13: the graph's page, called directly and through the server. It holds the alert's title,
/// escaped, and an empty `#graph` naming the JSON API's route, and loads vis.js and its own script with the
/// response's nonce, so it has no inline script or style. It's refused as the alert's page is. vis.js is
/// the release `vendor/README.md` records, by its hash.
#[tokio::test]
async fn the_graph_page_loads_vis_and_its_script_with_the_nonce() {
    let id = uuid::Uuid::from_u128(0x513);
    let alert = Alert {
        summary: summary(id, HOSTILE),
        observables: 0,
        files: 0,
        detections: 0,
        pivot_links: Vec::new(),
    };
    let page = GraphPage::new(
        Layout::new(
            "n0nce",
            Theme::Light,
            Some("alice".to_owned()),
            "/alerts/x/graph",
        ),
        &alert,
    )
    .render()
    .expect("renders");
    let escaped = "&#34;&#62;&#60;script&#62;alert(&#39;x&#39;)&#60;/script&#62;&#60;img src=x \
                   onerror=alert(1)&#62;&#38;amp;";
    contains_all(
        &page,
        &[
            &format!("<h1>{escaped}</h1>"),
            &format!("<a href=\"/alerts/{id}\">Back to Alert</a>"),
            &format!(
                r#"<div id="graph" class="graph" data-source="/api/alerts/v1/alerts/{id}/graph"></div>"#
            ),
            r#"<p id="graph-status" class="muted" role="status">"#,
        ],
    );
    assert!(!page.contains(HOSTILE));
    // the title's escaped text reads as a handler to inline_free, which looks for ` on<name>=` anywhere
    assert!(inline_free(&page.replace(escaped, "")), "{page}");
    let scripts = script_tags(&page);
    assert_eq!(
        scripts.len(),
        3,
        "Datastar, vis and the graph's: {scripts:?}"
    );
    let mut names = Vec::new();
    for tag in &scripts {
        assert!(tag.contains(r#" nonce="n0nce" src="/static/"#), "{tag}");
        let name = tag
            .split("src=\"/static/")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("a source");
        names.push(asset_named(name).expect("an embedded asset").name.clone());
    }
    assert!(names[0].starts_with("datastar-1.0.4."));
    assert!(names[1].starts_with("vis-4.1.0."), "{names:?}");
    assert!(names[2].starts_with("graph."), "{names:?}");
    // no other page loads vis
    let alert_page = AlertPage::new(
        Layout::new("n0nce", Theme::Light, Some("alice".to_owned()), "/alerts/x"),
        &fixture_tree().0,
        &[],
        &ObservableActions::empty(),
        &std::collections::BTreeMap::new(),
    )
    .expect("a page")
    .render()
    .expect("renders");
    assert_eq!(script_tags(&alert_page).len(), 1);
    assert!(
        alert_page
            .contains(r#"<a href="/alerts/00000000-0000-0000-0000-000000005800/graph">Graph</a>"#)
    );

    // vis.js is the release the README records, served as the other assets are.
    let readme =
        std::fs::read_to_string(ace_testkit::manifest_dir().join("../../vendor/README.md"))
            .expect("reads the README");
    let recorded = readme
        .split("## vis")
        .nth(1)
        .expect("vis's section")
        .split('`')
        .find(|part| part.len() == 64 && part.bytes().all(|b| b.is_ascii_hexdigit()))
        .expect("a SHA-256");
    assert_eq!(
        recorded, "46976445f2254ccba5803dd9d9725fb5fccda2c88b381340046fc8cd1a225ee6",
        "dist/vis.js of npm's vis 4.1.0, whose tarball's integrity npm records"
    );

    // Through the server.
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let _bob = user(&stack, "bob").await;
    let (root, _) = splunk_alert(&stack).await;
    let path = format!("/alerts/{root}/graph");
    let alice_session = session_of(&stack, "alice").await;
    let response = stack
        .get(&path)
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(response.status(), StatusCode::OK);
    let policy = response.headers()["content-security-policy"]
        .to_str()
        .expect("text")
        .to_owned();
    assert!(!policy.contains("unsafe"), "{policy}");
    let page = response.text().await.expect("a page");
    let nonce = page
        .split("data-nonce=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("the nonce");
    assert!(policy.contains(&format!("script-src 'self' 'nonce-{nonce}';")));
    assert!(inline_free(&page), "{page}");
    contains_all(
        &page,
        &[
            "<h1>Proxy &#60;correlation&#62;</h1>",
            &format!(r#"data-source="/api/alerts/v1/alerts/{root}/graph""#),
        ],
    );
    for tag in script_tags(&page) {
        assert!(
            tag.contains(&format!(" nonce=\"{nonce}\" src=\"/static/")),
            "{tag}"
        );
        let url = tag
            .split("src=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("a source");
        let served = stack.get(url).send().await.expect("answered");
        assert_eq!(served.status(), StatusCode::OK, "{url}");
        assert_eq!(
            served.headers()["content-type"],
            "text/javascript; charset=utf-8"
        );
        assert_eq!(
            served.headers()["cache-control"],
            "public, max-age=31536000, immutable"
        );
        let bytes = served.bytes().await.expect("bytes");
        if url.starts_with("/static/vis-") {
            assert_eq!(hex::encode(Sha256::digest(&bytes)), recorded);
            assert!(bytes.starts_with(b"/**\n * vis.js\n"));
        }
    }

    // No alert:read; no such alert; and no session.
    let bob_session = session_of(&stack, "bob").await;
    let refused = stack
        .get(&path)
        .header("cookie", cookie(&bob_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(!refused.text().await.expect("a page").contains("Proxy"));
    for missing in [
        "/alerts/x/graph".to_owned(),
        format!("/alerts/{}/graph", uuid::Uuid::nil()),
    ] {
        let response = stack
            .get(&missing)
            .header("cookie", cookie(&alice_session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{missing}");
    }
    let anonymous = stack.get(&path).send().await.expect("answered");
    assert_eq!(anonymous.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&anonymous),
        format!("/login?{}", next_query(&path))
    );
}

/// Executes the real `vendor/vis/vis-4.1.0.js` and `crates/ace-gui/static/graph.js` in Node against a
/// minimal DOM and Canvas2D shim, returning the post-layout and post-drag state as JSON.
fn run_graph_script(mode: &str) -> serde_json::Value {
    let manifest = ace_testkit::manifest_dir();
    let vis_path = manifest.join("../../vendor/vis/vis-4.1.0.js");
    let graph_js_path = manifest.join("static/graph.js");
    let harness = r#"
const fs = require("fs");
const vm = require("vm");

const [visPath, graphJsPath, mode] = process.argv.slice(1);
const consoleMessages = [];

const doc = {
  createElement: makeEl,
  addEventListener() {},
  removeEventListener() {},
  getElementById(id) {
    if (id === "graph") return graphEl;
    if (id === "graph-status") return statusEl;
    return null;
  },
};

function makeEl(tag) {
  return {
    tagName: tag.toUpperCase(),
    nodeName: tag.toUpperCase(),
    ownerDocument: doc,
    style: {},
    dataset: {},
    className: "",
    children: [],
    childNodes: [],
    parentNode: null,
    clientWidth: 800,
    clientHeight: 600,
    offsetWidth: 800,
    offsetHeight: 600,
    width: 800,
    height: 600,
    tabIndex: 0,
    textContent: "",
    hasChildNodes() { return this.childNodes.length > 0; },
    get firstChild() { return this.childNodes[0] ?? null; },
    appendChild(child) {
      child.parentNode = this;
      this.children.push(child);
      this.childNodes.push(child);
      return child;
    },
    removeChild(child) {
      const idx = this.childNodes.indexOf(child);
      if (idx >= 0) {
        this.childNodes.splice(idx, 1);
        this.children.splice(idx, 1);
      }
      child.parentNode = null;
      return child;
    },
    insertBefore(child) { return this.appendChild(child); },
    addEventListener() {},
    removeEventListener() {},
    setAttribute(k, v) { this[k] = v; },
    getAttribute(k) { return this[k] ?? null; },
    getBoundingClientRect() {
      return { left: 0, top: 0, right: 800, bottom: 600, width: 800, height: 600 };
    },
    getContext() {
      return new Proxy(
        { measureText(t) { return { width: String(t).length * 7 }; } },
        { get(target, prop) { return prop in target ? target[prop] : () => {}; } }
      );
    },
  };
}

doc.documentElement = makeEl("html");
doc.body = makeEl("body");
const graphEl = makeEl("div");
graphEl.id = "graph";
graphEl.dataset.source = "/api/alerts/v1/alerts/test/graph";
const statusEl = makeEl("p");
statusEl.id = "graph-status";

let phase = "init";
let rafBudget = 0;
const rafEntries = [];

const sandbox = {
  console: {
    log(...args) { consoleMessages.push(args.join(" ")); },
    warn(...args) { consoleMessages.push(args.join(" ")); },
    error(...args) { consoleMessages.push(args.join(" ")); },
  },
  setTimeout,
  clearTimeout,
  // vis.js's Canvas installs a 1 s auto-resize interval; unref it so `beforeExit` fires as soon
  // as stabilization, redraws, and any physics frames finish.
  setInterval(fn, ms) {
    const handle = setInterval(fn, ms);
    handle.unref();
    return handle;
  },
  clearInterval,
  Date,
  Math,
  Array,
  Object,
  String,
  Number,
  Boolean,
  RegExp,
  Error,
  Promise,
  navigator: { userAgent: "node" },
  devicePixelRatio: 1,
  requestAnimationFrame(cb) {
    const entry = { cb, cancelled: false };
    const id = rafEntries.push(entry);
    // Cap animation frames after stabilization or a simulated drag so an unbounded loop exits
    // promptly and lets the test assert on it rather than hanging.
    if (phase === "post_done" || phase === "drag") {
      rafBudget += 1;
      if (rafBudget > 10) {
        return id;
      }
    }
    setImmediate(() => {
      if (!entry.cancelled) entry.cb(Date.now());
    });
    return id;
  },
  cancelAnimationFrame(id) {
    if (rafEntries[id - 1]) rafEntries[id - 1].cancelled = true;
  },
  document: doc,
  addEventListener() {},
  removeEventListener() {},
  fetch() {
    if (mode === "error") {
      return Promise.resolve({ ok: false, status: 503 });
    }
    const count = mode === "small" ? 5 : 120;
    const nodes = [];
    const edges = [];
    for (let i = 0; i < count; i++) {
      nodes.push({ id: "n" + i, label: "node " + i, kind: i === 0 ? "alert" : "observable" });
      if (i > 0) edges.push({ from: "n" + Math.floor((i - 1) / 3), to: "n" + i });
    }
    return Promise.resolve({
      ok: true,
      status: 200,
      json: () => Promise.resolve({ nodes, edges }),
    });
  },
};
doc.defaultView = sandbox;
sandbox.window = sandbox;
sandbox.self = sandbox;
sandbox.Element = function () {};
sandbox.HTMLElement = function () {};
sandbox.Node = function () {};

// Safety guard if vis.js ever leaves a ref'd timer open; unref'd so normal runs exit immediately.
setTimeout(() => {
  process.stderr.write("graph.js harness timed out in phase=" + phase + "\n");
  process.exit(2);
}, 20000).unref();

vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(visPath, "utf8"), sandbox, { filename: "vis-4.1.0.js" });

let firstPositions = null;
let fitCalls = 0;
let stabilizationDone = false;
let ticksBeforeDone = 0;
let ticksAfterDone = 0;
let ticksAfterDrag = 0;

const OriginalNetwork = sandbox.vis.Network;
sandbox.vis.Network = function (container, data, options) {
  const net = new OriginalNetwork(container, data, options);
  firstPositions = net.getPositions();
  const origFit = net.fit.bind(net);
  net.fit = function (...args) {
    fitCalls += 1;
    return origFit(...args);
  };
  const origTick = net.physics.physicsTick.bind(net.physics);
  net.physics.physicsTick = function (...args) {
    if (phase === "init") ticksBeforeDone += 1;
    else if (phase === "post_done") ticksAfterDone += 1;
    else if (phase === "drag") ticksAfterDrag += 1;
    return origTick(...args);
  };
  net.once("stabilizationIterationsDone", () => {
    stabilizationDone = true;
    phase = "post_done";
    rafBudget = 0;
  });
  return net;
};
sandbox.vis.Network.prototype = OriginalNetwork.prototype;

vm.runInContext(fs.readFileSync(graphJsPath, "utf8"), sandbox, { filename: "graph.js" });

let snapshot = null;
process.on("beforeExit", () => {
  if (mode === "error") {
    if (snapshot) return;
    snapshot = {
      drawn: graphEl.dataset.drawn ?? null,
      status: statusEl.textContent,
      consoleMessages,
    };
    process.stdout.write(JSON.stringify(snapshot));
    return;
  }

  const net = graphEl.aceGraph.network;
  if (!snapshot) {
    const now = net.getPositions();
    const ids = graphEl.aceGraph.nodes.getIds();
    const unmoved = ids.filter(
      (id) => !firstPositions[id] || !now[id] || (firstPositions[id].x === now[id].x && firstPositions[id].y === now[id].y)
    ).length;
    snapshot = {
      drawn: graphEl.dataset.drawn ?? null,
      status: statusEl.textContent,
      stabilizationDone,
      physicsEnabled: net.physics.physicsEnabled,
      stabilized: net.physics.stabilized,
      renderingActive: net.renderer.renderingActive,
      viewFunctionSet: net.physics.viewFunction !== undefined,
      fitCalls,
      ticksBeforeDone,
      ticksAfterDone,
      unmoved,
      consoleMessages,
    };
    // Simulate dragging a node: vis.js's InteractionHandler emits startSimulation on drag/dragEnd.
    // Schedule via setImmediate so beforeExit fires again even if startSimulation schedules no work.
    phase = "drag";
    rafBudget = 0;
    setImmediate(() => {
      net.body.emitter.emit("startSimulation");
    });
    return;
  }

  if (phase === "drag") {
    phase = "finished";
    snapshot.afterDragPhysicsEnabled = net.physics.physicsEnabled;
    snapshot.afterDragRenderingActive = net.renderer.renderingActive;
    snapshot.ticksAfterDrag = ticksAfterDrag;
    net.destroy();
    process.stdout.write(JSON.stringify(snapshot));
  }
});
"#;
    let output = std::process::Command::new("node")
        .arg("-e")
        .arg(harness)
        .arg("--")
        .arg(&vis_path)
        .arg(&graph_js_path)
        .arg(mode)
        .output()
        .expect("node runs in the dev container");
    assert!(
        output.status.success(),
        "node exited with {}: stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "valid JSON from graph.js harness: {e}; stdout={}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

/// Issue #53: `static/graph.js` stops vis.js physics on `stabilizationIterationsDone` so the layout
/// never runs an unbounded per-frame animation phase, fires `stabilized` to fit the view, and keeps
/// subsequent node drags local without restarting physics.
#[test]
fn graph_script_stops_physics_after_initial_stabilization() {
    let unsettled = run_graph_script("unsettled");
    assert_eq!(unsettled["drawn"], "true", "{unsettled}");
    assert_eq!(
        unsettled["status"], "120 nodes and 119 edges.",
        "{unsettled}"
    );
    assert_eq!(unsettled["stabilizationDone"], true, "{unsettled}");
    assert_eq!(unsettled["unmoved"], 0, "{unsettled}");
    assert_eq!(unsettled["physicsEnabled"], false, "{unsettled}");
    assert_eq!(unsettled["stabilized"], true, "{unsettled}");
    assert_eq!(unsettled["renderingActive"], false, "{unsettled}");
    assert_eq!(unsettled["viewFunctionSet"], false, "{unsettled}");
    assert_eq!(unsettled["ticksAfterDone"], 0, "{unsettled}");
    assert_eq!(unsettled["fitCalls"], 1, "{unsettled}");
    assert_eq!(unsettled["afterDragPhysicsEnabled"], false, "{unsettled}");
    assert_eq!(unsettled["afterDragRenderingActive"], false, "{unsettled}");
    assert_eq!(unsettled["ticksAfterDrag"], 0, "{unsettled}");
    assert_eq!(
        unsettled["consoleMessages"],
        serde_json::json!([]),
        "{unsettled}"
    );

    let small = run_graph_script("small");
    assert_eq!(small["drawn"], "true", "{small}");
    assert_eq!(small["status"], "5 nodes and 4 edges.", "{small}");
    assert_eq!(small["stabilizationDone"], true, "{small}");
    assert_eq!(small["unmoved"], 0, "{small}");
    assert_eq!(small["physicsEnabled"], false, "{small}");
    assert_eq!(small["stabilized"], true, "{small}");
    assert_eq!(small["renderingActive"], false, "{small}");
    assert_eq!(small["ticksAfterDone"], 0, "{small}");
    assert_eq!(small["fitCalls"], 1, "{small}");
    assert_eq!(small["afterDragPhysicsEnabled"], false, "{small}");
    assert_eq!(small["afterDragRenderingActive"], false, "{small}");
    assert_eq!(small["ticksAfterDrag"], 0, "{small}");
    assert_eq!(small["consoleMessages"], serde_json::json!([]), "{small}");

    let error = run_graph_script("error");
    assert!(error["drawn"].is_null(), "{error}");
    assert_eq!(
        error["status"], "The graph couldn't be drawn: the API answered 503.",
        "{error}"
    );
}

/// The open-source observable actions (PLAN.md 5.9, #1032): Add Comment on every observable the tree draws
/// in full, and Download File As ZIP on a file with bytes, as links, which a reference doesn't repeat.
#[test]
fn the_tree_offers_each_observable_its_actions() {
    let (tree, comments) = fixture_tree();
    let html = AlertTreeFragment {
        tree: tree_view(&tree, &comments, &ObservableActions::builtin()),
    }
    .render()
    .expect("renders");
    assert!(inline_free(&html));
    let alert = "00000000-0000-0000-0000-000000005800";
    for (observable, count) in [(1, 1), (2, 1), (3, 1), (4, 1)] {
        let comment = format!(
            r#"<li><a href="/alerts/{alert}/observables/{observable}/comment">Add Comment</a></li>"#
        );
        assert_eq!(html.matches(&comment).count(), count, "{comment}\n{html}");
    }
    assert_eq!(
        html.matches(&format!(
            r#"<a href="/api/alerts/v1/alerts/{alert}/observables/1/file">Download File As ZIP</a>"#
        ))
        .count(),
        1
    );
    assert_eq!(
        html.matches("Download File As ZIP").count(),
        1,
        "only the file has one"
    );
    assert_eq!(html.matches(r#"<details class="actions">"#).count(), 4);

    // a site's action that tries for a script or another scheme isn't drawn
    let hostile = ace_gui::ObservableAction::new("x", "X", |t| {
        Some(format!("javascript:alert('{}')", t.value))
    });
    let other =
        ace_gui::ObservableAction::new("y", "Y", |_| Some("//evil.example.com/".to_owned()));
    let actions = ObservableActions::empty().with(hostile).with(other);
    assert!(
        actions
            .links(tree.alert.summary.id, &tree.observables[0])
            .is_empty()
    );
    assert_eq!(
        ace_gui::actions::encode("a b/<c>é"),
        "a%20b%2F%3Cc%3E%C3%A9"
    );
}

/// Add Comment's form: the action's page under `alert:read`, and its post under `observable:write`, which
/// comments on the observable, audits it and goes back to the observable in the tree.
#[tokio::test]
async fn add_comment_comments_on_the_observable() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let carol = user(&stack, "carol").await;
    grant_alert_read(&stack, &carol).await;
    let _bob = user(&stack, "bob").await;
    let (root, fqdn) = splunk_alert(&stack).await;
    let alice_session = session_of(&stack, "alice").await;
    let alert = stack
        .get(&format!("/alerts/{root}"))
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    let path = format!("/alerts/{root}/observables/{}/comment", fqdn.0);
    assert!(
        alert.contains(&format!(r#"<a href="{path}">Add Comment</a>"#)),
        "{alert}"
    );

    let form = stack
        .get(&path)
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(form.status(), StatusCode::OK);
    let form = form.text().await.expect("a page");
    assert!(inline_free(&form));
    contains_all(
        &form,
        &[
            &format!(r#"<form method="post" action="{path}" class="section">"#),
            r#"<b class="type">fqdn</b> : <span class="value">www.example.com</span>"#,
            r#"<textarea id="comment-field" name="comment" rows="4" required></textarea>"#,
        ],
    );

    // alice can read the alert but not comment
    let audits = stack.audit_count().await;
    let refused = stack
        .post(&path, &[("comment", "seen <b>before</b>")])
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(stack.audit_count().await, audits);

    let Actor::User { id, .. } = &carol else {
        panic!("a user")
    };
    stack
        .service
        .grant(
            &bootstrap(),
            &Holder::User(*id),
            &PermissionPattern::new("observable", "write").expect("a pattern"),
            Effect::Allow,
        )
        .await
        .expect("granted");
    let carol_session = session_of(&stack, "carol").await;
    let bob_session = session_of(&stack, "bob").await;
    let audits = stack.audit_count().await;
    let added = stack
        .post(&path, &[("comment", "seen <b>before</b>")])
        .header("cookie", cookie(&carol_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(added.status(), StatusCode::SEE_OTHER);
    // back on the whole tree, where the observable is drawn whether or not it carries a detection
    assert_eq!(
        location(&added),
        format!("/alerts/{root}?tree=full#o{}", fqdn.0)
    );
    assert_eq!(stack.audit_count().await, audits + 1);
    let page = stack
        .get(&format!("/alerts/{root}"))
        .header("cookie", cookie(&carol_session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        page.contains(": seen &#60;b&#62;before&#60;/b&#62;</li>"),
        "{page}"
    );

    // an empty comment, a form that isn't one, no such observable, another site, no alert:read and no session
    let empty = stack
        .post(&path, &[("comment", "  ")])
        .header("cookie", cookie(&carol_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(empty.status(), StatusCode::BAD_REQUEST);
    let incomplete = stack
        .post(&path, &[("other", "x")])
        .header("cookie", cookie(&carol_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(incomplete.status(), StatusCode::BAD_REQUEST);
    for missing in [
        format!("/alerts/{root}/observables/999999/comment"),
        format!("/alerts/{root}/observables/x/comment"),
    ] {
        let response = stack
            .post(&missing, &[("comment", "x")])
            .header("cookie", cookie(&carol_session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{missing}");
    }
    let cross_site = stack
        .post(&path, &[("comment", "x")])
        .header("cookie", cookie(&carol_session))
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .expect("answered");
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);
    let unreadable = stack
        .get(&path)
        .header("cookie", cookie(&bob_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(unreadable.status(), StatusCode::FORBIDDEN);
    let anonymous = stack
        .post(&path, &[("comment", "x")])
        .send()
        .await
        .expect("answered");
    assert_eq!(anonymous.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&anonymous), "/login");
    assert_eq!(stack.audit_count().await, audits + 1);
}

/// Comment and directive forms read one observable directly rather than loading the whole alert
/// tree: an observable past `MAX_TREE_OBSERVABLES` is still found with its alert title, display
/// type and directives, a non-alert root stays 404, and a viewer without `alert:read` gets 403.
#[tokio::test]
async fn comment_and_directive_pages_read_one_observable_past_tree_limit() {
    let stack = stack().await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let Actor::User { id: alice_id, .. } = &alice else {
        panic!("a user")
    };
    stack
        .service
        .grant(
            &bootstrap(),
            &Holder::User(*alice_id),
            &PermissionPattern::new("observable", "write").expect("a pattern"),
            Effect::Allow,
        )
        .await
        .expect("granted");
    let _bob = user(&stack, "bob").await;
    let alice_session = session_of(&stack, "alice").await;
    let bob_session = session_of(&stack, "bob").await;

    let db = stack.test_db.db();
    let alert_root = ace_core::tree::NewRoot {
        description: "Oversized <alert>".to_owned(),
        ..ace_core::tree::NewRoot::new("correlation")
    };
    let non_alert_root = ace_core::tree::NewRoot {
        description: "Not an alert".to_owned(),
        ..ace_core::tree::NewRoot::new("correlation")
    };
    let mut tx = db.begin().await.expect("begins");
    ace_core::tree::create_root(&mut tx, &alert_root)
        .await
        .expect("creates alert root");
    ace_core::tree::create_root(&mut tx, &non_alert_root)
        .await
        .expect("creates non-alert root");
    let non_alert_obs = ace_core::tree::upsert_observable(
        &mut tx,
        non_alert_root.id,
        &ace_results::NewObservable::new(
            ace_results::ObservableKind::Fqdn,
            "unalerted.example.com",
        ),
    )
    .await
    .expect("adds non-alert observable")
    .id;
    tx.commit().await.expect("commits");

    sqlx::query("UPDATE analysis.roots SET alerted_at = now() WHERE id = $1")
        .bind(alert_root.id)
        .execute(db.pool())
        .await
        .expect("marks alerted");
    sqlx::query(
        "INSERT INTO analysis.observables (root_id, type, value)
         SELECT $1, 'fqdn', 'o' || g || '.example.com'
         FROM generate_series(1, $2) AS g",
    )
    .bind(alert_root.id)
    .bind(ace_service::MAX_TREE_OBSERVABLES)
    .execute(db.pool())
    .await
    .expect("inserts filler observables");
    let tail_id: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.observables (root_id, type, value, display_type, directives)
         VALUES ($1, 'ipv4', '198.51.100.7', 'Source IP', ARRAY['crawl'])
         RETURNING id",
    )
    .bind(alert_root.id)
    .fetch_one(db.pool())
    .await
    .expect("inserts tail observable");

    let id = alert_root.id;
    let detection: i64 = sqlx::query_scalar(
        "INSERT INTO analysis.detections(root_id,observable_id,description)
         VALUES ($1,$2,'Tail finding') RETURNING id",
    )
    .bind(id)
    .bind(tail_id)
    .fetch_one(db.pool())
    .await
    .expect("detection");
    land(
        &stack,
        id,
        ace_core::tree::ObservableId(tail_id),
        "rdap_analyzer",
        &stub_result("rdap_analysis", "Tail analysis"),
    )
    .await;
    let result: i64 = sqlx::query_scalar(
        "UPDATE analysis.results SET error='missing reply' WHERE root_id=$1 RETURNING id",
    )
    .bind(id)
    .fetch_one(db.pool())
    .await
    .expect("result");
    // The result and its children are all past the full tree's limit. Neither an ignored
    // addition nor an ignored observable should consume one of the visible places.
    sqlx::query(
        "WITH children AS (
            INSERT INTO analysis.observables (root_id, type, value, ignored)
            SELECT $1, 'fqdn', 'child-' || i || '.example', i = 1
            FROM generate_series(1, $3) i ORDER BY i RETURNING id, value
         )
         INSERT INTO analysis.result_additions(root_id, result_id, observable_id, ignored)
         SELECT $1, $2, id, value = 'child-2.example' FROM children ORDER BY id",
    )
    .bind(id)
    .bind(result)
    .bind(503)
    .execute(db.pool())
    .await
    .expect("children");
    // The GUI also checks result ownership, so a 404 alone would miss a service regression.
    let child: i64 = sqlx::query_scalar(
        "SELECT id FROM analysis.observables WHERE root_id = $1 AND value = 'child-3.example'",
    )
    .bind(id)
    .fetch_one(db.pool())
    .await
    .expect("child");
    assert!(matches!(
        stack
            .service
            .alert_branch(&alice, id, child, Some(result))
            .await,
        Err(ace_service::ServiceError::NotFound(_))
    ));
    let read = |session: &str, path: &str| stack.get(path).header("cookie", cookie(session)).send();
    let preview = read(&alice_session, &format!("/alerts/{id}/preview"))
        .await
        .expect("preview")
        .text()
        .await
        .expect("HTML");
    let other = list_alert(&stack, "Other", "2026-01-12T10:35:00Z", None).await;
    for (label, target) in [
        ("Tail finding", format!(r#"id="d{detection}""#)),
        ("198.51.100.7", format!(r#"id="o{tail_id}""#)),
        ("rdap_analyzer", "missing reply".to_owned()),
    ] {
        let link = preview
            .split("<a ")
            .find(|link| link.contains(&format!(">{label}</a>")))
            .expect("preview link");
        let href = attribute(&format!(" {link}"), "href").expect("destination");
        let page = read(&alice_session, &href).await.expect("linked page");
        assert_eq!(page.status(), StatusCode::OK, "{href}");
        let html = page.text().await.expect("HTML");
        assert!(html.contains(&target), "missing {target} at {href}");
        if label == "Tail finding" {
            continue;
        }
        let mismatch = href.replace(&id.to_string(), &other.to_string());
        assert_eq!(
            read(&alice_session, &mismatch)
                .await
                .expect("different alert")
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            read(&bob_session, &href)
                .await
                .expect("without alert:read")
                .status(),
            StatusCode::FORBIDDEN
        );
        if label == "rdap_analyzer" {
            assert!(href.contains(&format!("/results/{result}")));
            let links: Vec<_> = html
                .split("<a ")
                .filter(|link| link.contains("child-"))
                .collect();
            assert_eq!(links.len(), 500);
            assert!(links[0].contains("child-3.example"));
            assert!(links[499].contains("child-502.example"));
            assert!(html.contains("Showing the first 500 observables"));
            let child = attribute(&format!(" {}", links[0]), "href").expect("child link");
            let branch = read(&alice_session, &child).await.expect("child page");
            assert_eq!(branch.status(), StatusCode::OK);
            assert!(
                branch
                    .text()
                    .await
                    .expect("HTML")
                    .contains("child-3.example")
            );
        }
    }

    let comment_path = format!("/alerts/{}/observables/{tail_id}/comment", alert_root.id);
    let directive_path = format!("/alerts/{}/observables/{tail_id}/directives", alert_root.id);

    let comment_form = stack
        .get(&comment_path)
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(comment_form.status(), StatusCode::OK);
    let comment_html = comment_form.text().await.expect("a page");
    contains_all(
        &comment_html,
        &[
            "<h1>Oversized &#60;alert&#62;</h1>",
            r#"<b class="type">Source IP (ipv4)</b> : <span class="value">198.51.100.7</span>"#,
        ],
    );

    let directive_form = stack
        .get(&directive_path)
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(directive_form.status(), StatusCode::OK);
    let directive_html = directive_form.text().await.expect("a page");
    contains_all(
        &directive_html,
        &[
            "<h1>Oversized &#60;alert&#62;</h1>",
            r#"<b class="type">Source IP (ipv4)</b> : <span class="value">198.51.100.7</span>"#,
            r#"value="crawl" checked disabled> <code>crawl</code>"#,
        ],
    );

    let audits = stack.audit_count().await;
    let posted = stack
        .post(&comment_path, &[("comment", "tail observable comment")])
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(posted.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&posted),
        format!("/alerts/{}?tree=full#o{tail_id}", alert_root.id)
    );
    assert_eq!(stack.audit_count().await, audits + 1);

    // Non-alert roots must return 404 even to a viewer with alert:read and observable:write.
    let non_alert_comment = format!(
        "/alerts/{}/observables/{}/comment",
        non_alert_root.id, non_alert_obs.0
    );
    let non_alert_directive = format!(
        "/alerts/{}/observables/{}/directives",
        non_alert_root.id, non_alert_obs.0
    );
    for path in [&non_alert_comment, &non_alert_directive] {
        let response = stack
            .get(path)
            .header("cookie", cookie(&alice_session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "GET {path}");
    }
    let response = stack
        .post(&non_alert_comment, &[("comment", "should not work")])
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    // A viewer without alert:read gets 403 on both alerts and non-alert roots.
    for path in [
        &comment_path,
        &directive_path,
        &non_alert_comment,
        &non_alert_directive,
    ] {
        let response = stack
            .get(path)
            .header("cookie", cookie(&bob_session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "GET {path}");
    }
    for path in [&comment_path, &non_alert_comment] {
        let response = stack
            .post(path, &[("comment", "forbidden")])
            .header("cookie", cookie(&bob_session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "POST {path}");
    }
}

/// A site's directive, such as `locate_file` (PLAN.md decision 31).
const LOCATE_FILE: ace_service::Directive = ace_service::Directive::new(
    "locate_file",
    "locate the on-disk host(s) and path(s) of this file by its SHA256",
);

/// Add Directive (PLAN.md decision 31): the menu's link on every observable, its form of the binary's
/// directives (ace3's and the site's) under `alert:read`, and its post under `observable:write`, which adds
/// the ticked ones, audits it, analyzes the alert again and goes back to the observable in the tree. A
/// directive the binary doesn't list is refused.
#[tokio::test]
async fn add_directive_adds_the_ticked_directives() {
    let stack = stack_from(|service| {
        Gui::new(
            service.with_directives(
                ace_sdk::directives::directive_list(&[LOCATE_FILE]).expect("a valid list"),
            ),
            Transport::Plain,
        )
    })
    .await;
    let alice = user(&stack, "alice").await;
    grant_alert_read(&stack, &alice).await;
    let carol = user(&stack, "carol").await;
    grant_alert_read(&stack, &carol).await;
    let _bob = user(&stack, "bob").await;
    let (root, fqdn) = splunk_alert(&stack).await;
    let alice_session = session_of(&stack, "alice").await;
    let alert = stack
        .get(&format!("/alerts/{root}"))
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    let path = format!("/alerts/{root}/observables/{}/directives", fqdn.0);
    assert!(
        alert.contains(&format!(r#"<a href="{path}">Add Directive</a>"#)),
        "{alert}"
    );

    let form = stack
        .get(&path)
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(form.status(), StatusCode::OK);
    let form = form.text().await.expect("a page");
    assert!(inline_free(&form));
    contains_all(
        &form,
        &[
            &format!(r#"<form method="post" action="{path}" class="section">"#),
            r#"<b class="type">fqdn</b> : <span class="value">www.example.com</span>"#,
            r#"<input type="checkbox" name="directive" value="crawl"> <code>crawl</code> <span class="muted">crawl the URL</span>"#,
            r#"<input type="checkbox" name="directive" value="locate_file"> <code>locate_file</code>"#,
            r#"<button type="submit">Add Directive</button>"#,
        ],
    );
    // the five built in and the site's one, and none that only ACE adds
    assert_eq!(form.matches(r#"name="directive""#).count(), 6);
    assert!(!form.contains("exclude_all"));

    // alice can read the alert but not change its observables
    let audits = stack.audit_count().await;
    let refused = stack
        .post(&path, &[("directive", "crawl")])
        .header("cookie", cookie(&alice_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(stack.audit_count().await, audits);

    let Actor::User { id, .. } = &carol else {
        panic!("a user")
    };
    stack
        .service
        .grant(
            &bootstrap(),
            &Holder::User(*id),
            &PermissionPattern::new("observable", "write").expect("a pattern"),
            Effect::Allow,
        )
        .await
        .expect("granted");
    let carol_session = session_of(&stack, "carol").await;
    let bob_session = session_of(&stack, "bob").await;
    let audits = stack.audit_count().await;
    let added = stack
        .post(
            &path,
            &[("directive", "locate_file"), ("directive", "crawl")],
        )
        .header("cookie", cookie(&carol_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(added.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&added),
        format!("/alerts/{root}?tree=full#o{}", fqdn.0)
    );
    assert_eq!(stack.audit_count().await, audits + 1);
    let directives: Vec<String> =
        sqlx::query_scalar("SELECT directives FROM analysis.observables WHERE id = $1")
            .bind(fqdn.0)
            .fetch_one(stack.test_db.db().pool())
            .await
            .expect("reads");
    assert_eq!(directives, ["locate_file", "crawl"]);
    // the form shows them set, and they can't be ticked off
    let form = stack
        .get(&path)
        .header("cookie", cookie(&carol_session))
        .send()
        .await
        .expect("answered")
        .text()
        .await
        .expect("a page");
    assert!(
        form.contains(r#"value="locate_file" checked disabled> <code>locate_file</code>"#),
        "{form}"
    );
    assert!(form.contains("(already set)"));

    // a directive the binary doesn't list, none, no such observable, another site, no alert:read and no
    // session
    for bad in [
        vec![("directive", "exclude_all")],
        vec![("directive", "<b>x</b>")],
        vec![("other", "crawl")],
        vec![],
    ] {
        let response = stack
            .post(&path, &bad)
            .header("cookie", cookie(&carol_session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{bad:?}");
        let page = response.text().await.expect("a page");
        assert!(!page.contains("<b>x</b>"), "{page}");
    }
    for missing in [
        format!("/alerts/{root}/observables/999999/directives"),
        format!("/alerts/{root}/observables/x/directives"),
        format!(
            "/alerts/{}/observables/{}/directives",
            uuid::Uuid::nil(),
            fqdn.0
        ),
    ] {
        let response = stack
            .post(&missing, &[("directive", "crawl")])
            .header("cookie", cookie(&carol_session))
            .send()
            .await
            .expect("answered");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{missing}");
    }
    let cross_site = stack
        .post(&path, &[("directive", "crawl")])
        .header("cookie", cookie(&carol_session))
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .expect("answered");
    assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);
    let unreadable = stack
        .get(&path)
        .header("cookie", cookie(&bob_session))
        .send()
        .await
        .expect("answered");
    assert_eq!(unreadable.status(), StatusCode::FORBIDDEN);
    let anonymous = stack
        .post(&path, &[("directive", "crawl")])
        .send()
        .await
        .expect("answered");
    assert_eq!(anonymous.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&anonymous), "/login");
    assert_eq!(stack.audit_count().await, audits + 1);
}

/// The form drawn alone: every directive the observable has that the list doesn't offer is named, and a
/// form with nothing left to tick has no button.
#[test]
fn the_directive_form_names_what_it_does_not_offer() {
    let (tree, _) = fixture_tree();
    let mut observable = tree.observables[0].clone();
    observable.directives = vec!["crawl".to_owned(), "original_email".to_owned()];
    let only = ace_service::DirectiveList::builtin();
    let (choices, others) = ace_gui::actions::directive_choices(&only, &observable.directives);
    assert_eq!(others, ["original_email"]);
    assert_eq!(choices.iter().filter(|c| c.set).count(), 1);
    let page = |choices: Vec<ace_gui::actions::DirectiveChoice>| {
        ace_gui::actions::DirectivePage {
            layout: Layout::new("n0nce", Theme::Dark, Some("alice".to_owned()), "/"),
            alert_id: tree.alert.summary.id,
            alert_title: "<title>".to_owned(),
            observable_id: observable.id,
            label: observable.display_label(),
            value: "<script>alert(1)</script>".to_owned(),
            choices,
            others: others.clone(),
            refused: vec!["<b>refused</b>".to_owned()],
        }
        .render()
        .expect("renders")
    };
    let html = page(choices.clone());
    assert!(inline_free(&html));
    assert!(
        html.contains("so it isn't ticked: <code>&#60;b&#62;refused&#60;/b&#62;</code>"),
        "{html}"
    );
    assert!(
        html.contains("Also set: <code>original_email</code>"),
        "{html}"
    );
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains(r#"<button type="submit">Add Directive</button>"#));
    let all_set = choices
        .into_iter()
        .map(|choice| ace_gui::actions::DirectiveChoice {
            set: true,
            ..choice
        })
        .collect();
    let html = page(all_set);
    assert!(!html.contains(">Add Directive</button>"));
    assert!(html.contains("The observable has every directive this list offers."));
}

/// PLAN.md decision 60: the Add Directive form's link ticks the boxes it names in advance, and only
/// that: following it adds nothing, a name the list doesn't offer ticks nothing and is named back
/// escaped, one the observable has stays ticked and disabled, and the analyst's post adds what's ticked
/// with its permission check and audit row, as any other.
#[tokio::test]
async fn a_link_ticks_the_add_directive_form_in_advance() {
    let stack = stack_from(|service| {
        Gui::new(
            service.with_directives(
                ace_sdk::directives::directive_list(&[LOCATE_FILE]).expect("a valid list"),
            ),
            Transport::Plain,
        )
    })
    .await;
    let carol = user(&stack, "carol").await;
    grant_alert_read(&stack, &carol).await;
    let Actor::User { id, .. } = &carol else {
        panic!("a user")
    };
    stack
        .service
        .grant(
            &bootstrap(),
            &Holder::User(*id),
            &PermissionPattern::new("observable", "write").expect("a pattern"),
            Effect::Allow,
        )
        .await
        .expect("granted");
    let session = session_of(&stack, "carol").await;
    let (root, fqdn) = splunk_alert(&stack).await;
    let target = ace_gui::actions::ActionTarget {
        alert: root,
        observable: fqdn.0,
        kind: "fqdn",
        value: "www.example.com",
        has_file: false,
    };
    let path = format!("/alerts/{root}/observables/{}/directives", fqdn.0);
    assert_eq!(ace_gui::actions::add_directive_href(&target, &[]), path);
    let form = |href: String| {
        let request = stack.get(&href).header("cookie", cookie(&session));
        async move {
            let response = request.send().await.expect("answered");
            assert_eq!(response.status(), StatusCode::OK, "{href}");
            let page = response.text().await.expect("a page");
            assert!(inline_free(&page));
            page
        }
    };
    let directives = || async {
        sqlx::query_scalar::<_, Vec<String>>(
            "SELECT directives FROM analysis.observables WHERE id = $1",
        )
        .bind(fqdn.0)
        .fetch_one(stack.test_db.db().pool())
        .await
        .expect("reads")
    };
    let audits = stack.audit_count().await;

    // a box ticked by the link, the others not, and nothing added by following it
    let href = ace_gui::actions::add_directive_href(&target, &["locate_file"]);
    assert_eq!(href, format!("{path}?directive=locate_file"));
    let page = form(href).await;
    contains_all(
        &page,
        &[
            &format!(r#"<form method="post" action="{path}" class="section">"#),
            r#"<input type="checkbox" name="directive" value="locate_file" checked> <code>locate_file</code>"#,
            r#"<input type="checkbox" name="directive" value="crawl"> <code>crawl</code>"#,
            r#"<button type="submit">Add Directive</button>"#,
        ],
    );
    assert_eq!(page.matches(" checked").count(), 1, "{page}");
    assert!(!page.contains(r#"class="warning""#), "{page}");
    // two at once
    let page = form(ace_gui::actions::add_directive_href(
        &target,
        &["crawl", "locate_file"],
    ))
    .await;
    assert_eq!(page.matches(" checked>").count(), 2, "{page}");
    assert_eq!(stack.audit_count().await, audits);
    assert!(directives().await.is_empty());

    // a name the list doesn't offer, one only ACE adds among them, ticks nothing and is named back
    let page = form(format!(
        "{path}?directive=no_such_directive&directive=exclude_all&directive=no_such_directive"
    ))
    .await;
    assert!(!page.contains(" checked"), "{page}");
    assert_eq!(page.matches(r#"name="directive""#).count(), 6);
    assert!(
        page.contains(
            "so it isn't ticked: <code>no_such_directive</code>, <code>exclude_all</code></p>"
        ),
        "{page}"
    );
    // a hostile one is escaped, and cut short
    let hostile = format!("<script>alert(1)</script>\"><img src=x>{}", "a".repeat(200));
    let page = form(format!(
        "{path}?directive={}",
        ace_gui::actions::encode(&hostile)
    ))
    .await;
    assert!(!page.contains("<script>alert(1)"), "{page}");
    assert!(!page.contains("<img src=x>"), "{page}");
    assert!(
        page.contains(
            "<code>&#60;script&#62;alert(1)&#60;/script&#62;&#34;&#62;&#60;img src=x&#62;aaa"
        ),
        "{page}"
    );
    assert!(!page.contains(&"a".repeat(64)), "cut to 64 characters");
    assert!(!page.contains(" checked"), "{page}");

    // the analyst's post of the ticked form adds it, under observable:write, with its audit row
    let added = stack
        .post(&path, &[("directive", "locate_file")])
        .header("cookie", cookie(&session))
        .send()
        .await
        .expect("answered");
    assert_eq!(added.status(), StatusCode::SEE_OTHER);
    assert_eq!(stack.audit_count().await, audits + 1);
    assert_eq!(directives().await, ["locate_file"]);
    let sources: Vec<String> = sqlx::query_scalar(
        "SELECT source::text FROM analysis.directive_sources WHERE observable_id = $1 AND directive = 'locate_file'",
    )
    .bind(fqdn.0)
    .fetch_all(stack.test_db.db().pool())
    .await
    .expect("reads");
    assert_eq!(sources, ["analyst"]);

    // one the observable has already is ticked and disabled, as without the link
    let page = form(ace_gui::actions::add_directive_href(
        &target,
        &["locate_file", "crawl"],
    ))
    .await;
    contains_all(
        &page,
        &[
            r#"value="locate_file" checked disabled> <code>locate_file</code>"#,
            r#"value="crawl" checked> <code>crawl</code>"#,
        ],
    );
    assert_eq!(stack.audit_count().await, audits + 1);
}
