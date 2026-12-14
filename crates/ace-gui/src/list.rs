//! The alert list (PLAN.md 5.10): ace3's `analysis/manage.html` and its partials `_manage_filter_bar.html`,
//! `_manage_alert_table.html`, `_manage_columns.html`, `_manage_column_chooser.html`, `_manage_refresh.html`
//! and `alert_filter_input.html`, at `/`, where ace3's home page goes.
//!
//! The list reads through `Service::alerts` with the alert screen's filters (`ace_service::filters`), the
//! same model and query as the JSON API's list, so a share link means the same in both. The page's state is
//! its URL: `f` repeated, in ace3's share-link encoding, `sort`, `dir`, `size` and `after`, the cursor. ace3
//! keeps a session's filter, sort and page in its session and in scratch rows, and its share link is a
//! second form of it; here the URL is both, so a reload, the back button and a copied link all show the same
//! list, and nothing is written to look at one. Every control is a link or a form, so the page works
//! without its script:
//! - The filter bar is ace3's: each filter as a chip whose values and name are links that remove them, the
//!   quick filters (the user's pinned saved filters) as links, Reset (ace3's default, `_default_filters`:
//!   `disposition:OPEN`, `owner:None,$USER` and `queue:$USER_QUEUE`, the open alerts that are nobody's or
//!   the viewer's, in the viewer's default queue) and Clear. ace3 writes the viewer's name and queue into
//!   the filter; here they're `$USER` and `$USER_QUEUE`, read when the list is, so a copied Reset link
//!   means the same for whoever opens it.
//! - ace3's filter modal is a form whose fields fold one filter into the URL's and come back to it
//!   (`ListQuery::parse`). An unknown filter in a link is left out with a warning, as ace3's link decoder
//!   does; a malformed one shows the list without filters, saying why, where ace3 redirects to a bare page.
//! - The columns are 5.7's `manage_columns` preference, and ace3's drag-and-drop chooser is a form per
//!   move, show or hide, which writes it through `Service::set_preference`.
//! - Saved filters are `Service::saved_filters`, and the forms here save one, delete one and pin or unpin
//!   one as a quick filter, each through the service with its audit row. They post to
//!   `crate::saved_filters`, whose manage page, linked as "Manage…", renames and reorders them (5.11).
//! - A column header sorts by it, ace3's orders that ace-rs's alerts have fields for, and the pager is a
//!   keyset: First and Next. ace3's offset pager also jumps back and to the end, which a keyset can't do
//!   without a second cursor; the back button goes back.
//! - Export goes to the JSON API's CSV and NDJSON exports with the same filters, in the viewer's timezone.
//!
//! Refresh: ace3's page polls `manage_refresh` every 30 seconds, while the tab is visible and no dialog is
//! open, and morphs in the new list. This does the same with Datastar: `data-on-interval` gets
//! `/alerts/list`, the same query, every `REFRESH_SECONDS` while `document.hidden` is false, and the answer
//! is the list's fragment, which Datastar morphs in by its id. It's a bounded poll, not 5.8's stream,
//! because what changes a list is any alert's arrival or disposition, which nothing notifies, and a list's
//! read is a page, not a tree. Its bounds, as 5.8's: the interval is the server's, in the page; a refresh
//! reads one page, of at most `MAX_PAGE_SIZE`, under the list's `LIST_TIMEOUT`; at most
//! `REFRESH_LIMITS` refreshes run at once in all and for one user, and past either the answer is 503 and
//! the page stays as it was; each one authenticates again, so a logout ends it, a Datastar request without
//! a session getting 401; and it holds nothing between polls.
//!
//! Selection: a row's checkbox belongs to the bulk form outside the refreshed fragment (`form="bulk"`), so
//! a plain submit sends the ticked rows. Datastar keeps the ticked ids in `$_sel`, as ace3 does, and each
//! checkbox's `data-effect` ticks it again after a refresh morphs the list. An id is a uuid, and the
//! expressions hold no outside text: the refresh URL is read from `data-refresh`, an attribute askama
//! escapes, through `el.dataset`.
//!
//! A range of rows is ticked as in ace3 since `5fb36276` (`manage_alerts.js`): shift+click on a row's box
//! sets every row from the last one clicked to this one to this one's new state, ticked or not, and
//! pressing on a box and dragging over other rows sets the rows between to the first box's new state,
//! putting back the rows the pointer leaves again. The page loads `static/select.js`, `static/preview.js` and
//! `static/disposition.js` from this origin with the response's nonce. The selection handlers share
//! the anchor and the drag state. They send `#alert-page` one `ace-select` event
//! with the ids to tick and to untick, and the page's `data-on:ace-select` folds them into `$_sel`, so
//! the boxes follow `$_sel` as they do for a single click, and the bulk forms read them as before. At the
//! edges it is ace3's:
//! - The anchor is the row last clicked or dragged to, by its id, and outlives a refresh. If the refresh
//!   dropped that row, a shift+click ticks its own box only and becomes the anchor. A range reaches the
//!   rows between the two as the list is now, so a row a refresh brought in between them is in it, and
//!   nothing is ticked that isn't between the two rows the analyst chose.
//! - A shift+click that unticks its box unticks the range. A shift+click on the anchor itself is a plain
//!   click. With no anchor yet, the first shift+click is a plain click.
//! - The box at the head of the column ticks or unticks every row and leaves the anchor where it was.
//! - A drag started with shift held does nothing; one released outside the window ends when the pointer
//!   comes back with no button down; one released back on its first box leaves that box as the drag set
//!   it.
//!
//! Where it differs from ace3's script, each for a reason:
//! - ace3 sets each box and fires its change event, one at a time, and a shift+click waits a turn of the
//!   event loop so the clicked box's own change lands first. Here the range is one event that holds the
//!   clicked box too, so there's one write to `$_sel` and nothing to wait for.
//! - ace3's `preventDefault` on the press, which stops the rows' text being selected, also stops the box
//!   taking the focus. Here the script gives the box the focus, so Tab and Space carry on from the box
//!   that was clicked.
//! - The keyboard: Shift+Space on a focused box is a shift+click in a browser, so it ticks the range from
//!   the anchor, and a box toggled with Space is the anchor. ace3's handler reads the same click, so it
//!   should do the same, but nothing in ace3 says so or tests it; here the e2e's browser checks it.
//! - A drag acts when the pointer enters another row, not on every move within one.
//! - Without the script (it failed to load, or scripts are off) each box still ticks by itself and the
//!   bulk forms still post the ticked rows.
//!
//! The alert list, the event page and a single alert share a disposition review. The button reviews
//! the ticked alerts or the alert on its own page. Pressing `f` reviews only the focused alert.
//! Without JavaScript a POST draws the review page. Only the confirmation button sends `confirm`.
//! `Service::disposition` checks the reviewed version and `alert:write` under the same
//! transaction as the comment and audit. Each alert can succeed or fail independently. An alert
//! another analyst owns needs a separate takeover review. Its `take_owned` field pairs each alert
//! with its owner, so one that changed hands since stays with its new owner. The menu offers the
//! site's dispositions an analyst may choose, in their order, as ace3's modal does (`Dispositions`), and the
//! filter editor's suggestions are all of them. A disposition with `show_save_to_event`, chosen in ace3's
//! modal, shows its Save to Event button, which opens the event modal for the alerts; here the answer page
//! has that button, a form to the add-to-event page with the alerts dispositioned, for a viewer with
//! `event:write`. The list's Disposition cell is a badge in the disposition's `css`. At most
//! `MAX_BULK` alerts go in one request. "Add to Event" is the same form's other button, which opens
//! `crate::events`' page with the ticked alerts (5.11's events area). ace3's other bulk actions (review,
//! comment, tags, remediation, add observable) come with what they write.
//!
//! Ownership (PLAN.md 7.17) is ace3's Take Ownership and Assign Ownership, on the ticked rows here and on
//! one alert on its page (`crate::alert`): two more buttons of the bulk form, for a viewer with
//! `alert:write`, which post to `/alerts/owner`, through `Service::change_alert_owner`. Assign offers the
//! enabled users and nobody, which unassigns. When nothing was left alone the answer goes back where it
//! came from, as ace3 refreshes its list; otherwise a page says what was left with whom, with the same
//! confirming form as a disposition's. The Owner column is ace3's: who owns the alert, which a click
//! narrows the list to, and its header sorts by it.
//!
//! The Queue column is ace3's (PLAN.md 7.13): the alert's queue, which a click narrows the list to, as a
//! click on a disposition does, and its header sorts by it. A person new to the list gets ace3's `Last 24h`
//! and `Last 7d` quick filters (`Service::seed_saved_filters`), written when the page is drawn and never by
//! the refresh, as in ace3.
//!
//! The Commonalities panel (PLAN.md 7.23) is `crate::commonalities`: the list's URL shows it, or else the
//! viewer's `alert_commonalities` preference, which only the panel's own controls write, each a
//! same-origin post (`POST /preferences/alert-commonalities`, decision 72), and the page and its refresh
//! draw it above the table.
//!
//! ace3's search box is the form above the filters, which asks `crate::search`'s page with the list's
//! filters (PLAN.md 7.11). What ace3's page has that this leaves out: the queue-mix warning and the
//! favicon dot.
//!
//! The Remediation column and filter are ace3's (PLAN.md 5.16). The column is each alert's email
//! remediation coverage, `Coverage::status_label` with a line per email in its title, read for the
//! whole page at once by `Service::remediation_coverage_if_allowed` and drawn by the page and its refresh in the
//! event page's badges (`with_remediation`); like those badges it needs `remediation:read`, and a viewer
//! without it sees the column empty. The filter is a [source, state] pair, which the editor takes as
//! the type (the source, `Any` when left empty) and the value (the state, which it suggests).

use std::collections::HashMap;

use ace_service::Dispositions;
use ace_service::filters::{self, FilterKind, FilterScreen};
use ace_service::{
    Actor, AlertPage, AlertQuery, AlertSort, AlertSummary, AnalysisState, FilterEntry, FilterValue,
    MANAGE_COLUMNS, ManageColumn, ManageColumnsPreference, OwnerChoice, OwnershipCheck,
    PreferenceValue, SavedFilter, ServiceError, SkippedAlert, UserId, describe_skipped,
};
use askama::Template;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use uuid::Uuid;

use crate::Gui;
use crate::session::{Failure, SignedIn, SignedInActor, local_path, render, see_other};
use crate::templates::Layout;

/// A page's alerts when the URL doesn't say, ace3's `page_size`.
pub const DEFAULT_PAGE_SIZE: u32 = 50;
/// The most alerts one page of the list draws.
pub const MAX_PAGE_SIZE: u32 = 200;
/// How often an open list refreshes, ace3's `manage_auto_refresh_seconds`.
pub const REFRESH_SECONDS: u32 = 30;
/// How many refreshes run at once, in all and for one user.
pub const REFRESH_LIMITS: (usize, usize) = (64, 4);
/// The most alerts one bulk disposition takes.
pub const MAX_BULK: usize = 500;
/// The largest bulk form: `MAX_BULK` ids and the rest.
pub(crate) const MAX_BULK_FORM_BYTES: usize = 64 << 10;

/// The list as its URL asks for it.
#[derive(Debug, Clone, PartialEq)]
pub struct ListQuery {
    pub filters: Vec<FilterEntry>,
    pub sort: AlertSort,
    pub descending: bool,
    pub size: u32,
    pub after: Option<String>,
    /// The Commonalities panel (`crate::commonalities`): whether it's shown, `common=1`, or hidden,
    /// `common=0`.
    pub commonalities: bool,
    /// The observables it doesn't group by, `ignore=type:value` repeated.
    pub ignore: Vec<String>,
    /// The groups showing every column, each by its key (`crate::commonalities`), `expand=` repeated.
    pub expand: Vec<Uuid>,
    /// Whether the URL said the panel's state, `common` or `ignore`; without it the viewer's
    /// `alert_commonalities` preference does (`with_panel_preference`, PLAN.md decision 72).
    pub panel_from_url: bool,
    /// Whether the viewer's stored panel state isn't the default, so a link to the default has to say
    /// `common=0` for the URL to win over it.
    pub panel_saved: bool,
}

impl Default for ListQuery {
    fn default() -> Self {
        ListQuery {
            filters: Vec::new(),
            sort: AlertSort::AlertDate,
            descending: true,
            size: DEFAULT_PAGE_SIZE,
            after: None,
            commonalities: false,
            ignore: Vec::new(),
            expand: Vec::new(),
            panel_from_url: false,
            panel_saved: false,
        }
    }
}

/// What a list URL read as: its query, the warnings of a link that names filters this list doesn't have,
/// why its filters couldn't be read, and whether the editor's form added one, which goes back to the
/// URL that holds it.
#[derive(Debug, Clone, PartialEq)]
pub struct Parsed {
    pub query: ListQuery,
    pub warnings: Vec<String>,
    pub error: Option<String>,
    pub added: bool,
}

/// The pairs of a query string or a form.
pub(crate) fn pairs(text: &[u8]) -> Vec<(String, String)> {
    serde_urlencoded::from_bytes(text).unwrap_or_default()
}

pub(crate) fn one<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

pub(crate) fn all(pairs: &[(String, String)], name: &str) -> Vec<String> {
    pairs
        .iter()
        .filter(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
        .collect()
}

impl ListQuery {
    /// The list a URL's query asks for. A sort, direction, size or cursor that isn't one is an error, since
    /// only a hand-made URL has one.
    pub fn parse(pairs: &[(String, String)]) -> Result<Parsed, String> {
        let mut query = ListQuery::default();
        if let Some(sort) = one(pairs, "sort") {
            query.sort =
                AlertSort::named(sort).ok_or_else(|| format!("there's no order {sort:?}"))?;
        }
        query.descending = match one(pairs, "dir") {
            None | Some("desc") => true,
            Some("asc") => false,
            Some(other) => return Err(format!("dir is asc or desc, not {other:?}")),
        };
        if let Some(size) = one(pairs, "size") {
            query.size = size
                .parse()
                .ok()
                .filter(|size| (1..=MAX_PAGE_SIZE).contains(size))
                .ok_or_else(|| format!("a page holds 1 to {MAX_PAGE_SIZE} alerts"))?;
        }
        query.after = one(pairs, "after").map(str::to_owned);
        query.commonalities = match one(pairs, "common") {
            None | Some("0") => false,
            Some("1") => true,
            Some(other) => return Err(format!("common is 1 or 0, not {other:?}")),
        };
        query.ignore = all(pairs, "ignore");
        query.panel_from_url = one(pairs, "common").is_some() || !query.ignore.is_empty();
        if query.ignore.len() > ace_service::commonalities::MAX_IGNORED {
            return Err(format!(
                "at most {} observables are ignored",
                ace_service::commonalities::MAX_IGNORED
            ));
        }
        query.expand = all(pairs, "expand")
            .iter()
            .map(|key| {
                key.parse()
                    .map_err(|_| format!("{key:?} isn't a group's key"))
            })
            .collect::<Result<_, _>>()?;
        if query.expand.len() > MAX_PAGE_SIZE as usize {
            return Err(format!("at most {MAX_PAGE_SIZE} groups are expanded"));
        }
        let (mut filters, warnings, mut error) =
            match filters::decode(FilterScreen::Alerts, &all(pairs, "f"), false) {
                Ok((filters, warnings)) => (filters, warnings, None),
                Err(error) => (
                    Vec::new(),
                    Vec::new(),
                    Some(format!(
                        "{error}; the list is shown without the link's filters"
                    )),
                ),
            };
        let mut added = false;
        if let Some(slug) = one(pairs, "add").filter(|slug| !slug.is_empty()) {
            let value = one(pairs, "value").unwrap_or("").trim().to_owned();
            match FilterScreen::Alerts
                .filters()
                .iter()
                .find(|spec| spec.slug == slug)
            {
                None => error = Some(format!("there's no filter {slug:?}")),
                Some(spec) => {
                    let value = match spec.kind {
                        FilterKind::Pair => FilterValue::Pair(
                            one(pairs, "type")
                                .map(str::trim)
                                .filter(|kind| !kind.is_empty())
                                .unwrap_or(filters::ANY_TYPE)
                                .to_owned(),
                            value,
                        ),
                        _ => FilterValue::Text(value),
                    };
                    let mut with = filters.clone();
                    with.push(FilterEntry::new(
                        spec.name,
                        one(pairs, "not").is_some(),
                        vec![value],
                    ));
                    match filters::check(FilterScreen::Alerts, &with) {
                        Ok(checked) => {
                            filters = checked;
                            added = true;
                        }
                        Err(why) => error = Some(why.to_string()),
                    }
                }
            }
            query.after = None;
        }
        query.filters = filters;
        Ok(Parsed {
            query,
            warnings,
            error,
            added,
        })
    }

    /// The filters' `f` values.
    pub fn f(&self) -> Vec<String> {
        filters::encode(FilterScreen::Alerts, &self.filters).unwrap_or_default()
    }

    fn pairs_with(
        &self,
        filters: &[FilterEntry],
        sort: AlertSort,
        descending: bool,
        after: Option<&str>,
    ) -> Vec<(&'static str, String)> {
        let mut pairs: Vec<(&'static str, String)> = filters::encode(FilterScreen::Alerts, filters)
            .unwrap_or_default()
            .into_iter()
            .map(|f| ("f", f))
            .collect();
        if sort != AlertSort::default() {
            pairs.push(("sort", sort.as_str().to_owned()));
        }
        if !descending {
            pairs.push(("dir", "asc".to_owned()));
        }
        if self.size != DEFAULT_PAGE_SIZE {
            pairs.push(("size", self.size.to_string()));
        }
        if let Some(after) = after {
            pairs.push(("after", after.to_owned()));
        }
        pairs.extend(self.panel_pairs());
        pairs
    }

    /// The Commonalities panel's state, which every link of the list carries.
    pub(crate) fn panel_pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if self.commonalities {
            pairs.push(("common", "1".to_owned()));
        } else if !self.ignore.is_empty() || self.panel_saved {
            // hidden, said, since without `common` the viewer's stored state would show it
            pairs.push(("common", "0".to_owned()));
        }
        pairs.extend(self.ignore.iter().map(|spec| ("ignore", spec.clone())));
        pairs.extend(self.expand.iter().map(|key| ("expand", key.to_string())));
        pairs
    }

    /// This page of the list with its panel's state changed by `change`.
    pub(crate) fn changed(&self, change: impl FnOnce(&mut ListQuery)) -> String {
        let mut query = self.clone();
        change(&mut query);
        query.at("/")
    }

    fn url(path: &str, pairs: &[(&'static str, String)]) -> String {
        if pairs.is_empty() {
            return path.to_owned();
        }
        format!(
            "{path}?{}",
            serde_urlencoded::to_string(pairs).expect("pairs of text encode")
        )
    }

    /// This list at another path, such as its refresh, with its cursor.
    pub fn at(&self, path: &str) -> String {
        ListQuery::url(
            path,
            &self.pairs_with(
                &self.filters,
                self.sort,
                self.descending,
                self.after.as_deref(),
            ),
        )
    }

    /// The first page of this list with other filters.
    pub(crate) fn with_filters(&self, filters: &[FilterEntry]) -> String {
        ListQuery::url(
            "/",
            &self.pairs_with(filters, self.sort, self.descending, None),
        )
    }

    /// The first page in another order.
    fn sorted(&self, sort: AlertSort, descending: bool) -> String {
        ListQuery::url("/", &self.pairs_with(&self.filters, sort, descending, None))
    }

    fn page(&self, after: Option<&str>) -> String {
        ListQuery::url(
            "/",
            &self.pairs_with(&self.filters, self.sort, self.descending, after),
        )
    }

    fn alert_query(&self, tz: Tz) -> AlertQuery {
        AlertQuery {
            filters: self.filters.clone(),
            sort: self.sort,
            descending: self.descending,
            tz,
        }
    }
}

/// A column's header: its label, and the link that sorts by it, if it sorts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub id: &'static str,
    pub label: String,
    pub href: Option<String>,
    /// `↓` or `↑` on the column the list is sorted by, as ace3's.
    pub arrow: &'static str,
}

/// One cell of a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    pub id: &'static str,
    pub text: String,
    /// A badge's class, the disposition's `css`: the Disposition cell's.
    pub badge: Option<String>,
    pub title: Option<String>,
    pub href: Option<String>,
    /// What stands beside the text: the Description cell's SVS status and the root's tags.
    pub marks: Vec<Mark>,
    /// What stands under it: the Description cell's comments on the alert (PLAN.md 5.15), ace3's
    /// `(author) text`, oldest first, the first `SHOWN_ROW_COMMENTS` and then the rest behind a fold.
    pub comments: Vec<String>,
    pub more_comments: Vec<String>,
}

/// How many of an alert's comments its row shows before the fold, where ace3 folds them at a height.
pub const SHOWN_ROW_COMMENTS: usize = 3;

/// An alert's comments as its row shows them, before and behind the fold.
pub(crate) fn row_comments(
    comments: Option<&[ace_service::AlertComment]>,
) -> (Vec<String>, Vec<String>) {
    let mut lines: Vec<String> = comments
        .unwrap_or_default()
        .iter()
        .map(|comment| format!("({}) {}", comment.author_name(), comment.comment))
        .collect();
    let more = lines.split_off(lines.len().min(SHOWN_ROW_COMMENTS));
    (lines, more)
}

/// A word beside a cell's text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    pub text: String,
    /// `svs-status` or `tag`: its look.
    pub class: &'static str,
    pub title: Option<String>,
    /// Where it leads: the test run an SVS status names.
    pub href: Option<String>,
}

/// What stands beside an alert's description: what SVS makes of it (PLAN.md 7.10 batch 7b, ace3's SVS
/// status on the alert list), leading to the oldest run it's attributed to, and the root's tags.
fn marks(alert: &AlertSummary) -> Vec<Mark> {
    let mut marks = Vec::new();
    if let Some(svs) = &alert.svs {
        marks.push(Mark {
            text: svs.status.as_str().to_owned(),
            class: "svs-status",
            title: Some(crate::svs_alert::status_meaning(svs.status).to_owned()),
            href: svs.runs.first().map(|run| crate::svs::run_href(*run)),
        });
    }
    marks.extend(alert.tags.iter().map(|tag| Mark {
        text: tag.clone(),
        class: "tag",
        title: None,
        href: None,
    }));
    marks
}

/// One alert's row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub id: Uuid,
    pub title: String,
    pub decision_version: String,
    pub(crate) pulse: Option<crate::pulse::Event>,
    pub(crate) recognition: Option<crate::recognition::Summary>,
    pub cells: Vec<Cell>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuleGroup {
    pub rule: Option<String>,
    pub rows: Vec<usize>,
}

impl AlertList {
    async fn group_rules(&mut self, gui: &Gui, actor: &Actor) -> Result<(), ServiceError> {
        if self.rows.is_empty() {
            return Ok(());
        }
        let ids: Vec<_> = self.rows.iter().map(|row| row.id).collect();
        let mut rules = gui.service.alert_rules(actor, &ids).await?;
        // Preserve the first occurrence of each rule and the sort within it.
        // A missing ID gets a row of its own in its original position.
        let mut positions = HashMap::new();
        for (index, id) in ids.iter().enumerate() {
            let rule = rules.remove(id);
            let next = self.groups.len();
            let position = rule
                .as_ref()
                .map_or(next, |id| *positions.entry(id.clone()).or_insert(next));
            if position == next {
                self.groups.push(RuleGroup { rule, rows: vec![] });
            }
            self.groups[position].rows.push(index);
        }
        Ok(())
    }
}

/// The list's table and pager: what the page includes and what a refresh sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertList {
    pub(crate) groups: Vec<RuleGroup>,
    pub facets: Option<Vec<crate::casefile::Facet>>,
    pub headers: Vec<Header>,
    pub rows: Vec<Row>,
    /// How many alerts the filters match.
    pub total: i64,
    /// The first page, when this isn't it.
    pub first: Option<String>,
    pub next: Option<String>,
    /// The page's ids as JSON, for the box that ticks every row.
    pub ids: String,
    /// Why the filters couldn't be run, so nothing is listed: an Observable Pattern past its bounds
    /// (PLAN.md decision 39). In the fragment, which the refresh draws again, as ace3 puts it in the
    /// filter bar its refresh draws, since a list can start being refused between two refreshes.
    pub refused: Option<String>,
    /// The Commonalities panel, while the list's URL shows it (`crate::commonalities`).
    pub panel: Option<crate::commonalities::Panel>,
}

/// A filter in the bar, and links that take it or one of its values away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chip {
    pub name: String,
    pub inverted: bool,
    pub remove: String,
    pub values: Vec<(String, String)>,
}

/// A quick filter's badge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Badge {
    pub label: String,
    pub href: String,
    pub current: bool,
    /// How many alerts it matches, when its indicator is on.
    pub count: Option<i64>,
    /// Why it couldn't be counted, when its indicator is on and its filters were refused (PLAN.md
    /// decision 39): ace3's warning mark, whose tooltip is the reason, so it doesn't look like a filter
    /// with no alerts.
    pub refused: Option<String>,
}

/// A saved filter in the manage list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub href: String,
    pub quick: bool,
}

/// A column in the chooser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnChoice {
    pub id: &'static str,
    pub label: &'static str,
    pub shown: bool,
    pub required: bool,
    pub first: bool,
    pub last: bool,
}

/// The column chooser's rows for a `manage_columns` preference, in its order.
pub fn column_choices(columns: &ManageColumnsPreference) -> Vec<ColumnChoice> {
    let order: Vec<&'static ManageColumn> = columns
        .order
        .iter()
        .filter_map(|id| MANAGE_COLUMNS.iter().find(|column| column.id == id))
        .collect();
    order
        .iter()
        .enumerate()
        .map(|(at, column)| ColumnChoice {
            id: column.id,
            label: column.label,
            shown: !columns.hidden.iter().any(|id| id == column.id),
            required: column.required,
            first: at == 0,
            last: at + 1 == order.len(),
        })
        .collect()
}

/// A filter the editor can add.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorFilter {
    pub slug: &'static str,
    pub name: &'static str,
    pub hint: &'static str,
    /// Whether it's one of the commonly used filters, which the editor's menu lists first.
    pub common: bool,
}

/// The alert list's commonly used filters, by slug: the editor's menu lists them first and the rest
/// under them.
pub const COMMON_ALERT_FILTERS: &[&str] = &[
    "alert_date",
    "disposition",
    "owner",
    "queue",
    "observable",
    "tag",
    "description",
];

/// Everything the page shows besides its layout, from what the service read: the view function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListView {
    pub list: AlertList,
    pub chips: Vec<Chip>,
    pub f: Vec<String>,
    /// This page, for the forms to come back to.
    pub here: String,
    /// The saved filters' manage page, coming back here.
    pub manage: String,
    pub share: String,
    pub reset: String,
    pub clear: String,
    pub refresh: String,
    pub export_csv: String,
    pub export_ndjson: String,
    pub badges: Vec<Badge>,
    pub saved: Vec<Saved>,
    pub columns: Vec<ColumnChoice>,
    pub editor: Vec<EditorFilter>,
    /// ace3's filters this list doesn't have yet, with why.
    pub left_out: Vec<(&'static str, &'static str)>,
    /// The dispositions the bulk menu offers: the site's an analyst may choose, in order.
    pub dispositions: Vec<String>,
    /// The filter editor's suggested dispositions: every one the site has, in order.
    pub filter_dispositions: Vec<String>,
    /// The Remediation filter's states, which the editor suggests too (PLAN.md 5.16).
    pub remediation_states: &'static [&'static str],
    /// Who Assign offers (PLAN.md 7.17): the enabled users, for a viewer with `alert:write`.
    pub owners: Vec<OwnerOption>,
    /// Whether the viewer may take and assign alerts: `alert:write`.
    pub can_own: bool,
    /// Choices for bulk Add Observable on the alert list, for a viewer with `alert:write`.
    pub add_observable: Option<crate::add_observable::AddObservableForm>,
    pub warnings: Vec<String>,
    pub error: Option<String>,
    pub refresh_seconds: u32,
    /// Whether the Commonalities panel is shown, and the link that shows or hides it.
    pub commonalities: bool,
    pub commonalities_toggle: String,
    /// The panel's state, which the filter editor's form carries as hidden fields.
    pub panel_state: Vec<(&'static str, String)>,
}

/// A user Assign offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerOption {
    pub id: Uuid,
    pub name: String,
}

/// The users Assign offers, and whether the viewer may assign at all: None for one without
/// `alert:write`.
pub(crate) async fn owner_options(gui: &Gui, viewer: &SignedIn) -> Option<Vec<OwnerChoice>> {
    match gui
        .service
        .alert_owner_choices_if_allowed(&viewer.actor)
        .await
    {
        Ok(choices) => choices,
        Err(error) => {
            tracing::warn!(
                actor = %viewer.actor,
                error = &error as &dyn std::error::Error,
                "reading who an alert can be assigned to failed",
            );
            None
        }
    }
}

pub(crate) fn owner_option(choice: &OwnerChoice) -> OwnerOption {
    OwnerOption {
        id: choice.id.0,
        name: if choice.name == choice.username {
            choice.name.clone()
        } else {
            format!("{} ({})", choice.name, choice.username)
        },
    }
}

pub(crate) fn time_in(time: DateTime<Utc>, tz: Tz) -> String {
    time.with_timezone(&tz)
        .format("%Y-%m-%d %H:%M:%S")
        .to_string()
}

pub(crate) fn status(state: AnalysisState) -> &'static str {
    match state {
        AnalysisState::Running => "Analyzing",
        AnalysisState::Complete => "Complete",
        AnalysisState::Cancelled => "Cancelled",
    }
}

/// The filters with this one in place of any of its name, ace3's overlay when a row's value is clicked.
pub(crate) fn overlaid(filters: &[FilterEntry], name: &str, value: &str) -> Vec<FilterEntry> {
    let mut out: Vec<FilterEntry> = filters
        .iter()
        .filter(|entry| entry.name != name)
        .cloned()
        .collect();
    out.push(FilterEntry::text(name, false, &[value]));
    out
}

fn row(
    alert: &AlertSummary,
    columns: &[&ManageColumn],
    query: &ListQuery,
    tz: Tz,
    dispositions: &Dispositions,
) -> Row {
    let disposition = alert
        .disposition
        .clone()
        .unwrap_or_else(|| "OPEN".to_owned());
    let cells = columns
        .iter()
        .map(|column| match column.id {
            "date" => Cell {
                id: "date",
                text: time_in(alert.alerted_at, tz),
                badge: None,
                title: Some(alert.alerted_at.to_rfc3339()),
                href: None,
                marks: Vec::new(),
                comments: Vec::new(),
                more_comments: Vec::new(),
            },
            "description" => {
                let (comments, more_comments) = row_comments(alert.comments.as_deref());
                Cell {
                    id: "description",
                    text: alert.title.clone(),
                    badge: None,
                    title: None,
                    href: Some(format!("/alerts/{}", alert.id)),
                    marks: marks(alert),
                    comments,
                    more_comments,
                }
            }
            "queue" => Cell {
                id: "queue",
                href: Some(query.with_filters(&overlaid(&query.filters, "Queue", &alert.queue))),
                text: alert.queue.clone(),
                badge: None,
                title: None,
                marks: Vec::new(),
                comments: Vec::new(),
                more_comments: Vec::new(),
            },
            // ace3's owner cell: a click narrows the list to that owner's alerts
            "owner" => Cell {
                id: "owner",
                href: alert.owner.as_ref().map(|owner| {
                    query.with_filters(&overlaid(&query.filters, "Owner", &owner.name))
                }),
                text: alert
                    .owner
                    .as_ref()
                    .map(|owner| owner.name.clone())
                    .unwrap_or_default(),
                badge: None,
                title: alert
                    .owned_at
                    .map(|at| format!("since {}", at.to_rfc3339())),
                marks: Vec::new(),
                comments: Vec::new(),
                more_comments: Vec::new(),
            },
            "disposition" => Cell {
                id: "disposition",
                href: Some(query.with_filters(&overlaid(
                    &query.filters,
                    "Disposition",
                    &disposition,
                ))),
                text: disposition.clone(),
                badge: Some(dispositions.css(Some(&disposition)).to_owned()),
                title: None,
                marks: Vec::new(),
                comments: Vec::new(),
                more_comments: Vec::new(),
            },
            // filled for the page by `with_remediation`, for a viewer who reads remediations
            "remediation" => Cell {
                id: "remediation",
                text: String::new(),
                badge: None,
                title: None,
                href: None,
                marks: Vec::new(),
                comments: Vec::new(),
                more_comments: Vec::new(),
            },
            _ => Cell {
                id: "status",
                text: status(alert.analysis).to_owned(),
                badge: None,
                title: None,
                href: None,
                marks: Vec::new(),
                comments: Vec::new(),
                more_comments: Vec::new(),
            },
        })
        .collect();
    Row {
        id: alert.id,
        title: alert.title.clone(),
        pulse: None,
        recognition: None,
        decision_version: ace_service::disposition_version(
            alert.id,
            alert.disposition.as_deref(),
            alert.dispositioned_at,
        ),
        cells,
    }
}

/// The list's table and pager for a page the service read.
pub fn alert_list(
    page: &AlertPage,
    query: &ListQuery,
    columns: &ManageColumnsPreference,
    tz: Tz,
    dispositions: &Dispositions,
) -> AlertList {
    let visible = columns.visible();
    let zone = Utc::now().with_timezone(&tz).format("%Z").to_string();
    let headers = visible
        .iter()
        .map(|column| {
            let current = column.sort == Some(query.sort);
            let label = match column.id {
                "date" => format!("Date ({zone})"),
                "description" => format!("Alert ({})", page.total),
                _ => column.label.to_owned(),
            };
            Header {
                id: column.id,
                label,
                href: column.sort.map(|sort| {
                    let descending = if current {
                        !query.descending
                    } else {
                        sort == AlertSort::AlertDate
                    };
                    query.sorted(sort, descending)
                }),
                arrow: match (current, query.descending) {
                    (false, _) => "",
                    (true, true) => "↓",
                    (true, false) => "↑",
                },
            }
        })
        .collect();
    let rows = page
        .alerts
        .iter()
        .map(|alert| row(alert, &visible, query, tz, dispositions))
        .collect();
    let ids: Vec<String> = page
        .alerts
        .iter()
        .map(|alert| alert.id.to_string())
        .collect();
    AlertList {
        groups: vec![],
        facets: None,
        headers,
        rows,
        total: page.total,
        first: query.after.as_ref().map(|_| query.page(None)),
        next: page.next.as_deref().map(|next| query.page(Some(next))),
        ids: serde_json::to_string(&ids).expect("ids are JSON"),
        refused: None,
        panel: None,
    }
}

/// The Remediation cells of a list (PLAN.md 5.16): each alert's coverage as ace3's column shows it, its
/// state and counts (`Coverage::status_label`), with a line per email in its title, in the badge of
/// its state that the event page's alerts have. An alert with none has an empty cell.
pub fn with_remediation(
    list: &mut AlertList,
    coverage: &std::collections::BTreeMap<Uuid, ace_service::Coverage>,
) {
    for row in &mut list.rows {
        let Some(badge) = coverage
            .get(&row.id)
            .and_then(crate::remediation::coverage_badge)
        else {
            continue;
        };
        if let Some(cell) = row.cells.iter_mut().find(|cell| cell.id == "remediation") {
            cell.marks.push(Mark {
                text: coverage[&row.id].status_label(),
                class: badge.class,
                title: Some(badge.tooltip),
                href: None,
            });
        }
    }
}

/// Reads the page's coverage, every alert's at once (`Service::remediation_coverage_if_allowed`, a
/// few queries for the page, never one per row), and draws the Remediation cells, when the column is
/// shown. A viewer without `remediation:read` gets empty cells without logging a refusal, as the
/// event page leaves out its badges. A read that fails leaves them empty too, logged at ERROR, and
/// the list is drawn without them.
async fn remediation_column(
    gui: &Gui,
    actor: &ace_service::Actor,
    page: &AlertPage,
    columns: &ManageColumnsPreference,
    list: &mut AlertList,
) {
    if page.alerts.is_empty() || !columns.visible().iter().any(|c| c.id == "remediation") {
        return;
    }
    let alerts: Vec<Uuid> = page.alerts.iter().map(|alert| alert.id).collect();
    match gui
        .service
        .remediation_coverage_if_allowed(actor, &alerts)
        .await
    {
        Ok(Some(coverage)) => with_remediation(list, &coverage),
        Ok(None) => {}
        Err(error) => {
            tracing::error!(
                %actor,
                error = &error as &dyn std::error::Error,
                "reading the list's remediation coverage failed, so its Remediation column is empty"
            );
        }
    }
}

/// A list's page, or none and why when its filters were refused (PLAN.md decision 39): listing without
/// them would show more alerts than were asked for, as ace3's manage page says.
fn listed_or_refused(
    listed: Result<AlertPage, ServiceError>,
) -> Result<(AlertPage, Option<String>), ServiceError> {
    match listed {
        Ok(page) => Ok((page, None)),
        Err(ServiceError::FilterRefused(why)) => Ok((
            AlertPage {
                alerts: Vec::new(),
                next: None,
                total: 0,
            },
            Some(why),
        )),
        Err(error) => Err(error),
    }
}

/// The whole page's view: the view function the page draws with and a test calls with fixtures.
#[allow(clippy::too_many_arguments)]
pub fn list_view(
    page: &AlertPage,
    query: &ListQuery,
    columns: &ManageColumnsPreference,
    saved: &[SavedFilter],
    counts: &HashMap<Uuid, Result<i64, String>>,
    tz: Tz,
    warnings: Vec<String>,
    error: Option<String>,
    dispositions: &Dispositions,
    owners: Option<&[OwnerChoice]>,
) -> ListView {
    let chips = query
        .filters
        .iter()
        .enumerate()
        .map(|(at, entry)| {
            let without: Vec<FilterEntry> = query
                .filters
                .iter()
                .enumerate()
                .filter(|(other, _)| *other != at)
                .map(|(_, entry)| entry.clone())
                .collect();
            let values = entry
                .values
                .iter()
                .enumerate()
                .map(|(which, value)| {
                    let text = match value {
                        FilterValue::Text(text) => text.clone(),
                        FilterValue::Pair(kind, value) => format!("{kind}:{value}"),
                    };
                    let mut fewer = query.filters.clone();
                    fewer[at].values.remove(which);
                    if fewer[at].values.is_empty() {
                        fewer.remove(at);
                    }
                    (text, query.with_filters(&fewer))
                })
                .collect();
            Chip {
                name: entry.name.clone(),
                inverted: entry.inverted,
                remove: query.with_filters(&without),
                values,
            }
        })
        .collect();
    let f = query.f();
    let current = |filter: &SavedFilter| {
        filters::encode(FilterScreen::Alerts, &filter.filters).ok() == Some(f.clone())
    };
    let href_of = |filter: &SavedFilter| crate::saved_filters::open_href(query, filter);
    let badges = saved
        .iter()
        .filter(|filter| filter.quick_filter_order.is_some())
        .map(|filter| {
            let counted = filter
                .quick_filter_indicator
                .then(|| counts.get(&filter.id))
                .flatten();
            Badge {
                label: filter.name.clone(),
                href: href_of(filter),
                current: current(filter),
                count: counted.and_then(|counted| counted.as_ref().ok().copied()),
                refused: counted.and_then(|counted| counted.as_ref().err().cloned()),
            }
        })
        .collect();
    let saved_rows = saved
        .iter()
        .map(|filter| Saved {
            id: filter.id,
            name: filter.name.clone(),
            description: filter.description.clone().unwrap_or_default(),
            href: href_of(filter),
            quick: filter.quick_filter_order.is_some(),
        })
        .collect();
    let chooser = column_choices(columns);
    let export = |format: &str| {
        let mut pairs: Vec<(&'static str, String)> = f.iter().map(|f| ("f", f.clone())).collect();
        pairs.push(("sort", query.sort.as_str().to_owned()));
        pairs.push((
            "dir",
            if query.descending { "desc" } else { "asc" }.to_owned(),
        ));
        pairs.push(("tz", tz.name().to_owned()));
        ListQuery::url(&format!("/api/alerts/v1/alerts/export/{format}"), &pairs)
    };
    ListView {
        list: alert_list(page, query, columns, tz, dispositions),
        chips,
        here: query.at("/"),
        manage: crate::saved_filters::manage_url(&query.at("/")),
        share: query.with_filters(&query.filters),
        // ace3's `_default_filters`: open alerts nobody owns, or the viewer does, in the viewer's queue
        reset: query.with_filters(&[
            FilterEntry::text("Disposition", false, &["OPEN"]),
            FilterEntry::text("Owner", false, &["None", filters::USER]),
            FilterEntry::text("Queue", false, &[filters::USER_QUEUE]),
        ]),
        clear: query.with_filters(&[]),
        refresh: query.at("/alerts/list"),
        export_csv: export("csv"),
        export_ndjson: export("ndjson"),
        f,
        badges,
        saved: saved_rows,
        columns: chooser,
        editor: FilterScreen::Alerts
            .filters()
            .iter()
            .map(|spec| EditorFilter {
                slug: spec.slug,
                name: spec.name,
                hint: spec.hint,
                common: COMMON_ALERT_FILTERS.contains(&spec.slug),
            })
            .collect(),
        left_out: FilterScreen::Alerts
            .left_out()
            .iter()
            .map(|gone| (gone.name, gone.why))
            .collect(),
        dispositions: dispositions.selectable(),
        filter_dispositions: dispositions.names(),
        remediation_states: filters::REMEDIATION_STATES,
        owners: owners
            .unwrap_or_default()
            .iter()
            .map(owner_option)
            .collect(),
        can_own: owners.is_some(),
        add_observable: owners.is_some().then(|| {
            crate::add_observable::AddObservableForm::new(
                "/alerts/observables".to_owned(),
                &ace_service::DirectiveList::builtin(),
            )
        }),
        warnings,
        error,
        refresh_seconds: REFRESH_SECONDS,
        commonalities: query.commonalities,
        commonalities_toggle: query.changed(|q| {
            q.commonalities = !q.commonalities;
            q.expand.clear();
        }),
        panel_state: query.panel_pairs(),
    }
}

/// `/`, the alert list.
#[derive(Debug, Template)]
#[template(path = "alerts.html")]
pub struct ListPage {
    pub(crate) pulse_session: String,
    pub layout: Layout,
    pub view: ListView,
    pub list: AlertList,
}

impl ListPage {
    /// Load range selection, preview and disposition review outside the refreshed list.
    pub fn new(mut layout: Layout, view: ListView) -> Self {
        layout.scripts = vec![
            crate::assets::SELECT_SCRIPT.url(),
            crate::assets::DISPOSITION_SCRIPT.url(),
            crate::assets::PREVIEW_SCRIPT.url(),
        ];
        ListPage {
            pulse_session: String::new(),
            layout,
            list: view.list.clone(),
            view,
        }
    }
}

/// The list's table on its own: what the page includes and a refresh sends.
#[derive(Debug, Template)]
#[template(path = "alert_list.html")]
pub struct AlertListFragment {
    pub list: AlertList,
}

/// The alerts a bulk action left with their owners, and the form that takes them (PLAN.md 7.17): ace3's
/// selection guard.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeftAlone {
    /// Each alert and what its owner is called.
    pub alerts: Vec<(Uuid, String)>,
    /// ace3's sentence: `left 2 alerts owned by Jane alone`.
    pub summary: String,
    /// The form's `take_owned`: `alert:owner` pairs, who owned each when it was looked at.
    pub take_owned: String,
}

impl LeftAlone {
    pub fn of(skipped: &[SkippedAlert]) -> Option<Self> {
        let check = OwnershipCheck {
            skipped: skipped.to_vec(),
            ..OwnershipCheck::default()
        };
        let summary = describe_skipped(&check)?;
        Some(LeftAlone {
            alerts: skipped
                .iter()
                .map(|skipped| (skipped.alert, skipped.name.clone()))
                .collect(),
            summary,
            take_owned: skipped
                .iter()
                .map(|skipped| format!("{}:{}", skipped.alert, skipped.owner.0))
                .collect::<Vec<_>>()
                .join(","),
        })
    }
}

/// What a bulk disposition did.
#[derive(Debug, Template)]
#[template(path = "bulk.html")]
pub struct BulkPage {
    pub pin_days: Option<String>,
    pub evidence: Option<String>,
    pub layout: Layout,
    pub disposition: String,
    /// The comment sent with it, which the form that takes the alerts left alone sends again.
    pub comment: String,
    pub done: Vec<Uuid>,
    pub failed: Vec<(Uuid, String)>,
    /// The alerts left with the analysts who own them, and the form that takes them.
    pub left_alone: Option<LeftAlone>,
    pub next: String,
    /// Whether to offer Save to Event for `done`: the disposition's `show_save_to_event`, to a viewer with
    /// `event:write`.
    pub save_to_event: bool,
    /// What Request signature tuning did, in ace3's words, when it was asked for (PLAN.md 5.17).
    pub tuning: Option<String>,
    /// The fields that asked for it, which the form taking the alerts left alone sends again.
    pub tuning_fields: Vec<(&'static str, String)>,
}

/// What a change of owner left alone (PLAN.md 7.17): shown only when something was.
#[derive(Debug, Template)]
#[template(path = "owned.html")]
pub struct OwnedPage {
    pub layout: Layout,
    /// `Take Ownership` or `Assign Ownership`.
    pub heading: &'static str,
    /// ace3's message: `took ownership of 1 alerts; left 1 alert owned by Jane alone`.
    pub message: String,
    pub applied: Vec<Uuid>,
    pub left_alone: LeftAlone,
    /// The form's `owner` and `assignee`, to ask again with the confirmation.
    pub owner: &'static str,
    pub assignee: String,
    pub next: String,
}

/// The viewer's timezone, UTC when it can't be read.
pub(crate) async fn viewer_tz(gui: &Gui, actor: &Actor) -> Tz {
    if !matches!(actor, Actor::User { .. }) {
        return Tz::UTC;
    }
    match gui.service.own_account(actor).await {
        Ok(user) => user.timezone.parse().unwrap_or_else(|error| {
            tracing::warn!(
                %actor,
                timezone = %user.timezone,
                error = &error as &dyn std::error::Error,
                "parsing the viewer's timezone failed, so UTC applies"
            );
            Tz::UTC
        }),
        Err(error) => {
            tracing::warn!(
                %actor,
                error = &error as &dyn std::error::Error,
                "reading the viewer's timezone failed, so UTC applies"
            );
            Tz::UTC
        }
    }
}

/// The Commonalities panel's state for this view (PLAN.md decision 72): the URL's when it says one,
/// else the viewer's `alert_commonalities` preference, as ace3's script reads its browser storage. It
/// only reads: a URL's state holds for that view, and only the panel's own controls store one
/// ([`set_commonalities`]), so a link from elsewhere can't change what an analyst's next visit starts
/// with. A preference that can't be read is logged and the default applies.
pub(crate) async fn with_panel_preference(gui: &Gui, actor: &Actor, query: &mut ListQuery) {
    let saved = gui
        .service
        .commonalities_preference(actor)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%actor, "reading alert_commonalities failed, so the list has the default: {error}");
            ace_service::CommonalitiesPreference::default()
        });
    if !query.panel_from_url {
        query.commonalities = saved.shown;
        query.ignore = saved.ignore.clone();
    }
    query.panel_saved = !saved.is_default();
}

/// The viewer's `manage_columns` preference, or the default when it can't be read.
async fn list_columns(gui: &Gui, actor: &Actor) -> ManageColumnsPreference {
    gui.service
        .manage_columns(actor)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(
                %actor,
                error = &error as &dyn std::error::Error,
                "reading manage_columns failed, so the list has the default"
            );
            ManageColumnsPreference::default()
        })
}

/// A list URL a panel control may send the viewer back to: the alert list, `/` or `/?...`, as text a
/// link holds. Its query is checked as the list's own when it's parsed.
fn list_url(next: &str) -> bool {
    (next == "/" || next.starts_with("/?")) && next.bytes().all(|byte| byte.is_ascii_graphic())
}

/// `POST /preferences/alert-commonalities`: one of the Commonalities panel's own controls (show, hide,
/// ignore a value, group by it again), as ace3's script writes its browser storage. `next` is the list
/// URL the control leads to; the shown and ignored it says become the viewer's `alert_commonalities`
/// preference, so the next visit starts with them, and the answer is a redirect to it. Storing what is
/// stored already writes nothing. A state the preference refuses, such as an over-long value, is
/// logged and holds for the URL alone.
pub(crate) async fn set_commonalities(
    State(gui): State<Gui>,
    viewer: SignedInActor,
    parts: Parts,
    body: Bytes,
) -> Response {
    let form = pairs(&body);
    let Some(next) = one(&form, "next").filter(|next| list_url(next)) else {
        return Failure::new(
            StatusCode::BAD_REQUEST,
            "next is a link to the alert list.",
            &parts,
        )
        .into_response();
    };
    let query = next.split_once('?').map_or("", |(_, query)| query);
    let query = match ListQuery::parse(&pairs(query.as_bytes())) {
        Ok(parsed) if parsed.error.is_none() && parsed.query.panel_from_url => parsed.query,
        _ => {
            return Failure::new(
                StatusCode::BAD_REQUEST,
                "next is a list link that says the panel's state.",
                &parts,
            )
            .into_response();
        }
    };
    let actor = &viewer.actor;
    if matches!(actor, ace_service::Actor::User { .. }) {
        let said = ace_service::CommonalitiesPreference {
            shown: query.commonalities,
            ignore: query.ignore,
        }
        .normalized();
        let saved = match gui.service.commonalities_preference(actor).await {
            Ok(saved) => saved,
            Err(error) => return Failure::from_service(error, &parts).into_response(),
        };
        if said != saved {
            let value = PreferenceValue::AlertCommonalities(said);
            match gui.service.set_preference(actor, &value).await {
                Ok(_) => {}
                Err(ServiceError::InvalidRequest(why)) => {
                    tracing::warn!(%actor, "alert_commonalities can't keep this state, so it holds for the link alone: {why}");
                }
                Err(error) => return Failure::from_service(error, &parts).into_response(),
            }
        }
    }
    see_other(next, None)
}

/// `GET /`.
pub(crate) async fn page(
    State(gui): State<Gui>,
    viewer: SignedIn,
    parts: Parts,
    RawQuery(raw): RawQuery,
) -> Response {
    let pairs = pairs(raw.as_deref().unwrap_or("").as_bytes());
    let parsed = match ListQuery::parse(&pairs) {
        Ok(parsed) => parsed,
        Err(why) => return Failure::new(StatusCode::BAD_REQUEST, why, &parts).into_response(),
    };
    if parsed.added {
        return see_other(&parsed.query.at("/"), None);
    }
    let mut query = parsed.query;
    with_panel_preference(&gui, &viewer.actor, &mut query).await;
    let tz = viewer_tz(&gui, &viewer.actor).await;
    let actor = &viewer.actor;
    let listed = gui
        .service
        .alerts(
            actor,
            &query.alert_query(tz),
            Some(query.size),
            query.after.as_deref(),
        )
        .await;
    let (page, refused) = match listed_or_refused(listed) {
        Ok(listed) => listed,
        Err(error) => return Failure::from_service(error, &parts).into_response(),
    };
    let columns = list_columns(&gui, actor).await;
    // a person new to the list gets ace3's Last 24h and Last 7d: here, where the page is drawn, and never
    // in the refresh, which writes nothing
    if let Err(error) = gui
        .service
        .seed_saved_filters(actor, FilterScreen::Alerts)
        .await
    {
        tracing::warn!(%actor, "seeding the default saved filters failed, so the list has none of them: {error}");
    }
    let saved = match gui.service.saved_filters(actor, FilterScreen::Alerts).await {
        Ok(saved) => saved,
        Err(ServiceError::Forbidden(_)) => Vec::new(),
        Err(error) => {
            tracing::warn!(%actor, "reading saved filters failed, so the list has none: {error}");
            Vec::new()
        }
    };
    let mut counts = HashMap::new();
    let indicator_filters: Vec<&SavedFilter> = saved
        .iter()
        .filter(|filter| filter.quick_filter_order.is_some() && filter.quick_filter_indicator)
        .collect();
    if !indicator_filters.is_empty() {
        let lists: Vec<&[FilterEntry]> = indicator_filters
            .iter()
            .map(|filter| filter.filters.as_slice())
            .collect();
        match gui.service.alert_counts(actor, &lists, tz).await {
            Ok(results) => {
                for (filter, outcome) in indicator_filters.iter().zip(results) {
                    match outcome {
                        Ok(total) => {
                            counts.insert(filter.id, Ok(total));
                        }
                        // the analyst's to fix, not an operator's, so nothing is logged, as in ace3
                        Err(ServiceError::FilterRefused(why)) => {
                            counts.insert(filter.id, Err(why));
                        }
                        // `gate::require` already logged the permission refusal once for the batch
                        Err(ServiceError::PermissionDenied { .. }) => {}
                        Err(error) => {
                            tracing::warn!(
                                %actor,
                                filter_id = %filter.id,
                                error = &error as &dyn std::error::Error,
                                "counting a quick filter failed, so its badge has no count"
                            );
                        }
                    }
                }
            }
            Err(ServiceError::PermissionDenied { .. }) => {}
            Err(error) => {
                tracing::error!(
                    %actor,
                    error = &error as &dyn std::error::Error,
                    "counting quick filters failed, so badges have no counts"
                );
            }
        }
    }
    let owners = owner_options(&gui, &viewer).await;
    let mut view = list_view(
        &page,
        &query,
        &columns,
        &saved,
        &counts,
        tz,
        parsed.warnings,
        parsed.error,
        gui.service.dispositions(),
        owners.as_deref(),
    );
    view.list.refused = refused;
    if owners.is_some() {
        view.add_observable = Some(crate::add_observable::AddObservableForm::for_bulk(&gui));
    }
    remediation_column(&gui, actor, &page, &columns, &mut view.list).await;
    if query.commonalities {
        crate::commonalities::compare(&gui, actor, &page, &query, &mut view.list).await;
    }
    let workspace = viewer.layout.workspace;
    let (renderer, queue) = workspace.queue();
    if renderer.id == crate::workspace::RECOGNITION {
        crate::recognition::populate(&gui.service, actor, &page, &mut view.list).await;
    }
    if renderer.id == crate::pulse::WORKSPACE.id {
        crate::pulse::populate(&page, &mut view.list);
    }
    if renderer.id == crate::workspace::CONSOLE {
        if !view.can_own {
            view.dispositions.clear();
        }
        if let Err(error) = view.list.group_rules(&gui, actor).await {
            return Failure::from_service(error, &parts).into_response();
        }
    }
    if renderer.id == crate::workspace::CASEFILE {
        view.list.facets =
            Some(crate::casefile::facets(&gui.service, actor, &query, &page, tz).await);
    }
    view.refresh
        .push(if view.refresh.contains('?') { '&' } else { '?' });
    view.refresh.push_str("workspace=");
    view.refresh.push_str(workspace.id);
    let mut page = ListPage::new(viewer.layout, view);
    page.layout.renderer = Some(renderer);
    if renderer.id == crate::pulse::WORKSPACE.id {
        page.pulse_session = crate::pulse::session_key(&gui, &parts);
        page.layout.scripts.push(crate::assets::PULSE_SCRIPT.url());
    }
    gui.measure_reviews(&mut page.layout);
    crate::session::rendered((queue.page)(&page))
}

/// `GET /alerts/list`: the list's fragment, for the page's refresh.
pub(crate) async fn refresh(
    State(gui): State<Gui>,
    viewer: SignedInActor,
    RawQuery(raw): RawQuery,
) -> Response {
    let Some(_place) = gui.refreshes.admit(&viewer.actor) else {
        tracing::warn!(actor = %viewer.actor, "a list refresh was refused: too many are running");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let pairs = pairs(raw.as_deref().unwrap_or("").as_bytes());
    let mut query = match ListQuery::parse(&pairs) {
        Ok(parsed) if parsed.error.is_none() && !parsed.added => parsed.query,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    with_panel_preference(&gui, &viewer.actor, &mut query).await;
    let tz = viewer_tz(&gui, &viewer.actor).await;
    let actor = &viewer.actor;
    let listed = gui
        .service
        .alerts(
            actor,
            &query.alert_query(tz),
            Some(query.size),
            query.after.as_deref(),
        )
        .await;
    let (page, refused) = match listed_or_refused(listed) {
        Ok(listed) => listed,
        Err(ServiceError::PermissionDenied { .. }) => return StatusCode::FORBIDDEN.into_response(),
        Err(ServiceError::InvalidRequest(_)) => return StatusCode::BAD_REQUEST.into_response(),
        Err(error) => {
            tracing::error!(
                %actor,
                error = &error as &dyn std::error::Error,
                "a list refresh failed",
            );
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let choice = gui.workspace_update(actor, &pairs).await;
    if choice.fallback {
        // The stable list may depend on controls the open page lacks.
        return axum::response::Html(r#"<div id="workspace-notice" role="status"><p class="notice">That workspace is unavailable. <a href="">Reload this page to switch layouts.</a></p></div>"#).into_response();
    }
    let columns = list_columns(&gui, actor).await;
    let mut list = alert_list(&page, &query, &columns, tz, gui.service.dispositions());
    list.refused = refused;
    remediation_column(&gui, actor, &page, &columns, &mut list).await;
    if query.commonalities {
        crate::commonalities::compare(&gui, actor, &page, &query, &mut list).await;
    }
    let (renderer, queue) = choice.workspace.queue();
    if renderer.id == crate::workspace::RECOGNITION {
        crate::recognition::populate(&gui.service, actor, &page, &mut list).await;
    }
    if renderer.id == crate::pulse::WORKSPACE.id {
        crate::pulse::populate(&page, &mut list);
    }
    if renderer.id == crate::workspace::CONSOLE
        && let Err(error) = list.group_rules(&gui, actor).await
    {
        if matches!(error, ServiceError::PermissionDenied { .. }) {
            return StatusCode::FORBIDDEN.into_response();
        }
        tracing::error!(%actor, error = &error as &dyn std::error::Error, "could not refresh alert rules");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if renderer.id == crate::workspace::CASEFILE {
        list.facets = Some(crate::casefile::facets(&gui.service, actor, &query, &page, tz).await);
    }
    crate::session::rendered((queue.refresh)(&AlertListFragment { list }))
}

fn next_of(form: &[(String, String)]) -> String {
    one(form, "next")
        .and_then(local_path)
        .unwrap_or("/")
        .to_owned()
}

/// A server from before the review step writes immediately at the old URL. New forms use a
/// separate URL so that server rejects them. An old form here can only open a review.
pub(crate) async fn bulk_disposition(
    State(gui): State<Gui>,
    mut viewer: SignedIn,
    parts: Parts,
    body: Bytes,
) -> Response {
    let form = pairs(&body);
    let next = next_of(&form);
    if let Some(id) = one(&form, "workspace") {
        gui.workspaces
            .apply_menu(&viewer.actor, Some(id), &mut viewer.layout);
    }
    let Ok([disposition]) = <[String; 1]>::try_from(all(&form, "disposition")) else {
        return Failure::new(StatusCode::BAD_REQUEST, "Choose a disposition.", &parts)
            .into_response();
    };
    let ids = all(&form, "alert");
    if ids.is_empty() {
        return Failure::new(StatusCode::BAD_REQUEST, "No alerts were ticked.", &parts)
            .into_response();
    }
    if ids.len() > MAX_BULK {
        return Failure::new(
            StatusCode::BAD_REQUEST,
            format!("At most {MAX_BULK} alerts are dispositioned at once."),
            &parts,
        )
        .into_response();
    }
    if !gui
        .service
        .dispositions()
        .get(&disposition)
        .is_some_and(|choice| choice.analyst_selectable)
    {
        return Failure::new(
            StatusCode::BAD_REQUEST,
            "Choose a selectable disposition.",
            &parts,
        )
        .into_response();
    }
    let mut seen = std::collections::HashSet::new();
    let ids: Vec<_> = ids
        .into_iter()
        .filter(|raw| raw.parse::<Uuid>().map_or(true, |id| seen.insert(id)))
        .collect();
    let versions = all(&form, "review");
    let confirm = all(&form, "confirm");
    use ace_service::activity::pins::PinDuration;
    let pin_route = parts.uri.path() == "/alerts/disposition/recognition/pin";
    let pin = match all(&form, "pin").as_slice() {
        [] if !pin_route => None,
        [choice] if pin_route && choice == "none" && !confirm.is_empty() => None,
        [days] if pin_route && days == "7" => Some(PinDuration::SevenDays),
        [days] if pin_route && days == "30" => Some(PinDuration::ThirtyDays),
        _ => {
            return Failure::new(
                StatusCode::BAD_REQUEST,
                "Choose a pin duration of 7 or 30 days.",
                &parts,
            )
            .into_response();
        }
    };
    let recognition_route = pin_route || parts.uri.path() == "/alerts/disposition/recognition";
    if (!recognition_route && parts.uri.path() != "/alerts/disposition/review")
        || confirm.is_empty()
    {
        return crate::disposition::review(&gui, viewer, &form, &parts, disposition, ids, next)
            .await;
    }
    if confirm.as_slice() != [disposition.as_str()]
        || ids.len() != versions.len()
        || ids
            .iter()
            .zip(&versions)
            .any(|(id, version)| !version.starts_with(&format!("{id}:")))
    {
        return Failure::new(
            StatusCode::BAD_REQUEST,
            "The selection changed. Review the alerts again.",
            &parts,
        )
        .into_response();
    }
    let recognition_queue = one(&form, "workspace") == Some(crate::workspace::RECOGNITION)
        && (next == "/" || next.starts_with("/?"));
    let evidence =
        one(&form, "evidence").or((recognition_queue || recognition_route).then_some(""));
    if evidence.is_some() && ids.len() != 1 {
        return Failure::new(StatusCode::CONFLICT, "Review one alert at a time.", &parts)
            .into_response();
    }
    let mut refusal = None;
    // ace3's take_owned: the alerts the analyst agreed to take, each with who owned it then
    let takes = ace_service::confirmed_takes(one(&form, "take_owned").unwrap_or(""));
    // ace3's comment with the disposition, added to each alert it dispositions (PLAN.md 5.15)
    let comment = one(&form, "comment");
    let mut done = Vec::new();
    let mut failed = Vec::new();
    let mut skipped = Vec::new();
    let mut failure_status = StatusCode::CONFLICT;
    let bulk_count = ids.len();
    let mut metrics = Vec::new();
    const _: () = assert!(MAX_BULK <= ace_service::MAX_BULK_DISPOSITION_ALERTS);
    enum Entry {
        Bad(String),
        Valid(usize),
    }
    enum BatchOutcome {
        PerAlert(Vec<Option<ServiceError>>),
        AllFailed(ServiceError),
    }

    let mut entries = Vec::with_capacity(ids.len());
    let mut valid = Vec::with_capacity(ids.len());
    for (raw, version) in ids.into_iter().zip(versions) {
        match raw.parse::<Uuid>() {
            Ok(id) => {
                let index = valid.len();
                valid.push((id, version));
                entries.push(Entry::Valid(index));
            }
            Err(_) => entries.push(Entry::Bad(raw)),
        }
    }
    let targets: Vec<_> = valid
        .iter()
        .map(|(id, version)| ace_service::DispositionTarget::reviewed(*id, version))
        .collect();
    let mut batch = if let Some(expected) = evidence {
        // Recognition confirmation handles at most one alert (`ids.len() == 1` above) and keeps
        // the write permission check inside the same transaction as the preview check and pin.
        let mut results = Vec::with_capacity(targets.len());
        for &target in &targets {
            let id = target.id();
            let result = async {
                let actor = &viewer.actor;
                if viewer.layout.workspace.id != crate::workspace::RECOGNITION {
                    return Err(ServiceError::Conflict(
                        "Evidence changed. Review the alert again before deciding.".into(),
                    ));
                }
                let _place = gui.previews.admit(actor).ok_or_else(|| {
                    tracing::warn!(%actor, alert = %id, "too many concurrent alert previews to confirm disposition");
                    ServiceError::Unavailable("Too many alert previews. Try again.".into())
                })?;
                let service = &gui.service;
                let check = move |alert: &ace_service::alert_preview::AlertPreview, history| {
                    crate::recognition::recheck(service, actor, alert, history, expected)
                };
                let target = target.with_preview_check(&check);
                let target = match pin {
                    Some(duration) => target.with_pin(duration),
                    None => target,
                };
                gui.service
                    .disposition(actor, target, &disposition, takes.get(&id).copied(), comment)
                    .await
            }
            .await;
            results.push(result.err());
        }
        BatchOutcome::PerAlert(results)
    } else if targets.is_empty() {
        BatchOutcome::PerAlert(Vec::new())
    } else {
        match gui
            .service
            .bulk_disposition(&viewer.actor, &targets, &disposition, &takes, comment)
            .await
        {
            Ok(outcomes) => {
                BatchOutcome::PerAlert(outcomes.into_iter().map(|o| o.result.err()).collect())
            }
            Err(error) => {
                if !matches!(
                    error,
                    ServiceError::PermissionDenied { .. } | ServiceError::InvalidRequest(_)
                ) {
                    tracing::error!(
                        actor = %viewer.actor,
                        count = targets.len(),
                        error = &error as &dyn std::error::Error,
                        "a bulk disposition failed"
                    );
                }
                BatchOutcome::AllFailed(error)
            }
        }
    };
    let mut unattempted = 0usize;
    let mut unattempted_reason: Option<String> = None;
    for entry in entries {
        let index = match entry {
            Entry::Bad(raw) => {
                failed.push((Uuid::nil(), format!("{raw:?} isn't an alert's id")));
                continue;
            }
            Entry::Valid(index) => index,
        };
        let target = targets[index];
        let id = target.id();
        match &mut batch {
            BatchOutcome::AllFailed(error) => {
                if gui.service.workspace_metrics_enabled() {
                    metrics.push(ace_service::workspace_metrics::Event::decision(
                        target,
                        gui.service.dispositions(),
                        &disposition,
                        comment,
                        bulk_count,
                        Some(error),
                    ));
                }
                match error {
                    ServiceError::InvalidRequest(why) => {
                        failure_status = StatusCode::BAD_REQUEST;
                        failed.push((id, why.clone()));
                    }
                    ServiceError::PermissionDenied { .. } => {
                        failure_status = StatusCode::FORBIDDEN;
                        failed.push((id, error.to_string()));
                    }
                    _ => {
                        failure_status = StatusCode::INTERNAL_SERVER_ERROR;
                        failed.push((id, "it couldn't be dispositioned".to_owned()));
                    }
                }
            }
            BatchOutcome::PerAlert(results) => {
                let error = results[index].take();
                if gui.service.workspace_metrics_enabled() {
                    metrics.push(ace_service::workspace_metrics::Event::decision(
                        target,
                        gui.service.dispositions(),
                        &disposition,
                        comment,
                        bulk_count,
                        error.as_ref(),
                    ));
                }
                match error {
                    None => done.push(id),
                    Some(ServiceError::AlertOwned { alert, owner, name }) => {
                        skipped.push(SkippedAlert {
                            alert,
                            owner: UserId(owner),
                            name,
                        });
                    }
                    Some(ServiceError::InvalidRequest(why)) => {
                        failure_status = StatusCode::BAD_REQUEST;
                        failed.push((id, why));
                    }
                    Some(error @ ServiceError::PermissionDenied { .. }) => {
                        failure_status = StatusCode::FORBIDDEN;
                        failed.push((id, error.to_string()));
                    }
                    Some(error) if evidence.is_some() => {
                        let span = tracing::error_span!("recognition_confirmation", actor = %viewer.actor, alert = %id);
                        refusal = Some(span.in_scope(|| Failure::from_service(error, &parts)));
                    }
                    Some(error @ (ServiceError::NotFound(_) | ServiceError::Conflict(_))) => {
                        failed.push((id, error.to_string()));
                    }
                    Some(ServiceError::Unavailable(why)) => {
                        if failure_status == StatusCode::CONFLICT {
                            failure_status = StatusCode::SERVICE_UNAVAILABLE;
                        }
                        unattempted += 1;
                        if unattempted_reason.is_none() {
                            unattempted_reason = Some(why);
                        }
                        failed.push((id, "it couldn't be dispositioned".to_owned()));
                    }
                    Some(error) => {
                        failure_status = StatusCode::INTERNAL_SERVER_ERROR;
                        tracing::error!(actor = %viewer.actor, alert = %id, error = &error as &dyn std::error::Error, "a bulk disposition failed");
                        failed.push((id, "it couldn't be dispositioned".to_owned()));
                    }
                }
            }
        }
    }
    if unattempted > 0 {
        tracing::error!(
            actor = %viewer.actor,
            unattempted,
            completed = done.len(),
            total = targets.len(),
            reason = unattempted_reason.as_deref().unwrap_or(""),
            "a bulk disposition stopped before attempting remaining alerts"
        );
    }
    // One bounded wait for the entire selection, after every audit transaction.
    if !metrics.is_empty() && viewer.layout.workspace_fallback {
        tracing::error!(
            dropped = metrics.len(),
            "workspace unavailable, dropping decision metrics"
        );
    } else if !metrics.is_empty() {
        use crate::workspace_metrics::Screen;
        let screen = if next.starts_with("/alerts/") {
            Screen::Investigation
        } else if next.starts_with("/events/") {
            Screen::Shell
        } else {
            Screen::Queue
        };
        if !matches!(screen, Screen::Shell) {
            gui.measure_reviews(&mut viewer.layout);
        }
        let review = one(&form, "review_id")
            .and_then(|id| id.parse().ok())
            .filter(|id| crate::workspace_metrics::random_id(*id))
            .unwrap_or_else(Uuid::new_v4);
        gui.record_metrics(
            &viewer.actor,
            viewer.layout.workspace,
            one(&form, "workspace_version").and_then(|v| v.parse().ok()),
            screen,
            review,
            &metrics,
        )
        .await;
    }
    if let Some(failure) = refusal {
        return failure.into_response();
    }
    // ace3's Request signature tuning, for the alerts dispositioned (PLAN.md 5.17)
    let tuning =
        crate::signature_tuning::request_tuning(&gui, &viewer, &disposition, &done, comment, &form)
            .await;
    let save_to_event = !done.is_empty()
        && gui.service.dispositions().show_save_to_event(&disposition)
        && gui
            .service
            .allowed(&viewer.actor, &ace_service::EVENT_WRITE)
            .await
            .unwrap_or(false);
    let status = if done.is_empty() && !failed.is_empty() {
        failure_status
    } else {
        StatusCode::OK
    };
    let mut response = render(&BulkPage {
        pin_days: pin.and_then(|_| one(&form, "pin")).map(str::to_owned),
        evidence: evidence.map(str::to_owned),
        layout: viewer.layout,
        disposition,
        comment: comment.unwrap_or("").to_owned(),
        done,
        failed,
        left_alone: LeftAlone::of(&skipped),
        next,
        save_to_event,
        tuning,
        tuning_fields: crate::signature_tuning::tuning_fields(&form),
    });
    *response.status_mut() = status;
    response
}

/// `POST /alerts/owner`: ace3's Take Ownership and Assign Ownership, of the ticked alerts or of one from
/// its page, through `Service::change_alert_owner`. `owner` is `me`, which takes them, or `assign`, which
/// gives them to `assignee`, a user's id, or to nobody when it's empty. `take_owned` confirms taking the
/// alerts it names from their owners.
pub(crate) async fn bulk_owner(
    State(gui): State<Gui>,
    viewer: SignedInActor,
    parts: Parts,
    body: Bytes,
) -> Response {
    let form = pairs(&body);
    let next = next_of(&form);
    let (owner_field, assignee) = (
        one(&form, "owner").unwrap_or(""),
        one(&form, "assignee").unwrap_or("").trim().to_owned(),
    );
    let (heading, owner_field, owner) = match owner_field {
        "me" => match &viewer.actor {
            ace_service::Actor::User { id, .. } => ("Take Ownership", "me", Some(*id)),
            // only a user's session opens a page
            _ => {
                return Failure::new(StatusCode::FORBIDDEN, "Only a user owns alerts.", &parts)
                    .into_response();
            }
        },
        "assign" if assignee.is_empty() => ("Assign Ownership", "assign", None),
        "assign" => match assignee.parse::<Uuid>() {
            Ok(id) => ("Assign Ownership", "assign", Some(UserId(id))),
            Err(_) => {
                return Failure::new(StatusCode::BAD_REQUEST, "There's no such user.", &parts)
                    .into_response();
            }
        },
        _ => {
            return Failure::new(StatusCode::BAD_REQUEST, "owner is me or assign.", &parts)
                .into_response();
        }
    };
    let ids = all(&form, "alert");
    if ids.is_empty() {
        return Failure::new(StatusCode::BAD_REQUEST, "No alerts were ticked.", &parts)
            .into_response();
    }
    if ids.len() > MAX_BULK {
        return Failure::new(
            StatusCode::BAD_REQUEST,
            format!("At most {MAX_BULK} alerts change owner at once."),
            &parts,
        )
        .into_response();
    }
    let mut alerts = Vec::with_capacity(ids.len());
    for raw in &ids {
        match raw.parse::<Uuid>() {
            Ok(id) => alerts.push(id),
            Err(_) => {
                return Failure::new(
                    StatusCode::BAD_REQUEST,
                    format!("{raw:?} isn't an alert's id."),
                    &parts,
                )
                .into_response();
            }
        }
    }
    let takes = ace_service::confirmed_takes(one(&form, "take_owned").unwrap_or(""));
    let changed = match gui
        .service
        .change_alert_owner(&viewer.actor, &alerts, owner, &takes)
        .await
    {
        Ok(changed) => changed,
        Err(error) => return Failure::from_service(error, &parts).into_response(),
    };
    let Some(left_alone) = LeftAlone::of(&changed.skipped) else {
        if alerts.len() == 1 && parts.headers.contains_key("datastar-request") {
            return if changed.applied == alerts {
                StatusCode::NO_CONTENT
            } else {
                StatusCode::NOT_FOUND
            }
            .into_response();
        }
        // nothing was left alone: back where it came from, as ace3 refreshes its list
        return see_other(&next, None);
    };
    let layout = viewer.layout(&gui, &parts).await;
    render(&OwnedPage {
        layout,
        heading,
        message: changed
            .message
            .unwrap_or_else(|| left_alone.summary.clone()),
        applied: changed.applied,
        left_alone,
        owner: owner_field,
        assignee,
        next,
    })
}

/// `POST /preferences/manage-columns`: one move, show or hide of a column, or a reset, written to the
/// `manage_columns` preference as ace3's chooser writes it.
pub(crate) async fn set_columns(
    State(gui): State<Gui>,
    viewer: SignedInActor,
    parts: Parts,
    body: Bytes,
) -> Response {
    let form = pairs(&body);
    let next = next_of(&form);
    let action = one(&form, "action").unwrap_or("");
    if action == "reset" {
        return match gui
            .service
            .reset_preference(&viewer.actor, ace_service::PreferenceKey::ManageColumns)
            .await
        {
            Ok(_) => see_other(&next, None),
            Err(error) => Failure::from_service(error, &parts).into_response(),
        };
    }
    let Some(column) =
        one(&form, "column").and_then(|id| MANAGE_COLUMNS.iter().find(|column| column.id == id))
    else {
        return Failure::new(StatusCode::BAD_REQUEST, "There's no such column.", &parts)
            .into_response();
    };
    let mut columns = match gui.service.manage_columns(&viewer.actor).await {
        Ok(columns) => columns,
        Err(error) => return Failure::from_service(error, &parts).into_response(),
    };
    let at = columns
        .order
        .iter()
        .position(|id| id == column.id)
        .expect("a normalized order has every column");
    match action {
        "up" if at > 0 => columns.order.swap(at, at - 1),
        "down" if at + 1 < columns.order.len() => columns.order.swap(at, at + 1),
        "up" | "down" => {}
        "hide" => columns.hidden.push(column.id.to_owned()),
        "show" => columns.hidden.retain(|id| id != column.id),
        _ => {
            return Failure::new(
                StatusCode::BAD_REQUEST,
                "action is up, down, hide, show or reset.",
                &parts,
            )
            .into_response();
        }
    }
    let value = PreferenceValue::ManageColumns(columns.normalized());
    match gui.service.set_preference(&viewer.actor, &value).await {
        Ok(_) => see_other(&next, None),
        Err(error) => Failure::from_service(error, &parts).into_response(),
    }
}
