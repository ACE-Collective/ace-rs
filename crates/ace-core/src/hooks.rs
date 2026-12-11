//! The core's hooks (PLAN.md 7.6): ace3's `observable_modifier` and `configuration_defined_tagging`, which
//! read and change the whole tree, so they run in the core, beside the tree, rather than on a pool. And
//! SVS's hook (PLAN.md 7.10 batch 6), ace3's `svs_alert_tagger`, below.
//!
//! # When they run
//!
//! ace3 runs both inside its analysis loop (`saq/engine/executor.py`). The modifier's `pre` rules run as
//! each observable is taken off the work stack, before the modules after it (its priority is 1), and
//! again whenever the observable comes back; its `post` rules run in final analysis, once the stack is
//! empty and nothing is delayed, on every observable, and when that adds work the loop goes back to
//! normal analysis and comes to final analysis again. `configuration_defined_tagging` runs in post
//! analysis, after final analysis, once per pass. A detection then makes the root an alert, and the
//! correlation pass that follows runs all of it again.
//!
//! Here:
//! - `pre` rules run where a result lands and where a submission starts (`Orchestrator::land_result`,
//!   `Orchestrator::start`), in that transaction, over the observables it added or changed, before
//!   eligibility queues anything for them, so an `exclude_analysis`, `limit_analysis` or `ignore` keeps
//!   modules off as ace3's does.
//! - The rest run in the core's hooks task (`HOOKS_MODULE`). Each landing and each mode change in a mode
//!   that runs a hook sets the root's `hooks_due`, and when the root's last task ends with it set,
//!   `queue::check_completion` queues the hooks task, on the root's first observable, instead of ending
//!   the pass. In a mode whose only hook is SVS's, the task is queued only while SVS's gate is open (*The
//!   SVS hook*, below). The core's hooks worker (`run_worker`, in `ace serve`) runs it in one transaction: the
//!   `post` rules over every observable; if any matched, what they did is written, eligibility runs over
//!   what they touched, `hooks_due` is set again, and the task comes back once that work is done, as
//!   ace3 returns to final analysis; once a run matches nothing, `configuration_defined_tagging` adds its
//!   detections to the root. Then the pass ends, or, when a detection made the root an alert, the
//!   correlation pass starts, whose end runs the hooks again.
//!
//! # The SVS hook
//!
//! ace3's `svs_alert_tagger` runs in post analysis in correlation mode and tags the alert, and its marker
//! router judges the same alert again, twice, to write its attributions. Here one judgment does both
//! (`crate::svs::attribution::judge`, the owner's decision of 2026-11-14): once the modifier's `post` rules
//! match nothing and the tagging has added its detections, the hooks task judges the root's SVS context
//! once, in the modes that list `svs_alert_tagger`, and writes what follows from that one judgment in the
//! task's transaction: the attributions of its detections to test runs (`svs.attributions`, with each
//! change in its run's event log), the `svs_test`, `svs:marker_mismatch` and `svs:maintenance` tags on
//! the root (`analysis.roots.tags`), a root detection for each marker that doesn't agree with its run, and
//! its maintenance record (`svs.maintenance_alerts`). A mismatch detection can't change the mode: the hook
//! judges alerts only. What it did is the run's `Ran::svs`, and each write is logged.
//!
//! It is bounded as its module says: while no run is registered or inside its attribution window and no
//! maintenance window was open lately, it is one query. That query is asked before the hooks task is
//! queued, too (the owner's decision of 2026-11-14): in a mode where no other hook runs, a landing sets
//! the root's `svs_gate_extra_seconds` in place of `hooks_due`, and `queue::check_completion` queues the
//! task only when the gate is open, so a pass with nothing registered ends without a hooks task. The
//! modifier and the tagging queue it as before, and the hook then asks the gate itself. Both reads are
//! ordered against a registration by a lock (`crate::svs::attribution`'s *The gate*), so a run registered
//! while a pass ends is never missed. Otherwise it reads only the rows that hold
//! marker-shaped text, a capped number of each, judges a capped number of markers, an event has a capped
//! number of hosts, and it considers only the runs and windows on those hosts whose windows overlap the
//! event, a capped number of each.
//!
//! A rule matches an observable once, ever: each match is kept in the observable's
//! `observable_modifier` result, as ace3 keeps it in its analysis, and isn't evaluated there again, so
//! the hooks' reruns end. A root detection is added once per tag.
//!
//! # What they write
//!
//! Everything a hook does is in the tree, as a module's result is, and goes in the hook's transaction:
//! - a rule's match is the observable's `observable_modifier` result (`observable_modifier_analysis`,
//!   ace3's `ObservableModifierAnalysis`: `matched_rules`, each with its name, uuid and
//!   `actions_applied`, and ace3's summary), which adds a `signature_id` observable per rule uuid;
//! - its actions: tags, directives, `exclude_modules`, `limit_modules`, `display_type` and
//!   `display_value` on the observable; detections on it, raised by that result, with the rule's uuid as
//!   their signature; `reset_analysis` queues a task again that ended with no result; `ignore` sets the
//!   observable's `ignored`, or the `ignored` of the additions of the parent results it names;
//! - `configuration_defined_tagging`'s detections are on the root (`analysis.detections.observable_id`
//!   NULL), with ace3's `alertable_tag` signature;
//! - the SVS hook's writes, above.
//!
//! The hooks task is a row of `queue.tasks`, so each run is recorded with its end, and one that fails
//! keeps its error, as a module's does. None of this is an analyst's write, so no audit row is written,
//! as none is for a module's result; each match is logged with its rule.
//!
//! # Bounds
//!
//! The rules are an analyst's, compiled when the core starts and again when their file changes
//! (`rules::Rules::compile`, PLAN.md decision 62): at most `rules::MAX_RULES`, with
//! `rules::MAX_PATTERNS` patterns, each at most `rules::MAX_PATTERN_BYTES` long, compiled by
//! `fancy-regex`, which hands what needs no backtracking to the `regex` crate within
//! `rules::REGEX_SIZE_LIMIT`, and stops a test that backtracks past `rules::BACKTRACK_LIMIT` steps, which
//! then counts as not matching. The file is read up to `ace_sdk::hooks::MAX_RULES_FILE_BYTES`. What they read is hostile: a root's tree is read up to
//! `ace_sdk::tree`'s `MAX_TREE_OBSERVABLES` observables and `MAX_TREE_RESULTS` results, the details only of
//! the modules a `details_match` names, and one evaluation stops after `rules::STEP_BUDGET` steps. A `pre`
//! evaluation over its budget changes nothing and logs why; a hooks run over it fails its task.
//!
//! A landing's `pre` rules read only the part of the tree they can reach from what it touched (`slice`,
//! issue #22), so a landing's reads don't grow with the root: those observables, and around each what
//! the tree conditions of the rules that can match it read, by scope (`rules::Rules::reach`), the walk
//! up and down done in the database. The part is evaluated as the whole tree would be (`rules::Part`):
//! where a rule reaches past it (a `global` condition, which reads every result) or it spends its
//! budget, that evaluation is thrown away and made again over the whole tree. The whole tree is read
//! too for a root that may be past the caps above, which a part can't follow, as the root's counts of
//! what was added to it say (`analysis.roots.observables_added` and `results_added`, migration 0097,
//! which the writers keep: `crate::tree::Added`), or whose counts are unknown, and where the part would
//! hold more than a share of the root (`PART_SHARE`), which costs more than the whole tree's read. Each
//! fallback is logged at DEBUG with its reason. The hooks task's `post` rules read the whole tree, once
//! a pass.
//!
//! # What differs from ace3
//!
//! - The rules are the overlay's `hooks:` section (`ace_sdk::hooks`) and its `rules_file`, which
//!   `ace serve` reads again every 10 seconds and takes when its contents changed, where ace3 looks at
//!   its file's mtime each time the module runs. A rule that doesn't compile is skipped and logged, as
//!   ace3 does, and so is one with an unknown observable type or `observable_match` attribute, which
//!   ace3 lets match nothing.
//! - A module is named by its key (`rdap_analyzer`) where ace3 names a Python path, a tree condition's
//!   `analysis_type` and `reset_analysis` an Analysis class's, `exclude_analysis` an analyzer's.
//! - A pattern test that backtracks past `rules::BACKTRACK_LIMIT` steps counts as not matching, logged,
//!   where Python's `re` runs on.
//! - A details value a `details_match` tests is a string as itself and anything else as Python's
//!   `str()` writes it (`rules::py_str`), from the stored JSON, so a value ace3 held as a Python object
//!   other than JSON's reads as its JSON form would.
//! - A file has a path per place it's in, where ace3 has an observable per path: a `file_name` matches
//!   when any of its names does, and its `display_value` reads its analyzed path.
//! - A rule's detections' signature version is `unknown`, as ace3's is without its optional `git_dir`.
//! - `pre` rules run over what a landing touched, and over what their own matches add up to
//!   `PRE_ROUNDS` times, where ace3 runs them each time an observable comes back to its stack, also
//!   after a tag or directive lands; a later landing that touches the observable runs them again. A
//!   mode change doesn't run them, where ace3 runs its modules again in the new mode; the `post` rules
//!   run at the end of that pass.
//! - ace3 leaves final analysis after each match and puts every observable back on its stack, so a
//!   rule set with many matches costs a pass over the tree each; here a run evaluates every observable
//!   once, and runs again only when something matched.
//! - ace3's per-rule cost log lines (`execute_post_analysis`) aren't written; each match is logged.
//! - A cancelled root, one dispositioned, runs no hook.
//! - Neither phase's rules evaluate an observable the site's global exclusions name
//!   (`ace_sdk::exclusions`), as ace3's executor drops its work item before the modifier, a module,
//!   sees it, in normal and in final analysis.

pub mod rules;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use ace_results::ObservableKind;
use ace_sdk::exclusions::Exclusions;
use ace_sdk::hooks::{HooksSection, Phase};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::db::{Db, DbError, Isolation, Retryable, Tx};
use crate::modes::Modes;
use crate::orchestrator::{Orchestrator, OrchestratorError};
use crate::queue::{self, QueueError, Task, TaskId, TaskState, Wakeups, Worker};
use crate::tree::ObservableId;
use rules::{Budget, Node, Part, Read, Rules, Tree};

/// ace3's observable modifier's module name, which the modes' groups list.
pub const OBSERVABLE_MODIFIER: &str = "observable_modifier";
/// ace3's configuration-defined tagging's module name.
pub const CONFIGURATION_DEFINED_TAGGING: &str = "configuration_defined_tagging";
/// The module key of the hooks task. No pool runs it; the core's hooks worker does.
pub const HOOKS_MODULE: &str = "core_hooks";
/// The analysis type of the modifier's results, ace3's `ObservableModifierAnalysis`.
pub const MODIFIER_ANALYSIS: &str = "observable_modifier_analysis";
/// ace3's `ALERTABLE_TAG` signature (`saq/signatures/builtin.py`), on a tag's root detection.
pub const ALERTABLE_TAG_SIGNATURE: &str = "14564014-a223-440a-914f-03a1f322e1bf";
/// The levels of ace3's `tags:` section that make a detection.
const ALERTABLE_LEVELS: [&str; 3] = ["alert", "critical", "warning"];
/// How many times `pre` rules run over what their own matches added, in one landing.
const PRE_ROUNDS: usize = 3;

/// ace3's SVS tagger's module name: the SVS hook runs in the modes that list it.
pub const SVS_ALERT_TAGGER: &str = crate::svs::attribution::SVS_ALERT_TAGGER;

/// The observable modifier's rules, which `ace serve` replaces when their file changes
/// (`ModifierRules::reload`): each use takes the rules as they are then, and keeps them while it runs.
#[derive(Debug, Clone)]
pub struct ModifierRules {
    current: Arc<std::sync::RwLock<Arc<Rules>>>,
    /// The overlay's own rules, compiled, which come before the file's.
    inline: Arc<Rules>,
    file: Option<std::path::PathBuf>,
    /// The file's contents the current rules came from, so an unchanged file isn't compiled again.
    read: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
}

/// How long one read of the rules file may take.
const RULES_FILE_READ_LIMIT: Duration = Duration::from_secs(10);

impl ModifierRules {
    fn new(section: &ace_sdk::hooks::ModifierSection) -> ModifierRules {
        let (inline, refused) =
            Rules::compile("hooks.observable_modifier.rules", &section.parsed());
        log_refused(&refused);
        let rules = ModifierRules {
            current: Arc::new(std::sync::RwLock::new(Arc::new(inline.clone()))),
            inline: Arc::new(inline),
            file: section.rules_file.as_ref().map(std::path::PathBuf::from),
            read: Arc::new(std::sync::Mutex::new(None)),
        };
        let mut taken = false;
        if let Some(file) = &rules.file {
            match std::fs::read(file) {
                Ok(text) => {
                    taken = rules.take(text);
                }
                // ace3 logs a rules file it can't read and runs with no rules
                Err(e) => tracing::error!(
                    path = %file.display(),
                    "the observable modifier's rules file can't be read, so its rules don't run: {e}"
                ),
            }
        }
        // `take` logs the rules it makes current
        if !taken {
            log_reading_every_result(&rules.inline);
        }
        rules
    }

    /// The rules as they are now.
    pub fn now(&self) -> Arc<Rules> {
        // a poisoned lock still holds rules that compiled: a panic while swapping one Arc for another
        // leaves either
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Compiles the file's text after the overlay's rules and makes them current, unless it's the text
    /// they came from. Returns whether the rules changed.
    fn take(&self, text: Vec<u8>) -> bool {
        let file = self
            .file
            .as_ref()
            .map(|f| f.display().to_string())
            .unwrap_or_default();
        {
            let read = self
                .read
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if read.as_deref() == Some(text.as_slice()) {
                return false;
            }
        }
        let parsed = match std::str::from_utf8(&text)
            .map_err(|e| format!("not UTF-8: {e}"))
            .and_then(ace_sdk::hooks::rules_of_file)
        {
            // each rule read on its own, as the overlay's are
            Ok(rules) => rules
                .iter()
                .map(ace_sdk::hooks::parse_rule)
                .collect::<Vec<_>>(),
            Err(e) => {
                // ace3 keeps no rules from a file it can't load; the ones running stay, as its
                // observable types file's do
                tracing::error!(
                    path = %file,
                    "the observable modifier's rules file doesn't read, so the rules running stay: {e}"
                );
                return false;
            }
        };
        let (rules, refused) = (*self.inline).clone().and(&file, &parsed);
        log_refused(&refused);
        log_reading_every_result(&rules);
        tracing::info!(
            path = %file,
            rules = rules.rules().len(),
            skipped = refused.len(),
            "the observable modifier's rules are read"
        );
        *self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(rules);
        *self
            .read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(text);
        true
    }

    /// Reads the rules file again and takes its rules when its contents changed, as ace3 reloads a
    /// watched file. A file that can't be read keeps the rules running, logged. Returns whether the
    /// rules changed.
    pub async fn reload(&self) -> bool {
        let Some(file) = &self.file else {
            return false;
        };
        let read = async {
            use tokio::io::AsyncReadExt;
            let f = tokio::fs::File::open(file).await?;
            let mut text = Vec::new();
            f.take(ace_sdk::hooks::MAX_RULES_FILE_BYTES + 1)
                .read_to_end(&mut text)
                .await?;
            Ok::<_, std::io::Error>(text)
        };
        match tokio::time::timeout(RULES_FILE_READ_LIMIT, read).await {
            Ok(Ok(text)) if text.len() as u64 > ace_sdk::hooks::MAX_RULES_FILE_BYTES => {
                tracing::error!(
                    path = %file.display(),
                    "the observable modifier's rules file is over {} bytes, so the rules running stay",
                    ace_sdk::hooks::MAX_RULES_FILE_BYTES
                );
                false
            }
            Ok(Ok(text)) => self.take(text),
            Ok(Err(e)) => {
                tracing::error!(
                    path = %file.display(),
                    "the observable modifier's rules file can't be read, so the rules running stay: {e}"
                );
                false
            }
            Err(_) => {
                tracing::error!(
                    path = %file.display(),
                    "reading the observable modifier's rules file took over {RULES_FILE_READ_LIMIT:?}, \
                     so the rules running stay"
                );
                false
            }
        }
    }

    /// Whether there is a file to read again.
    pub fn has_file(&self) -> bool {
        self.file.is_some()
    }
}

/// Logs at INFO each enabled `pre` rule with a `global` tree condition: a landing whose observables
/// it can match reads the root's whole tree, which no part serves (`slice`).
fn log_reading_every_result(rules: &Rules) {
    for rule in rules
        .rules()
        .iter()
        .filter(|r| r.enabled && r.phase == Phase::Pre && r.reads_every_result())
    {
        tracing::info!(
            rule = %rule.name,
            "an observable modifier pre rule has a global condition, so a landing it can match reads \
             the whole tree"
        );
    }
}

/// Logs each rule the rules skip at ERROR, as ace3 logs each rule it refuses: a skipped rule's
/// detections are never raised.
fn log_refused(refused: &[rules::RuleError]) {
    for e in refused {
        tracing::error!(
            rule = %e.rule,
            path = %e.path,
            "an observable modifier rule doesn't compile, so it is skipped: {}",
            e.message
        );
    }
}

/// Reads the rules file again every `every` until `stop`, as ace3 watches it (`ace serve`).
pub async fn watch_rules(rules: ModifierRules, every: Duration, stop: CancellationToken) {
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(every) => {}
        }
        rules.reload().await;
    }
}

/// The hooks the overlay turns on, compiled.
#[derive(Debug, Clone, Default)]
pub struct Hooks {
    modifier: Option<ModifierRules>,
    /// The tags whose level makes a detection, when `configuration_defined_tagging` is on.
    alertable: Option<Arc<BTreeSet<String>>>,
    /// The SVS hook, when the binary runs it (`with_svs`).
    svs: Option<crate::svs::attribution::HookConfig>,
}

impl Hooks {
    /// No hooks, as a binary with no overlay section has.
    pub fn none() -> Hooks {
        Hooks::default()
    }

    /// The hooks the overlay's section turns on: the modifier when it has a rules file or an enabled
    /// rule, and the tagging when it has a section, as ace3 ships it disabled. A rule that doesn't
    /// compile, or a rules file that can't be read, is logged and left out, as ace3 does.
    pub fn from_section(section: &HooksSection) -> Hooks {
        let modifier = section
            .observable_modifier
            .as_ref()
            .map(ModifierRules::new)
            .filter(|m| m.has_file() || !m.now().is_empty());
        let alertable = section.configuration_defined_tagging.as_ref().map(|s| {
            s.tags
                .iter()
                .filter(|(_, level)| ALERTABLE_LEVELS.contains(&level.as_str()))
                .map(|(tag, _)| tag.clone())
                .collect::<BTreeSet<_>>()
        });
        Hooks {
            modifier,
            alertable: alertable.map(Arc::new),
            svs: None,
        }
    }

    /// These hooks with the SVS hook, `svs_alert_tagger` (the module docs), which `ace serve` runs.
    pub fn with_svs(mut self, config: crate::svs::attribution::HookConfig) -> Hooks {
        self.svs = Some(config);
        self
    }

    /// The names of the hooks that are on, for the comparison to count as ported.
    pub fn names(&self) -> Vec<&'static str> {
        let mut names = Vec::new();
        if self.alertable.is_some() {
            names.push(CONFIGURATION_DEFINED_TAGGING);
        }
        if self.modifier.is_some() {
            names.push(OBSERVABLE_MODIFIER);
        }
        if self.svs.is_some() {
            names.push(SVS_ALERT_TAGGER);
        }
        names
    }

    /// The modifier's rules as they are now.
    pub fn rules(&self) -> Option<Arc<Rules>> {
        self.modifier.as_ref().map(ModifierRules::now)
    }

    /// The modifier's rules, which `ace serve` reads again when their file changes (`watch_rules`).
    pub fn modifier(&self) -> Option<&ModifierRules> {
        self.modifier.as_ref()
    }

    fn modifier_in(&self, modes: &Modes, mode: &str) -> Option<Arc<Rules>> {
        self.modifier
            .as_ref()
            .filter(|_| modes.modules_in(mode).contains(OBSERVABLE_MODIFIER))
            .map(ModifierRules::now)
    }

    fn tagging_in(&self, modes: &Modes, mode: &str) -> Option<&BTreeSet<String>> {
        self.alertable.as_deref().filter(|_| {
            modes
                .modules_in(mode)
                .contains(CONFIGURATION_DEFINED_TAGGING)
        })
    }

    fn svs_in(&self, modes: &Modes, mode: &str) -> Option<&crate::svs::attribution::HookConfig> {
        self.svs
            .as_ref()
            .filter(|_| modes.modules_in(mode).contains(SVS_ALERT_TAGGER))
    }

    /// Whether a hook runs at the end of a pass in `mode`.
    pub fn run_in(&self, modes: &Modes, mode: &str) -> bool {
        self.runs_whatever_svs_says(modes, mode) || self.svs_in(modes, mode).is_some()
    }

    /// Whether a hook other than SVS's runs at the end of a pass in `mode`: the modifier's `post` rules
    /// or the tagging, which run every pass. SVS's runs only while its gate is open (`mark_due`).
    fn runs_whatever_svs_says(&self, modes: &Modes, mode: &str) -> bool {
        self.modifier_in(modes, mode)
            .is_some_and(|r| r.has_phase(Phase::Post))
            || self.tagging_in(modes, mode).is_some()
    }
}

/// What the hooks wrote.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Effects {
    /// The observables whose eligibility may have changed: those a rule changed and those it added.
    pub touched: Vec<ObservableId>,
    /// Whether a detection was added.
    pub detected: bool,
    /// Whether any rule matched.
    pub matched: bool,
    /// Tasks queued again by `reset_analysis`.
    pub requeued: Vec<TaskId>,
}

impl Effects {
    fn extend(&mut self, other: Effects) {
        self.touched.extend(other.touched);
        self.detected |= other.detected;
        self.matched |= other.matched;
        self.requeued.extend(other.requeued);
    }
}

/// What a root's hooks were marked with when its lock was taken (`analysis.roots.hooks_due` and
/// `svs_gate_extra_seconds`), so `mark_due` sends nothing that would leave them as they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Marked {
    pub hooks_due: bool,
    pub svs_gate_extra_seconds: Option<i64>,
}

impl Marked {
    /// Marks not read: `mark_due` writes whatever it would.
    pub(crate) const UNKNOWN: Marked = Marked {
        hooks_due: false,
        svs_gate_extra_seconds: None,
    };
}

/// Marks the root's hooks due, when a hook runs at the end of a pass in `mode`. In a mode whose only
/// hook is SVS's, it marks SVS's gate instead (`analysis.roots.svs_gate_extra_seconds`), and
/// `queue::check_completion` queues the hooks task only while that gate is open.
///
/// `marked` is what the root's row held when the caller locked it. A mark it already holds isn't
/// written again (issue #32): the update would leave the row as it is, and the marks are cleared
/// only where a pass ends or the hooks run (`queue::check_completion`, `run_hooks`), under the same
/// lock, never between a caller's lock and this. Give `Marked::UNKNOWN` when they weren't read.
pub(crate) async fn mark_due(
    locked: &mut queue::LockedRoot<'_, '_>,
    hooks: &Hooks,
    modes: &Modes,
    mode: &str,
    marked: Marked,
) -> Result<(), DbError> {
    let root = locked.root();
    if hooks.runs_whatever_svs_says(modes, mode) {
        if marked.hooks_due {
            return Ok(());
        }
        sqlx::query!(
            "UPDATE analysis.roots SET hooks_due = true WHERE id = $1",
            root
        )
        .execute(locked.tx().conn())
        .await?;
        locked.set_hooks_due();
    } else if let Some(svs) = hooks.svs_in(modes, mode) {
        let seconds = svs.attribution_extra.num_seconds();
        if marked.svs_gate_extra_seconds == Some(seconds) {
            return Ok(());
        }
        sqlx::query!(
            "UPDATE analysis.roots SET svs_gate_extra_seconds = $2 WHERE id = $1",
            root,
            seconds,
        )
        .execute(locked.tx().conn())
        .await?;
        locked.set_svs_gate_extra_seconds(seconds);
    }
    Ok(())
}

/// Runs the `pre` rules over `observables`, and over what their matches add, and writes what matched.
/// An evaluation over its budget writes nothing and logs why, since a landing mustn't fail on it.
pub(crate) async fn pre(
    tx: &mut Tx<'_>,
    hooks: &Hooks,
    exclusions: &Exclusions,
    modes: &Modes,
    root: Uuid,
    mode: &str,
    observables: &[ObservableId],
) -> Result<Effects, DbError> {
    let Some(rules) = hooks
        .modifier_in(modes, mode)
        .filter(|r| r.has_phase(Phase::Pre))
    else {
        return Ok(Effects::default());
    };
    // the rules as they are now, for the whole landing, whatever a reload does meanwhile
    let rules: &Rules = &rules;
    let mut effects = Effects::default();
    let mut next: Vec<ObservableId> = observables.to_vec();
    for _ in 0..PRE_ROUNDS {
        if next.is_empty() {
            break;
        }
        let Some((tree, matches)) = pre_round(tx, root, rules, exclusions, &next).await? else {
            return Ok(effects);
        };
        let round = write(tx, root, rules, &tree, &matches).await?;
        next = round
            .touched
            .iter()
            .filter(|id| !observables.contains(id) && !effects.touched.contains(id))
            .copied()
            .collect();
        effects.extend(round);
    }
    Ok(effects)
}

/// One round of `pre`: the rules evaluated over `observables`, on the part of the tree they can read
/// from them (`slice`) where there is one, else on the whole tree. An evaluation over a part that reads
/// past it or spends its budget is thrown away and made again over the whole tree, so what matches is
/// what the whole tree's evaluation matches (`rules::Part`). None when the whole tree's evaluation
/// spends its budget, which is logged.
async fn pre_round(
    tx: &mut Tx<'_>,
    root: Uuid,
    rules: &Rules,
    exclusions: &Exclusions,
    observables: &[ObservableId],
) -> Result<Option<(Tree, Vec<rules::Matched>)>, DbError> {
    if let Some(mut tree) = slice(tx, root, rules, observables).await? {
        match evaluate_pre(rules, exclusions, &mut tree, observables) {
            Ok(matches) => return Ok(Some((tree, matches))),
            Err(halt) => log_evaluated_again(root, rules, halt),
        }
    }
    let mut tree = load(tx, root, rules).await?;
    match evaluate_pre(rules, exclusions, &mut tree, observables) {
        Ok(matches) => Ok(Some((tree, matches))),
        Err(halt) => {
            tracing::error!(%root, "{halt}; its pre rules change nothing in this landing");
            Ok(None)
        }
    }
}

/// Logs why an evaluation over a part of the tree is made again over the whole tree. A `global`
/// condition and the budget are expected, at DEBUG, since they can happen at every landing; a link the
/// part doesn't hold means `Rules::reach` planned too little, a bug, at WARN.
fn log_evaluated_again(root: Uuid, rules: &Rules, halt: rules::Halt) {
    const AGAIN: &str = "the pre rules are evaluated again over the whole tree";
    let rule = |index: Option<usize>| {
        index
            .and_then(|i| rules.rules().get(i))
            .map(|r| r.name.as_str())
    };
    match halt {
        rules::Halt::Unloaded {
            past: rules::Past::Global,
            rule: index,
        } => tracing::debug!(%root, reason = "global", rule = rule(index), "{AGAIN}"),
        rules::Halt::Unloaded {
            past: rules::Past::Link,
            rule: index,
        } => tracing::warn!(
            %root,
            reason = "unloaded link",
            rule = rule(index),
            "the pre rules read past the part of the tree planned for them; {AGAIN}"
        ),
        rules::Halt::OverBudget(_) => {
            tracing::debug!(%root, reason = "over budget", "{AGAIN}");
        }
    }
}

/// The `pre` rules evaluated over `observables` in `tree`, those it holds, each once, in order.
fn evaluate_pre(
    rules: &Rules,
    exclusions: &Exclusions,
    tree: &mut Tree,
    observables: &[ObservableId],
) -> Result<Vec<rules::Matched>, rules::Halt> {
    let index: HashMap<i64, usize> = tree
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id, i))
        .collect();
    let mut budget = Budget::new(rules::STEP_BUDGET);
    let mut matches = Vec::new();
    let mut seen = BTreeSet::new();
    for id in observables {
        let Some(&node) = index.get(&id.0) else {
            continue;
        };
        if !seen.insert(node) || skipped(exclusions, &tree.nodes[node]) {
            continue;
        }
        matches.extend(rules.evaluate(tree, node, Phase::Pre, &mut budget)?);
    }
    Ok(matches)
}

/// Whether the rules pass over `node`: an analyst's rule ignored it, or the global exclusions name it.
fn skipped(exclusions: &Exclusions, node: &Node) -> bool {
    node.ignored || exclusions.excludes(node.kind.as_str(), &node.value)
}

/// Loads the root's tree as the rules read it, with the details of the modules they read.
async fn load(tx: &mut Tx<'_>, root: Uuid, rules: &Rules) -> Result<Tree, DbError> {
    use ace_sdk::tree::{MAX_TREE_OBSERVABLES, MAX_TREE_RESULTS};

    let mut tree = head_and_nodes(tx, root, &[])
        .await?
        .map(|(head, _)| head.tree)
        .unwrap_or_default();
    let limit = MAX_TREE_OBSERVABLES as i64 + 1;
    // what `head_and_nodes` reads of some observables, read here for every observable a statement
    // at a time: a change to what a node holds changes both
    let rows = sqlx::query_as!(
        NodeRow,
        r#"SELECT id AS "id: ObservableId", type AS kind, value, tags, directives, display_type,
                  display_value, ignored, time, limit_modules, exclude_modules
           FROM analysis.observables WHERE root_id = $1 ORDER BY id LIMIT $2"#,
        root,
        limit,
    )
    .fetch_all(tx.conn())
    .await?;
    if rows.len() > MAX_TREE_OBSERVABLES {
        tracing::warn!(%root, "the root has more than {MAX_TREE_OBSERVABLES} observables; the hooks read the first");
    }
    let mut index: HashMap<i64, usize> = HashMap::new();
    for row in rows.into_iter().take(MAX_TREE_OBSERVABLES) {
        index.insert(row.id.0, tree.nodes.len());
        tree.nodes.push(row.into_node()?);
    }
    add_files(tx, root, &mut tree, &index).await?;
    let details_of = details_of(rules);
    let every = rules.details_of().contains("");
    let limit = MAX_TREE_RESULTS as i64 + 1;
    let rows = sqlx::query!(
        r#"SELECT id, observable_id AS "observable_id: ObservableId", module,
                  CASE WHEN $3 OR module = ANY($4) THEN details END AS details
           FROM analysis.results WHERE root_id = $1 ORDER BY id LIMIT $2"#,
        root,
        limit,
        every,
        &details_of,
    )
    .fetch_all(tx.conn())
    .await?;
    if rows.len() > MAX_TREE_RESULTS {
        tracing::warn!(%root, "the root has more than {MAX_TREE_RESULTS} results; the hooks read the first");
    }
    let mut result_index: HashMap<i64, usize> = HashMap::new();
    for row in rows.into_iter().take(MAX_TREE_RESULTS) {
        let Some(&observable) = index.get(&row.observable_id.0) else {
            continue;
        };
        if row.module == OBSERVABLE_MODIFIER
            && let Some(details) = &row.details
        {
            tree.nodes[observable].matched = rules::matched_rules(details);
        }
        result_index.insert(row.id, tree.results.len());
        tree.nodes[observable].results.push(tree.results.len());
        tree.results.push(rules::Analysis {
            id: row.id,
            observable,
            module: row.module,
            added: Vec::new(),
            details: row.details,
        });
    }
    add_type_results(tx, root, rules, None, &mut tree, &index).await?;
    for row in sqlx::query!(
        r#"SELECT id, result_id, observable_id FROM analysis.result_additions
           WHERE root_id = $1 AND NOT ignored ORDER BY id"#,
        root,
    )
    .fetch_all(tx.conn())
    .await?
    {
        let (Some(&result), Some(&node)) = (
            result_index.get(&row.result_id),
            index.get(&row.observable_id),
        ) else {
            continue;
        };
        tree.results[result].added.push((node, row.id));
        tree.nodes[node].parents.push((result, row.id));
    }
    for (id, module) in tasks_without_result(tx.conn(), root).await? {
        if let Some(&i) = index.get(&id.0) {
            tree.nodes[i].no_analysis.push(module);
        }
    }
    Ok(tree)
}

/// The root's tasks that ended done with no result, by task id: what each node's `no_analysis`
/// holds. The type step is left out.
///
/// Each done task's result is looked up by `(root_id, observable_id, module)`, so no plan reads
/// more than one result a task (issue #30). As `NOT EXISTS`, an anti-join, the planner read every
/// result of the root for each task when it estimated the root at one row, as it does for a root
/// newer than the table's statistics.
pub async fn tasks_without_result(
    conn: &mut sqlx::PgConnection,
    root: Uuid,
) -> Result<Vec<(ObservableId, String)>, DbError> {
    // the result is a subquery, which the planner doesn't turn into a join: one lookup a task
    Ok(sqlx::query!(
        r#"SELECT t.observable_id AS "id: ObservableId", t.module FROM queue.tasks t
           WHERE t.root_id = $1 AND t.state = 'done' AND t.module <> $2
             AND (SELECT true FROM analysis.results r
                  WHERE r.root_id = t.root_id AND r.observable_id = t.observable_id
                    AND r.module = t.module) IS NULL
           ORDER BY t.id"#,
        root,
        crate::type_step::TYPE_STEP,
    )
    .fetch_all(conn)
    .await?
    .into_iter()
    .map(|row| (row.id, row.module))
    .collect())
}

/// An observable's row as the rules read it, before its paths, results and links.
struct NodeRow {
    id: ObservableId,
    kind: String,
    value: String,
    tags: Vec<String>,
    directives: Vec<String>,
    display_type: Option<String>,
    display_value: Option<String>,
    ignored: bool,
    time: Option<chrono::DateTime<chrono::Utc>>,
    limit_modules: Vec<String>,
    exclude_modules: Vec<String>,
}

impl NodeRow {
    fn into_node(self) -> Result<Node, DbError> {
        let kind: ObservableKind = self
            .kind
            .parse()
            .map_err(|e| DbError::Decode(format!("observable {}: {e}", self.id.0)))?;
        Ok(Node {
            id: self.id.0,
            kind,
            value: self.value,
            tags: self.tags,
            directives: self.directives,
            yara_meta: Vec::new(),
            paths: Vec::new(),
            display_type: self.display_type,
            display_value: self.display_value,
            time: self.time.map(rules::py_time),
            limit_modules: self.limit_modules,
            exclude_modules: self.exclude_modules,
            no_analysis: Vec::new(),
            results: Vec::new(),
            parents: Vec::new(),
            matched: Vec::new(),
            ignored: self.ignored,
        })
    }
}

/// The root's head as the rules read it, and its counts of what was added to it (migration 0097).
struct Head {
    /// A tree with the root's alert type, queue and tags, and nothing else yet.
    tree: Tree,
    observables_added: Option<i64>,
    results_added: Option<i64>,
}

/// The root's head, and the root's observables `ids` with what `load` reads of each: its paths and
/// YARA meta tags, the rules its `observable_modifier` result says matched it, and the modules whose
/// task on it ended with no result (`add_nodes`). For `load` (no observables) and `slice` alike, in
/// one statement (issue #32, B3). None when there is no such root.
///
/// Each subquery is a lookup by the observable: the tasks' order is taken after (OFFSET 0), where the
/// planner could read the whole table in id order for it, and a task's result is a scalar lookup,
/// which isn't turned into a join with the root's every result. The observables are read whatever
/// the head says, so a landing whose part is given up for the whole tree has read what it touched
/// once more than it needed, bounded by what it touched.
async fn head_and_nodes(
    tx: &mut Tx<'_>,
    root: Uuid,
    ids: &[i64],
) -> Result<Option<(Head, Vec<Node>)>, DbError> {
    use sqlx::types::Json;
    let rows = sqlx::query!(
        r#"SELECT h.alert_type, h.queue, h.root_tags, h.core_tags AS "core_tags!",
                  h.observables_added, h.results_added,
                  n.id AS "id?: ObservableId", n.kind AS "kind?", n.value AS "value?",
                  n.tags AS "tags?", n.directives AS "directives?", n.display_type, n.display_value,
                  n.ignored AS "ignored?", n.time, n.limit_modules AS "limit_modules?",
                  n.exclude_modules AS "exclude_modules?", n.modifier,
                  n.no_analysis AS "no_analysis?",
                  n.files AS "files: Json<Vec<(String, Vec<String>)>>"
           FROM (SELECT origin ->> 'alert_type' AS alert_type, origin ->> 'queue' AS queue,
                        CASE WHEN jsonb_typeof(origin -> 'tags') = 'array'
                             THEN ARRAY(SELECT jsonb_array_elements_text(origin -> 'tags'))
                        END AS root_tags,
                        tags AS core_tags, observables_added, results_added
                 FROM analysis.roots WHERE id = $1) h
           LEFT JOIN (
               SELECT o.id, o.type AS kind, o.value, o.tags, o.directives, o.display_type,
                      o.display_value, o.ignored, o.time, o.limit_modules, o.exclude_modules,
                      (SELECT r.details FROM analysis.results r
                       WHERE r.root_id = o.root_id AND r.observable_id = o.id AND r.module = $3)
                        AS modifier,
                      ARRAY(SELECT t.module FROM (
                                SELECT t.id, t.module FROM queue.tasks t
                                WHERE t.root_id = o.root_id AND t.observable_id = o.id
                                  AND t.state = 'done' AND t.module <> $4
                                  AND (SELECT r.id FROM analysis.results r
                                       WHERE r.root_id = t.root_id
                                         AND r.observable_id = t.observable_id
                                         AND r.module = t.module) IS NULL
                                OFFSET 0) t
                            ORDER BY t.id) AS no_analysis,
                      -- its paths analyzed first, then shallowest, then by path, as `add_files`
                      -- orders them
                      (SELECT json_agg(json_build_array(f.path, f.yara_meta)
                                       ORDER BY f.analyzed DESC, f.depth, f.path COLLATE "C")
                       FROM analysis.files f
                       WHERE f.root_id = o.root_id AND f.observable_id = o.id) AS files
               FROM analysis.observables o WHERE o.root_id = $1 AND o.id = ANY($2)
           ) n ON true
           ORDER BY n.id"#,
        root,
        ids,
        OBSERVABLE_MODIFIER,
        crate::type_step::TYPE_STEP,
    )
    .fetch_all(tx.conn())
    .await?;
    let Some(first) = rows.first() else {
        return Ok(None);
    };
    let mut tree = Tree {
        alert_type: first.alert_type.clone(),
        queue: first.queue.clone(),
        // the submitter's tags, then the core's own (`analysis.roots.tags`)
        root_tags: first.root_tags.clone().unwrap_or_default(),
        ..Tree::default()
    };
    for tag in &first.core_tags {
        if !tree.root_tags.contains(tag) {
            tree.root_tags.push(tag.clone());
        }
    }
    let head = Head {
        tree,
        observables_added: first.observables_added,
        results_added: first.results_added,
    };
    let mut nodes = Vec::new();
    for row in rows {
        // the head alone, with no observable of `ids` in the root
        let Some(id) = row.id else {
            continue;
        };
        let missing = || DbError::Decode(format!("observable {}: a column is NULL", id.0));
        let mut node = NodeRow {
            id,
            kind: row.kind.ok_or_else(missing)?,
            value: row.value.ok_or_else(missing)?,
            tags: row.tags.ok_or_else(missing)?,
            directives: row.directives.ok_or_else(missing)?,
            display_type: row.display_type,
            display_value: row.display_value,
            ignored: row.ignored.ok_or_else(missing)?,
            time: row.time,
            limit_modules: row.limit_modules.ok_or_else(missing)?,
            exclude_modules: row.exclude_modules.ok_or_else(missing)?,
        }
        .into_node()?;
        if let Some(details) = &row.modifier {
            node.matched = rules::matched_rules(details);
        }
        node.no_analysis = row.no_analysis.ok_or_else(missing)?;
        // as `add_files` gives them
        for (path, yara_meta) in row.files.map(|files| files.0).unwrap_or_default() {
            node.paths.push(path);
            for tag in yara_meta {
                if !node.yara_meta.contains(&tag) {
                    node.yara_meta.push(tag);
                }
            }
        }
        nodes.push(node);
    }
    Ok(Some((head, nodes)))
}

/// The observables `ids` as a part of the tree reads them (`head_and_nodes`) and as the whole tree
/// reads them (`load`), in id order, without the results and parents a node gets after: for a test
/// that compares the two, which must hold the same.
#[cfg(any(test, feature = "testing"))]
pub async fn nodes_read_both_ways(
    tx: &mut Tx<'_>,
    root: Uuid,
    ids: &[i64],
) -> Result<(Vec<Node>, Vec<Node>), DbError> {
    let part = head_and_nodes(tx, root, ids)
        .await?
        .map(|(_, nodes)| nodes)
        .unwrap_or_default();
    let whole = load(tx, root, &Rules::default())
        .await?
        .nodes
        .into_iter()
        .filter(|node| ids.contains(&node.id))
        .map(|node| Node {
            results: Vec::new(),
            parents: Vec::new(),
            ..node
        })
        .collect();
    Ok((part, whole))
}

/// Gives the nodes of `index` their files' paths and YARA meta tags, for `load`: every file of the
/// root. The paths go analyzed first, then shallowest, then by path, and the tags in that order,
/// each once, as `head_and_nodes` gives them to some observables.
async fn add_files(
    tx: &mut Tx<'_>,
    root: Uuid,
    tree: &mut Tree,
    index: &HashMap<i64, usize>,
) -> Result<(), DbError> {
    let rows = sqlx::query!(
        r#"SELECT observable_id, path, yara_meta FROM analysis.files
           WHERE root_id = $1 ORDER BY observable_id, analyzed DESC, depth, path COLLATE "C""#,
        root,
    )
    .fetch_all(tx.conn())
    .await?;
    for row in rows {
        let Some(&i) = index.get(&row.observable_id) else {
            continue;
        };
        let node = &mut tree.nodes[i];
        node.paths.push(row.path);
        for tag in row.yara_meta {
            if !node.yara_meta.contains(&tag) {
                node.yara_meta.push(tag);
            }
        }
    }
    Ok(())
}

/// Gives each file of `index` ace3's file_type result, built from its type where the file shows it
/// (`crate::type_step`), after its other results, unless it has a file_type result of its own: every
/// file of the root, or those of `only`. It adds nothing, and its id is no row's. Returns where the
/// results it added are in `tree.results`.
async fn add_type_results(
    tx: &mut Tx<'_>,
    root: Uuid,
    rules: &Rules,
    only: Option<&[ObservableId]>,
    tree: &mut Tree,
    index: &HashMap<i64, usize>,
) -> Result<Vec<usize>, DbError> {
    let type_step = crate::type_step::TYPE_STEP;
    let details =
        rules.details_of().contains("") || details_of(rules).iter().any(|m| m == type_step);
    if only.is_some_and(<[ObservableId]>::is_empty) {
        return Ok(Vec::new());
    }
    let mut added = Vec::new();
    for (id, typed) in crate::type_step::results_of(tx.conn(), root, only).await? {
        let Some(&observable) = index.get(&id.0) else {
            continue;
        };
        if tree.nodes[observable]
            .results
            .iter()
            .any(|r| tree.results[*r].module == type_step)
        {
            continue;
        }
        let at = tree.results.len();
        tree.nodes[observable].results.push(at);
        added.push(at);
        tree.results.push(rules::Analysis {
            id: -id.0,
            observable,
            module: type_step.to_owned(),
            added: Vec::new(),
            details: details.then(|| typed.details()),
        });
    }
    Ok(added)
}

/// A part of the tree of up to this many observables is read as a part, whatever the root's size: on
/// a root too small for `PART_SHARE` to choose it, it costs about 3 ms more than the whole tree at most
/// (docs/measurements/task-cost.md, *A part or the whole tree*).
pub const PART_ALWAYS: u64 = 100;
/// A part of the tree of more than one in this many of the root's observables is read as the whole
/// tree instead. A part reads its observables by id, 8 to 10 µs each, where the whole tree's read
/// costs about 2 µs an observable, so on a root of 19,000 the two cost the same at 3,600 to 4,400 of
/// them, about a fifth (docs/measurements/task-cost.md, *A part or the whole tree*).
pub const PART_SHARE: u64 = 5;

/// Loads the part of the root's tree the `pre` rules can read from `observables` (`rules::Part`),
/// with what `load` would read of each observable and result in it. Those observables, and around
/// each what the tree conditions of the rules that can match it read (`Rules::reach`): the results
/// above it, from its parents up to the root's observables for an `ancestors` condition, the results
/// on it, on its parents' observables or below it, and what each of those results added where a
/// condition reads that. So what it reads grows with what a landing touched and the tree around
/// that, not with the root. A `global` condition reads the whole tree, and an evaluation that reaches
/// one stops (`rules::Halt::Unloaded`).
///
/// None, logged with why, when the root may be past the caps `load` reads the whole tree to, which a
/// part can't follow, or its counts are unknown (`analysis.roots.observables_added`, migration 0097),
/// or the part would be more of the root than reading it whole costs (`PART_SHARE`): the caller
/// reads the whole tree, as before.
async fn slice(
    tx: &mut Tx<'_>,
    root: Uuid,
    rules: &Rules,
    observables: &[ObservableId],
) -> Result<Option<Tree>, DbError> {
    use ace_sdk::tree::{MAX_TREE_OBSERVABLES, MAX_TREE_RESULTS};

    // the head and the touched observables, in one statement, before the head says whether a part
    // serves
    let touched: Vec<i64> = observables.iter().map(|o| o.0).collect();
    let Some((
        Head {
            mut tree,
            observables_added: counted_observables,
            results_added: counted_results,
        },
        touched_nodes,
    )) = head_and_nodes(tx, root, &touched).await?
    else {
        tracing::debug!(%root, reason = "no root", "the pre rules read the whole tree");
        return Ok(None);
    };
    let within = |count: Option<i64>, cap: usize| {
        count
            .and_then(|c| u64::try_from(c).ok())
            .filter(|&c| c <= cap as u64)
    };
    let (Some(observables_added), Some(results_added)) = (
        within(counted_observables, MAX_TREE_OBSERVABLES),
        within(counted_results, MAX_TREE_RESULTS),
    ) else {
        let reason = if counted_observables.is_none() || counted_results.is_none() {
            "unknown counts"
        } else {
            "past the caps"
        };
        tracing::debug!(
            %root,
            reason,
            observables_added = counted_observables,
            results_added = counted_results,
            "the pre rules read the whole tree"
        );
        return Ok(None);
    };
    // the most observables a part may hold before reading the whole tree costs less
    let at_most = PART_ALWAYS.max(observables_added / PART_SHARE);
    // whether a part of `n` observables is past that, logged when it is
    let most_of_the_root = |n: usize, at: &str| {
        let n = n as u64;
        let most = n > at_most;
        if most {
            tracing::debug!(
                %root,
                reason = "most of the root",
                observables = n,
                observables_added,
                at,
                "the pre rules read the whole tree"
            );
        }
        most
    };
    if most_of_the_root(observables.len(), "touched") {
        return Ok(None);
    }
    let mut part = Part {
        // what `load` would read: each result, and a file_type result for each file at most
        results_at_most: observables_added + results_added,
        ..Part::default()
    };
    let mut index: HashMap<i64, usize> = HashMap::new();
    push_nodes(&mut tree, &mut index, touched_nodes);

    // what the rules can read around each observable
    let mut up_from = BTreeSet::new();
    let mut up_added = false;
    let mut one_up = BTreeSet::new();
    let mut above_added = BTreeSet::new();
    let mut sibling_of = BTreeSet::new();
    let mut siblings_added = BTreeSet::new();
    let mut results_known = BTreeSet::new();
    let mut on_added = BTreeSet::new();
    // a set: the touched observables may repeat (a result's two files of the same bytes), and the
    // walk's count below takes each once
    let mut down_from = BTreeSet::new();
    for &id in &touched {
        let Some(&node) = index.get(&id) else {
            continue;
        };
        let reach = rules.reach(&tree, node, Phase::Pre);
        if reach.ancestors != Read::Nothing {
            up_from.insert(id);
            up_added |= reach.ancestors == Read::Added;
        }
        if reach.parent != Read::Nothing || reach.siblings != Read::Nothing {
            one_up.insert(id);
        }
        if reach.parent == Read::Added {
            above_added.insert(id);
        }
        if reach.siblings != Read::Nothing {
            sibling_of.insert(id);
        }
        if reach.siblings == Read::Added {
            siblings_added.insert(id);
        }
        if reach.this != Read::Nothing {
            results_known.insert(id);
        }
        if reach.this == Read::Added {
            on_added.insert(id);
        }
        if reach.descendants != Read::Nothing {
            down_from.insert(id);
        }
    }
    if up_from.is_empty() && one_up.is_empty() && results_known.is_empty() && down_from.is_empty() {
        tree.part = Some(part);
        tracing::debug!(%root, observables = tree.nodes.len(), "the pre rules read what the landing touched");
        return Ok(Some(tree));
    }

    // the additions of each observable whose parents are read: those an `ancestors` condition starts
    // at and every observable above them, and those whose parent or siblings are read
    let up_from: Vec<i64> = up_from.into_iter().collect();
    let one_up: Vec<i64> = one_up.into_iter().collect();
    let above = if up_from.is_empty() && one_up.is_empty() {
        Vec::new()
    } else {
        sqlx::query!(
        // each step looks up by observable: the LATERAL subqueries are fenced by OFFSET 0 and each
        // addition's result is a scalar subquery, so the planner can't make either a join, which it
        // may plan as a scan of the root's every addition or result at each step
        r#"WITH RECURSIVE up (id) AS (
               SELECT unnest($2::bigint[])
               UNION
               SELECT above.observable_id FROM up, LATERAL (
                   SELECT (SELECT r.observable_id FROM analysis.results r WHERE r.id = a.result_id)
                          AS observable_id
                   FROM analysis.result_additions a
                   WHERE a.root_id = $1 AND a.observable_id = up.id AND NOT a.ignored OFFSET 0) above),
           read (id) AS (SELECT id FROM up UNION SELECT unnest($3::bigint[]))
           SELECT added.id AS "id!", added.result_id AS "result_id!",
                  added.observable_id AS "observable_id!",
                  added.result_observable AS "result_observable!"
           FROM read, LATERAL (
               SELECT a.id, a.result_id, a.observable_id,
                      (SELECT r.observable_id FROM analysis.results r WHERE r.id = a.result_id)
                      AS result_observable
               FROM analysis.result_additions a
               WHERE a.root_id = $1 AND a.observable_id = read.id AND NOT a.ignored OFFSET 0) added
           ORDER BY added.id"#,
        root,
        &up_from,
        &one_up,
    )
    .fetch_all(tx.conn())
    .await?
    };
    // the observables above, from the additions the walk up followed
    let mut parents_known: BTreeSet<i64> = up_from.iter().copied().collect();
    let mut grown = true;
    while grown {
        grown = false;
        for row in &above {
            if parents_known.contains(&row.observable_id)
                && parents_known.insert(row.result_observable)
            {
                grown = true;
            }
        }
    }
    let ancestors = parents_known.clone();
    parents_known.extend(&one_up);
    if up_added {
        above_added.extend(&ancestors);
    }
    let parent_results: Vec<i64> = above.iter().map(|row| row.result_id).collect();
    for row in &above {
        if sibling_of.contains(&row.observable_id) {
            results_known.insert(row.result_observable);
            if siblings_added.contains(&row.observable_id) {
                on_added.insert(row.result_observable);
            }
        }
    }
    // the observables below those a `descendants` condition starts at. The walk returns the
    // observables it starts at too, which the part holds already, so the part holds
    // `index.len() + below.len() - down_from.len()` at most; the walk stops one past what keeps that
    // within `at_most`, so a walk over most of the root costs no more than a part may (Postgres stops
    // a recursive query at its outer LIMIT).
    if !down_from.is_empty() {
        let down_from: Vec<i64> = down_from.into_iter().collect();
        let limit = (at_most + 1 + down_from.len() as u64).saturating_sub(index.len() as u64);
        let below = sqlx::query_scalar!(
            r#"WITH RECURSIVE down (id) AS (
                   SELECT unnest($2::bigint[])
                   UNION
                   SELECT below.observable_id FROM down, LATERAL (
                       SELECT a.observable_id FROM analysis.result_additions a
                       WHERE NOT a.ignored AND a.result_id = ANY(ARRAY(
                           SELECT r.id FROM analysis.results r
                           WHERE r.root_id = $1 AND r.observable_id = down.id))
                       OFFSET 0) below)
               SELECT id AS "id!" FROM down LIMIT $3"#,
            root,
            &down_from,
            i64::try_from(limit).unwrap_or(i64::MAX),
        )
        .fetch_all(tx.conn())
        .await?;
        // a full walk is past `at_most`: the same count, `limit` rows, makes it one past
        if most_of_the_root(
            (index.len() + below.len()).saturating_sub(down_from.len()),
            "below",
        ) {
            return Ok(None);
        }
        results_known.extend(&below);
        on_added.extend(below);
    }

    // the results by id, and below what they added, are looked up by id alone: they are the root's,
    // and a condition on the root as well lets the planner scan the root's every row for them
    let results_known: Vec<i64> = results_known.into_iter().collect();
    let details_of = details_of(rules);
    let every = rules.details_of().contains("");
    let results = sqlx::query!(
        r#"SELECT id AS "id!", observable_id AS "observable_id!", module AS "module!",
                  CASE WHEN $4 OR module = ANY($5) THEN details END AS details
           FROM analysis.results WHERE root_id = $1 AND observable_id = ANY($2)
           UNION
           SELECT id, observable_id, module, CASE WHEN $4 OR module = ANY($5) THEN details END
           FROM analysis.results WHERE id = ANY($3)
           ORDER BY 1"#,
        root,
        &results_known,
        &parent_results,
        every,
        &details_of,
    )
    .fetch_all(tx.conn())
    .await?;
    let added_of: Vec<i64> = results
        .iter()
        .filter(|r| on_added.contains(&r.observable_id))
        .map(|r| r.id)
        .chain(
            above
                .iter()
                .filter(|row| above_added.contains(&row.observable_id))
                .map(|row| row.result_id),
        )
        .collect();
    let added = if added_of.is_empty() {
        Vec::new()
    } else {
        sqlx::query!(
            r#"SELECT id, result_id, observable_id FROM analysis.result_additions
               WHERE result_id = ANY($1) AND NOT ignored ORDER BY id"#,
            &added_of,
        )
        .fetch_all(tx.conn())
        .await?
    };

    // every observable a walk or a check reaches
    let more: Vec<i64> = parents_known
        .iter()
        .chain(&results_known)
        .copied()
        .chain(above.iter().map(|row| row.result_observable))
        .chain(results.iter().map(|r| r.observable_id))
        .chain(added.iter().map(|row| row.observable_id))
        .filter(|id| !index.contains_key(id))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if most_of_the_root(index.len() + more.len(), "around") {
        return Ok(None);
    }
    add_nodes(tx, root, &more, &mut tree, &mut index).await?;
    let node_of = |id: i64| {
        index
            .get(&id)
            .copied()
            .ok_or_else(|| DbError::Decode(format!("observable {id} isn't in root {root}")))
    };

    let mut result_index: HashMap<i64, usize> = HashMap::new();
    for row in results {
        let observable = node_of(row.observable_id)?;
        let at = tree.results.len();
        result_index.insert(row.id, at);
        if results_known.binary_search(&row.observable_id).is_ok() {
            tree.nodes[observable].results.push(at);
        }
        tree.results.push(rules::Analysis {
            id: row.id,
            observable,
            module: row.module,
            added: Vec::new(),
            details: row.details,
        });
    }
    // ace3's file_type result on each file whose results are read, after its others, as `load` adds
    // it; it adds nothing, and that is all of it
    let known_ids: Vec<ObservableId> = results_known.iter().map(|&id| ObservableId(id)).collect();
    part.added
        .extend(add_type_results(tx, root, rules, Some(&known_ids), &mut tree, &index).await?);
    for row in &above {
        let (Some(&result), Ok(node)) =
            (result_index.get(&row.result_id), node_of(row.observable_id))
        else {
            continue;
        };
        tree.nodes[node].parents.push((result, row.id));
    }
    for row in &added {
        let (Some(&result), Ok(node)) =
            (result_index.get(&row.result_id), node_of(row.observable_id))
        else {
            continue;
        };
        tree.results[result].added.push((node, row.id));
    }
    for id in &parents_known {
        part.parents.insert(node_of(*id)?);
    }
    for id in &results_known {
        part.results.insert(node_of(*id)?);
    }
    for id in &added_of {
        if let Some(&result) = result_index.get(id) {
            part.added.insert(result);
        }
    }
    tree.part = Some(part);
    tracing::debug!(
        %root,
        observables = tree.nodes.len(),
        results = tree.results.len(),
        "the pre rules read part of the tree"
    );
    Ok(Some(tree))
}

/// The modules whose details the rules read, the modifier's own among them, as `load` reads them.
fn details_of(rules: &Rules) -> Vec<String> {
    rules
        .details_of()
        .iter()
        .cloned()
        .chain([OBSERVABLE_MODIFIER.to_owned()])
        .collect()
}

/// Adds the root's observables `ids` to `tree`, with what `load` reads of each (`head_and_nodes`,
/// whose head is the one the caller has already).
async fn add_nodes(
    tx: &mut Tx<'_>,
    root: Uuid,
    ids: &[i64],
    tree: &mut Tree,
    index: &mut HashMap<i64, usize>,
) -> Result<(), DbError> {
    if ids.is_empty() {
        return Ok(());
    }
    let nodes = head_and_nodes(tx, root, ids)
        .await?
        .map(|(_, nodes)| nodes)
        .unwrap_or_default();
    push_nodes(tree, index, nodes);
    Ok(())
}

/// Adds `nodes` to `tree`, each indexed by its observable's id.
fn push_nodes(tree: &mut Tree, index: &mut HashMap<i64, usize>, nodes: Vec<Node>) {
    for node in nodes {
        index.insert(node.id, tree.nodes.len());
        tree.nodes.push(node);
    }
}

/// Writes what the matches did: each matched observable's result, its `signature_id` observables, its
/// detections and the changes to it.
async fn write(
    tx: &mut Tx<'_>,
    root: Uuid,
    rules: &Rules,
    tree: &Tree,
    matches: &[rules::Matched],
) -> Result<Effects, DbError> {
    let mut effects = Effects::default();
    let mut added = crate::tree::Added::default();
    let mut by_node: BTreeMap<usize, Vec<&rules::Matched>> = BTreeMap::new();
    for m in matches {
        let rule = &rules.rules()[m.rule];
        tracing::info!(%root, rule = %rule.name, observable = tree.nodes[m.node].id, phase = ?rule.phase, "an observable modifier rule matched");
        by_node.entry(m.node).or_default().push(m);
    }
    let mut refresh_coverage = false;
    for (node, matched) in by_node {
        effects.matched = true;
        let n = &tree.nodes[node];
        let observable = ObservableId(n.id);
        let summary = rules::summary(&n.matched);
        let stored = sqlx::query!(
            r#"INSERT INTO analysis.results
                   (root_id, observable_id, module, analysis_type, schema_version, details, summary)
               VALUES ($1, $2, $3, $4, 1, $5, $6)
               ON CONFLICT (root_id, observable_id, module) DO UPDATE
                   SET details = EXCLUDED.details, summary = EXCLUDED.summary
               RETURNING id AS "id: crate::tree::ResultId", (xmax = 0) AS "inserted!""#,
            root,
            observable as ObservableId,
            OBSERVABLE_MODIFIER,
            MODIFIER_ANALYSIS,
            json!({"matched_rules": n.matched}),
            summary,
        )
        .fetch_one(tx.conn())
        .await?;
        let result = stored.id;
        added.result(stored.inserted);
        let depth = crate::tree::depth(tx.conn(), root, observable)
            .await?
            .saturating_add(1);
        let mut tags = Vec::new();
        let mut directives = Vec::new();
        let mut exclude = Vec::new();
        let mut limit = Vec::new();
        let mut reset = Vec::new();
        let mut removed = Vec::new();
        let mut ignored = false;
        for m in matched {
            let rule = &rules.rules()[m.rule];
            let a = &rule.actions;
            tags.extend(a.add_tags.iter().cloned());
            directives.extend(a.add_directives.iter().cloned());
            if a.ignore && rule.phase == Phase::Pre {
                directives.push(ace_sdk::EXCLUDE_ALL.to_owned());
            }
            exclude.extend(a.exclude_analysis.iter().cloned());
            limit.extend(a.limit_analysis.iter().cloned());
            if let Some(Value::Array(modules)) = m.applied.get("reset_analysis") {
                reset.extend(modules.iter().filter_map(Value::as_str).map(str::to_owned));
            }
            removed.extend(m.removed_from.iter().copied());
            ignored |= m.ignored;
            for description in &a.add_detection_points {
                effects.detected = true;
                sqlx::query!(
                    "INSERT INTO analysis.detections
                         (root_id, observable_id, result_id, description, signature_uuid,
                          signature_version, signature_family)
                     VALUES ($1, $2, $3, $4, $5, $6, $7)",
                    root,
                    observable as ObservableId,
                    result as crate::tree::ResultId,
                    description,
                    rule.uuid,
                    rules::SIGNATURE_VERSION,
                    rules::SIGNATURE_FAMILY,
                )
                .execute(tx.conn())
                .await?;
            }
            // ace3 adds one per uuid not added before; the observable is unique by value anyway
            let signature = added.observable(
                crate::tree::upsert_observable_at(
                    tx,
                    root,
                    &ace_results::NewObservable::new(
                        ObservableKind::SignatureId,
                        rule.uuid.clone(),
                    ),
                    depth,
                )
                .await?,
            );
            crate::tree::add_result_addition(tx, root, result, signature.id, None).await?;
            effects.touched.push(signature.id);
        }
        sqlx::query!(
            "UPDATE analysis.observables
             SET tags = analysis.merged(tags, $3), directives = analysis.merged(directives, $4),
                 exclude_modules = analysis.merged(exclude_modules, $5),
                 limit_modules = analysis.merged(limit_modules, $6),
                 display_type = $7, display_value = $8, ignored = ignored OR $9
             WHERE root_id = $1 AND id = $2",
            root,
            observable as ObservableId,
            &tags,
            &directives,
            &exclude,
            &limit,
            n.display_type,
            n.display_value,
            ignored,
        )
        .execute(tx.conn())
        .await?;
        if n.kind == ObservableKind::EmailDelivery
            && crate::remediation_coverage::has_delivery_tag(&tags)
        {
            refresh_coverage = true;
        }
        // the rules' directives are the hook's, as a module's result's are (PLAN.md decision 44)
        crate::tree::record_directive_sources(
            tx,
            root,
            observable,
            &directives,
            crate::tree::DirectivesFrom::module(OBSERVABLE_MODIFIER),
        )
        .await?;
        if !removed.is_empty() {
            sqlx::query!(
                "UPDATE analysis.result_additions SET ignored = true WHERE root_id = $1 AND id = ANY($2)",
                root,
                &removed,
            )
            .execute(tx.conn())
            .await?;
        }
        if !reset.is_empty() {
            effects
                .requeued
                .extend(queue::requeue_without_result(tx, root, observable, &reset).await?);
        }
        effects.touched.push(observable);
    }
    // once for every match, before the next round's pre rules read the counts
    added.count(tx, root).await?;
    if refresh_coverage {
        crate::remediation_coverage::refresh_roots_in(tx, &[root]).await?;
    }
    Ok(effects)
}

/// `configuration_defined_tagging`: a detection on the root for each tag configured as alertable that
/// anything in the root has, the root's own tags, its observables' and its results', once per tag.
async fn tag_detections(
    tx: &mut Tx<'_>,
    root: Uuid,
    alertable: &BTreeSet<String>,
) -> Result<bool, DbError> {
    if alertable.is_empty() {
        return Ok(false);
    }
    let alertable: Vec<String> = alertable.iter().cloned().collect();
    let added = sqlx::query_scalar!(
        r#"WITH present AS (
               SELECT t FROM analysis.observables o, unnest(o.tags) t WHERE o.root_id = $1
               UNION SELECT t FROM analysis.results r, unnest(r.tags) t WHERE r.root_id = $1
               UNION SELECT jsonb_array_elements_text(origin -> 'tags') FROM analysis.roots
                     WHERE id = $1 AND jsonb_typeof(origin -> 'tags') = 'array'
               UNION SELECT t FROM analysis.roots x, unnest(x.tags) t WHERE x.id = $1),
           wanted AS (
               SELECT DISTINCT 'tag ' || p.t || ' is configured to be alertable' AS description
               FROM present p WHERE p.t = ANY($2))
           INSERT INTO analysis.detections (root_id, observable_id, description, signature_uuid)
           SELECT $1, NULL, w.description, $3 FROM wanted w
           WHERE NOT EXISTS (SELECT 1 FROM analysis.detections d
                             WHERE d.root_id = $1 AND d.observable_id IS NULL
                               AND d.description = w.description)
           ORDER BY w.description
           RETURNING id"#,
        root,
        &alertable,
        ALERTABLE_TAG_SIGNATURE,
    )
    .fetch_all(tx.conn())
    .await?;
    Ok(!added.is_empty())
}

#[derive(Debug, thiserror::Error)]
pub enum HookError {
    #[error(transparent)]
    Orchestrator(#[from] OrchestratorError),
    #[error(transparent)]
    Queue(#[from] QueueError),
    #[error(transparent)]
    Db(#[from] DbError),
    #[error(transparent)]
    Rules(#[from] rules::Halt),
}

impl From<sqlx::Error> for HookError {
    fn from(error: sqlx::Error) -> Self {
        HookError::Db(DbError::Sqlx(error))
    }
}

impl Retryable for HookError {
    fn is_retryable(&self) -> bool {
        match self {
            HookError::Orchestrator(e) => e.is_retryable(),
            HookError::Queue(e) => e.is_retryable(),
            HookError::Db(e) => e.is_retryable(),
            HookError::Rules(_) => false,
        }
    }
}

/// What a hooks run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ran {
    pub effects: Effects,
    /// Tasks the run queued: eligibility over what it touched, or the correlation mode's.
    pub queued: Vec<TaskId>,
    /// The mode the root changed to, when a detection made it an alert.
    pub mode_changed_to: Option<String>,
    /// What the SVS hook made of the root, when it judged it.
    pub svs: Option<crate::svs::attribution::Judged>,
}

impl Orchestrator {
    /// Runs a claimed hooks task and ends it, in one transaction (the module docs).
    pub async fn run_hooks(&self, worker: &Worker, task: &Task) -> Result<Ran, HookError> {
        worker
            .db()
            .transaction(Isolation::ReadCommitted, |tx| {
                Box::pin(async move { self.run_hooks_in(tx, worker, task).await })
            })
            .await
    }

    async fn run_hooks_in(
        &self,
        tx: &mut Tx<'_>,
        worker: &Worker,
        task: &Task,
    ) -> Result<Ran, HookError> {
        let mut locked = queue::lock_task_end(tx, task.root, task.id).await?;
        worker
            .finish_in(&mut locked, task.id, TaskState::Done, None)
            .await?;
        let root = locked.root();
        let state = sqlx::query!(
            "UPDATE analysis.roots SET hooks_due = false, svs_gate_extra_seconds = NULL WHERE id = $1
             RETURNING analysis_mode, cancelled_at IS NOT NULL AS \"cancelled!\"",
            root,
        )
        .fetch_one(locked.tx().conn())
        .await?;
        locked.clear_hooks_marked();
        let mut ran = Ran::default();
        if state.cancelled {
            queue::check_completion(&mut locked).await?;
            return Ok(ran);
        }
        let mode = state.analysis_mode;
        if let Some(rules) = self.hooks().modifier_in(self.modes(), &mode) {
            let rules: &Rules = &rules;
            let mut tree = load(locked.tx(), root, rules).await?;
            let mut budget = Budget::new(rules::STEP_BUDGET);
            let mut matches = Vec::new();
            for node in 0..tree.nodes.len() {
                if skipped(self.exclusions(), &tree.nodes[node]) {
                    continue;
                }
                matches.extend(rules.evaluate(&mut tree, node, Phase::Post, &mut budget)?);
            }
            ran.effects = write(locked.tx(), root, rules, &tree, &matches).await?;
        }
        if ran.effects.matched {
            // what the rules did may make more work, or other rules match: the hooks run again
            sqlx::query!(
                "UPDATE analysis.roots SET hooks_due = true WHERE id = $1",
                root
            )
            .execute(locked.tx().conn())
            .await?;
            locked.set_hooks_due();
        } else {
            if let Some(alertable) = self.hooks().tagging_in(self.modes(), &mode) {
                ran.effects.detected |= tag_detections(locked.tx(), root, alertable).await?;
            }
            // last, so its one judgment sees every detection the pass made
            if let Some(config) = self.hooks().svs_in(self.modes(), &mode) {
                ran.svs = crate::svs::attribution::judge(
                    locked.tx().conn(),
                    root,
                    config,
                    chrono::Utc::now(),
                )
                .await?;
                ran.effects.detected |= ran.svs.as_ref().is_some_and(|judged| judged.detected);
            }
        }
        let touched = ran.effects.touched.clone();
        let (queued, changed) = self
            .after_hooks(&mut locked, &mode, &touched, ran.effects.detected)
            .await?;
        ran.queued = queued;
        ran.mode_changed_to = changed;
        queue::check_completion(&mut locked).await?;
        Ok(ran)
    }
}

/// The core's hooks worker: claims hooks tasks as `worker`, waking on the queue's notifications with
/// `fallback` as the longest wait, and runs each, until `stop` fires. A run that fails fails its task
/// with why.
pub async fn run_worker(
    orchestrator: Orchestrator,
    worker: Worker,
    fallback: Duration,
    stop: CancellationToken,
) {
    let mut wakeups = None;
    loop {
        if wakeups.is_none() {
            match tokio::time::timeout(fallback, Wakeups::listen(worker.db())).await {
                Ok(Ok(listening)) => wakeups = Some(listening),
                Ok(Err(e)) => tracing::warn!("the hooks worker can't listen for tasks: {e}"),
                Err(_) => tracing::warn!("the hooks worker's listener didn't connect in time"),
            }
        }
        let next = match wakeups.as_mut() {
            Some(wakeups) => tokio::select! {
                () = stop.cancelled() => return,
                next = worker.next_task(wakeups, fallback) => next.map(|(task, _)| Some(task)),
            },
            None => tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep(fallback) => worker.claim().await,
            },
        };
        let task = match next {
            Ok(Some(task)) => task,
            Ok(None) => continue,
            Err(e) => {
                tracing::error!("the hooks worker couldn't claim a task: {e}");
                tokio::time::sleep(fallback).await;
                continue;
            }
        };
        if let Err(e) = orchestrator.run_hooks(&worker, &task).await {
            tracing::error!(task = %task.id, root = %task.root, "the hooks failed: {e}");
            if let Err(e) = worker.fail(task.id, &e.to_string()).await {
                tracing::error!(task = %task.id, "failing the hooks task failed: {e}");
            }
        }
    }
}

/// The hooks worker: one per core process, named for the host and process.
pub fn hooks_worker(db: Db) -> Worker {
    let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "core".to_owned());
    Worker::new(
        db,
        format!("core/{host}/{}/hooks", std::process::id()),
        vec![HOOKS_MODULE.to_owned()],
        Duration::from_secs(60),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> Rules {
        let parsed = ace_sdk::hooks::rules_of_file(
            "rules:\n  - {name: walks down, uuid: w1, phase: pre, conditions: {tree_conditions: [{scope: descendants, observable_match: {type: url}}]}}\n",
        )
        .expect("rules")
        .iter()
        .map(ace_sdk::hooks::parse_rule)
        .collect::<Vec<_>>();
        let (rules, refused) = Rules::compile("test", &parsed);
        assert!(refused.is_empty(), "{refused:?}");
        rules
    }

    /// A part that lacked a link `Rules::reach` should have planned is a bug, logged at WARN with
    /// the root, why and the rule; a budget spent is expected, at DEBUG.
    #[test]
    fn a_part_missing_a_link_is_a_warning_and_a_spent_budget_isnt() {
        let rules = rules();
        let root = Uuid::new_v4();
        let logs = ace_testkit::LogCapture::this_thread();
        log_evaluated_again(
            root,
            &rules,
            rules::Halt::Unloaded {
                past: rules::Past::Link,
                rule: Some(0),
            },
        );
        let text = logs.text();
        let line = text
            .lines()
            .find(|l| l.contains(r#"reason="unloaded link""#))
            .unwrap_or_else(|| panic!("{text}"));
        assert!(
            line.contains("WARN")
                && line.contains(&format!("root={root}"))
                && line.contains(r#"rule="walks down""#),
            "{line}"
        );
        logs.clear();
        log_evaluated_again(root, &rules, rules::Halt::OverBudget(rules::OverBudget));
        let text = logs.text();
        let line = text
            .lines()
            .find(|l| l.contains(r#"reason="over budget""#))
            .unwrap_or_else(|| panic!("{text}"));
        assert!(
            line.contains("DEBUG") && line.contains(&format!("root={root}")),
            "{line}"
        );
    }
}
