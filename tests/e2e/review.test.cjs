const {test} = require("node:test");
const assert = require("node:assert/strict");
const {Review} = require("../../crates/ace-gui/static/review.js");

test("only focused reading before the idle cutoff counts", () => {
    let now = 0;
    const records = [];
    const review = new Review(() => now, event => records.push(event));
    now = 80;
    review.show("a", "preview", 0);
    now += 70000;
    review.focus(false);
    now += 300;
    review.interact();
    now += 600;
    review.focus(true);
    now += 100;
    review.interact();
    now += 1200;
    review.submit();
    assert.deepEqual(records.map(r => r.timing), [
        {seq: 1, phase: "start", first_ms: 80, active_ms: 0, wait_ms: 0, hidden_ms: 0, idle_ms: 0},
        {seq: 2, phase: "submit", first_ms: null, active_ms: 61200, wait_ms: 0, hidden_ms: 900, idle_ms: 10100},
    ]);
});

test("refresh, cancellation and a second alert during a request", () => {
    let now = 100;
    const records = [];
    const review = new Review(() => now, event => records.push(event));
    review.show("a", "preview", 0);
    now += 200;
    review.show("a", "preview", 0);
    assert.equal(records.length, 1);
    review.record("cancellation");
    now += 400;
    review.wait();
    now += 500;
    review.interact();
    now += 100;
    review.record("review", "error");
    review.show("b", "preview", now);
    const [start, cancel, error, abandoned, next] = records;
    assert.equal(cancel.kind, "cancellation");
    assert.equal(cancel.timing.active_ms, 200);
    assert.equal(error.timing.wait_ms, 600);
    assert.equal(error.timing.active_ms, 400);
    assert.equal(abandoned.timing.phase, "abandon");
    assert.equal(abandoned.review_id, start.review_id);
    assert.notEqual(next.review_id, start.review_id);
});

test("preview and the next workspace share a review, never the clock of a second tab", () => {
    const records = [];
    let now = 20;
    const tab = () => new Review(() => now, event => records.push(event));
    const first = tab();
    first.show("a", "preview", 0);
    now += 100;
    first.focus(false);
    const second = tab();
    second.show("a", "investigation", now);
    now += 500;
    first.focus(true);
    second.focus(false);
    first.interact();
    now += 100;
    first.wait();
    now += 20;
    const transfer = first.leave();
    assert.equal(records.at(-1).timing.hidden_ms, 500);
    assert.equal(records.at(-1).timing.active_ms, 200);
    assert.equal(records.at(-1).timing.wait_ms, 20);
    now += 60;
    const trial = tab();
    trial.show("a", "investigation", 0, transfer, true);
    now += 300;
    trial.submit();
    assert.deepEqual(records.map(r => r.timing.phase), ["start", "start", "checkpoint", "switch", "submit"]);
    assert.equal(records[3].timing.wait_ms, 60);
    assert.equal(records[3].timing.first_ms, null);
    assert.equal(records[4].timing.seq, 4);
    assert.equal(records[4].timing.active_ms, 300);
    assert.equal(records[4].review_id, records[0].review_id);
    assert.notEqual(records[4].review_id, records[1].review_id);
});

test("a hidden page cannot start a review or take over the visible tab's time", () => {
    const records = [];
    const review = new Review(() => 100, event => records.push(event));
    review.focus(false);
    review.show("other", "investigation", 0);
    assert.equal(records.length, 0);
    review.focus(true);
    review.show("other", "investigation", 0);
    assert.equal(records.length, 1);
});

test("a failed submit can resume the same alert without giving a different alert that ID", () => {
    let now = 0;
    const records = [];
    const page = () => new Review(() => now, event => records.push(event));
    const first = page();
    first.show("a", "investigation", 0);
    now += 40;
    const submitted = first.submit();
    now += 90;
    page().show("a", "investigation", null, submitted);
    page().show("b", "investigation", null, submitted);
    assert.equal(records[2].review_id, records[0].review_id);
    assert.equal(records[2].timing.wait_ms, 90);
    assert.equal(records[2].timing.seq, 3);
    assert.notEqual(records[3].review_id, records[0].review_id);
});

const alertPath = "/alerts/aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa";
const script = require("node:fs").readFileSync(require.resolve("../../crates/ace-gui/static/review.js"), "utf8");

function postForm(action) {
    return Object.assign(new EventTarget(), {method: "post", getAttribute: name => name === "action" ? action : null});
}

// Run the browser listeners against a fixed clock, including the gap between documents.
function tab(overrides = {}) {
    const events = [];
    const storage = new Map();
    let now = 0;
    function load(pathname = alertPath, focused = true, inline = false, workspace = "classic") {
        const window = new EventTarget();
        const form = postForm("/alerts/disposition/review");
        const preview = new EventTarget();
        const cursor = {elements: {alert: {disabled: false}}};
        if (inline) preview.tagName = "SECTION";
        const dialog = Object.assign(new EventTarget(), {querySelector: () => new EventTarget()});
        const document = Object.assign(new EventTarget(), {
            body: {dataset: {workspace}},
            visibilityState: focused ? "visible" : "hidden",
            hasFocus: () => document.visibilityState === "visible",
            querySelector: () => null,
            getElementById: id => ({"disposition-review": form, "alert-preview": preview,
                "disposition-dialog": dialog, cursor})[id],
        });
        const start = now;
        require("node:vm").runInNewContext(script, {
            window, document, crypto, AbortSignal, URL, setTimeout, clearTimeout,
            location: new URL(pathname, "https://example.org"),
            performance: {timeOrigin: start, now: () => now - start},
            sessionStorage: {
                getItem: key => storage.get(key) ?? null,
                setItem: (key, value) => storage.set(key, value),
                removeItem: key => storage.delete(key),
            },
            requestAnimationFrame: frame => focused && frame(),
            fetch: async (_, options) => {
                const batch = JSON.parse(options.body);
                events.push(...batch.events.map(e => ({id: batch.review_id, ...e.timing})));
                return {ok: true};
            },
            ...overrides,
        });
        return {
            document, preview, form, dialog, cursor,
            submit(target = form) {
                window.dispatchEvent(Object.defineProperty(new Event("submit"), "target", {value: target}));
            },
            leave: () => window.dispatchEvent(new Event("pagehide")),
        };
    }
    return {events, load, advance: ms => now += ms};
}

test("a bulk decision pauses the preview and resumes only a valid alert", () => {
    for (const changed of [false, true]) {
        const {load, events, advance} = tab();
        const {preview, cursor, form, dialog, submit, leave} = load("/", true, true);
        preview.dataset = {alert: "reading"};
        preview.dispatchEvent(new CustomEvent("ace-preview", {detail: "request"}));
        advance(30);
        preview.dispatchEvent(new CustomEvent("ace-preview", {detail: "ready"}));
        advance(40);
        form.querySelectorAll = () => [{value: "a"}, {value: changed ? "reading" : "b"}];
        form.dispatchEvent(new Event("ace-review"));
        advance(500);
        dialog.dispatchEvent(new Event("cancel"));
        advance(60);
        form.dispatchEvent(new Event("ace-review"));
        advance(600);
        submit();
        dialog.inert = true;
        dialog.dispatchEvent(new Event("cancel"));
        advance(13000);
        cursor.elements.alert.disabled = changed;
        form.dispatchEvent(new CustomEvent("ace-submitted", {detail: false}));
        dialog.inert = false;
        advance(200);
        leave();
        const reading = events.filter(e => e.id === events[0].id);
        assert.equal(reading.at(-1).phase, changed ? "abandon" : "checkpoint");
        assert.equal(reading.reduce((sum, e) => sum + e.active_ms, 0), changed ? 100 : 300);
        assert.equal(events.find(e => e.phase === "submit").active_ms, 600);
    }
});

test("saving a comment keeps the reading on both sides of the redirect through submission", () => {
    const {load, events, advance} = tab();
    const before = load();
    advance(2000);
    before.submit(postForm(alertPath + "/comments"));
    advance(20);
    before.leave();
    const after = load();
    advance(100);
    after.submit();
    assert.equal(events.at(-1).phase, "submit");
    assert.equal(events.at(-1).id, events[0].id);
    assert.equal(events.reduce((sum, event) => sum + event.active_ms, 0), 2100);
    assert.equal(events.reduce((sum, event) => sum + event.wait_ms, 0), 20);
});

test("a comment redirect to another alert starts a new review", () => {
    const {load, events} = tab();
    const before = load();
    before.submit(postForm(alertPath + "/comments"));
    before.leave();
    const after = load(alertPath.replace("aaaa", "bbbb"));
    after.submit();
    assert.notEqual(events.at(-1).id, events[0].id);
});

test("a hidden destination counts only the focused part of a handoff as waiting", () => {
    const {load, advance, events} = tab();
    const before = load();
    before.document.dispatchEvent(new CustomEvent("ace-switch", {detail: "classic"}));
    before.leave();
    advance(20);
    const after = load(alertPath, false);
    advance(240000);
    after.document.visibilityState = "visible";
    after.document.dispatchEvent(new Event("visibilitychange"));
    after.submit();
    assert.equal(events.at(-1).id, events[0].id);
    assert.equal(events.reduce((sum, event) => sum + event.wait_ms, 0), 20);
    assert.equal(events.reduce((sum, event) => sum + event.hidden_ms, 0), 240000);
});

test("Triage charges the failed return and its retry once to the investigation", () => {
    const {load, advance, events} = tab();
    const before = load(alertPath, true, false, "triage");
    const queue = Object.assign(new URL("https://example.org/"), {
        hasAttribute: () => false,
        matches: selector => selector === "#bench-tabs > a",
        closest: selector => selector === "a[href]" ? queue : null,
    });
    before.dialog.contains = () => false;
    const click = Object.assign(new Event("click"), {button: 0});
    before.document.dispatchEvent(Object.defineProperty(click, "target", {value: queue}));
    before.leave();
    advance(20);
    const {preview, document, leave} = load("/", true, true, "triage");
    preview.dataset = {alert: alertPath.slice("/alerts/".length)};
    const report = detail => preview.dispatchEvent(new CustomEvent("ace-preview", {detail}));
    report("request");
    advance(30);
    document.visibilityState = "hidden";
    document.dispatchEvent(new Event("visibilitychange"));
    advance(70);
    report("error");
    document.visibilityState = "visible";
    document.dispatchEvent(new Event("visibilitychange"));
    advance(10);
    report("request");
    advance(15);
    report("ready");
    leave();
    const [departure, failure, retry] = events.slice(-4);
    assert.equal(failure.phase, "error");
    assert.equal(failure.id, departure.id);
    assert.equal(failure.seq, departure.seq + 1);
    assert.equal(failure.wait_ms, 50);
    assert.equal(failure.hidden_ms, 70);
    assert.equal(retry.phase, "checkpoint");
    assert.equal(retry.id, failure.id);
    assert.equal(retry.seq, failure.seq + 1);
    assert.equal(retry.wait_ms, 25);
    assert.equal(retry.hidden_ms, 0);
});

test("a failed first preview separates background time from waiting", () => {
    const {load, advance, events} = tab();
    const {preview, document, leave} = load("/");
    preview.dataset = {alert: "selected"};
    preview.dispatchEvent(new CustomEvent("ace-preview", {detail: "request"}));
    advance(30);
    document.visibilityState = "hidden";
    document.dispatchEvent(new Event("visibilitychange"));
    advance(7970);
    preview.dispatchEvent(new CustomEvent("ace-preview", {detail: "error"}));
    leave();
    assert.equal(events.length, 1);
    assert.equal(events[0].wait_ms, 30);
    assert.equal(events[0].hidden_ms, 7970);
    assert.equal(events[0].first_ms, null);
});

test("retry after a failed first preview starts its own review", () => {
    const {load, events} = tab();
    const {preview, leave} = load("/", true, true, "triage");
    preview.dataset = {alert: "selected"};
    for (const detail of ["request", "error", "request", "ready"]) {
        preview.dispatchEvent(new CustomEvent("ace-preview", {detail}));
    }
    leave();
    const [failure, retry] = events;
    assert.equal(failure.phase, "error");
    assert.notEqual(retry.id, failure.id);
    assert.equal(retry.phase, "start");
    assert.equal(retry.seq, 1);
});

test("a lost batch reports its size and cause without the request or exception message", async () => {
    for (const name of ["TimeoutError", "TypeError"]) {
        const warnings = [];
        const {load} = tab({
            console: {warn: (...args) => warnings.push(args)},
            fetch: async () => { throw new DOMException("private", name); },
        });
        load().leave();
        await new Promise(resolve => setImmediate(resolve));
        assert.deepEqual(warnings, [["Workspace measurements lost", name, 3]]);
    }
});
