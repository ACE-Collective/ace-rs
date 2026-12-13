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
