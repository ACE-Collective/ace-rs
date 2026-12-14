"""Review synthetic recurring activity in the pinned Chromium browser."""
import json
import sys

import workspace_visual as visual
from browser_fixture import open_fixture, shots

page = open_fixture(9419)
read, wait = page.evaluate, page.wait


def key(name):
    page.call("Input.dispatchKeyEvent", type="keyDown", key=name)
    page.call("Input.dispatchKeyEvent", type="keyUp", key=name)


def click(selector):
    read(f"document.querySelector('{selector}').click()")


def view(name):
    click(f'#activity-view button[value="{name}"]')
    assert read('document.querySelector("#activity-view [aria-pressed=true]").value') == name
    return read('[...document.querySelectorAll("[data-preview]")].filter(a => a.offsetHeight).map(a => a.dataset.preview)')


def ready(i):
    wait(f"preview {i}", f'''document.querySelector("#preview-content h2 a")?.pathname === "/alerts/{ids[i]}" &&
             !document.querySelector("#cursor fieldset").disabled''')
    assert read("document.activeElement.dataset.preview") == ids[i]
    return read('document.querySelector("#preview-content").innerText')


page.open("/?workspace=recognition&sort=alert_date&dir=desc")
assert not read('Object.keys(sessionStorage).some(key => key.startsWith("ace-workbench:"))')
ids = view("")
if sys.argv[3] in {"changed", "access", "expired"}:
    key("j")
    assert "Pinned explanation" in ready(0)
    read("""document.addEventListener("datastar-fetch", ({detail}) => {
        if (detail.el.id === "alert-page" && detail.type === "error") window.queueError = detail.argsRaw.status;
    })""")
    key("f")
    read('document.querySelector("#review-comment").value = "Keep this draft"')
    if sys.argv[3] == "expired":
        logout = page.call("Runtime.evaluate", awaitPromise=True,
                           expression='fetch("/logout", {method:"POST"}).then(response => response.ok)')
        assert logout["result"].get("value") is True, logout
    wait("queue warning", '''(() => {
        if (window.queueError || document.querySelector("#bench-warning").textContent) return true;
        document.querySelector("#alert-page").dispatchEvent(new Event("ace-refresh"));
    })()''')
    if sys.argv[3] == "access":
        assert read("window.queueError") == "403"
    elif sys.argv[3] == "expired":
        assert read("window.queueError") == "401"
    assert read('document.querySelector(".explanation") === null')
    assert read('document.querySelector("#bench-warning").textContent')
    assert read('document.querySelector("#disposition-review .pin-options") === null')
    assert read('document.querySelector("#disposition-review [name=confirm]").disabled')
    click("#disposition-review a")
    wait("retained draft", 'document.querySelector("#cursor textarea").value === "Keep this draft"')
    sys.exit()

assert len(ids) == 4
if sys.argv[3] == "visibility":
    page.call("Network.enable")
    key("j")
    ready(0)
    heading = 'Array.from(document.querySelectorAll("#preview-content h3")).find(h=>h.textContent==="Recurring activity")'
    assert read(heading + '.getBoundingClientRect().top > document.querySelector("#preview-content").getBoundingClientRect().bottom')

    def exposures():
        # Drain the browser events before checking the requests it sent.
        page.call("Runtime.evaluate", expression="0")
        return [event.get("history") for message in page.events
                if message["method"] == "Network.requestWillBeSent"
                and "/workspace/metrics" in message["params"]["request"]["url"]
                for event in json.loads(message["params"]["request"]["postData"])["events"]
                if event["kind"] == "exposure"]

    shots["wait_for"]("initial preview exposure", exposures, within=10)
    assert not any(exposures()), exposures()
    read(heading + '.scrollIntoView()')
    shots["wait_for"]("visible comparison", lambda: "complete" in exposures(), within=10)
    page.open(f"/alerts/{ids[0]}?workspace=recognition")
    visual.classic(page)
    page.open("/admin?workspace=recognition")
    visual.classic(page)
    sys.exit()

if sys.argv[3] == "unavailable":
    assert view("missing") == ids
    key("j")
    text = ready(0)
    assert "History unavailable" in text and "No prior activity" not in text
    key("j")
    ready(1)
    sys.exit()

visual.viewport(page)
# Pin the first decision and open the next occurrence independently.
key("k")
ready(3)
key("f")
assert read('document.querySelector("#disposition-review [name=pin]").checked') is False
visual.capture(page, "pin-choice")
click("#disposition-review [name=pin]")
assert read('document.querySelector("#review-comment").required')
read('''{const duration = document.querySelector(".pin-options select");
        duration.value = "30"; duration.dispatchEvent(new Event("change", {bubbles: true}));}''')
read('document.querySelector("#review-comment").value = "Approved daily backup"')
click("#disposition-review button[name=confirm]")
wait("first decision", '!!document.querySelector("#bench-status .done")')
page.open("/?workspace=recognition&sort=alert_date&dir=desc")
assert view("changes") == ids[:2]
assert read('document.querySelector("#activity-count").textContent') == "2 shown on this page"
key("j")
outside = ready(0)
scores = read('''[...document.querySelectorAll("#preview-content .prior-score")].map(group =>
    [group.querySelector("strong").innerText, group.querySelector("h4").innerText])''')
assert ["2", "3 different · 1 FP · 1 TP · 1 open"] in scores, scores
for text in ["Outside window", "In window", "Failed check", "Analysis incomplete", "Mixed prior decisions"]:
    assert text in outside, outside
assert outside.index("Failed check") < outside.index("Recurring activity")
key("j")
changed = ready(1)
assert read('document.querySelector(".activity tbody tr:first-child").classList.contains("activity-change")')
assert read('getComputedStyle(document.querySelector(".activity-change")).color !== getComputedStyle(document.querySelector(".activity-warning")).color')
assert read('document.querySelector("#activity-view button[value=changes] b").textContent') == "2"
visual.capture(page, "change")
visual.narrow(page, "recognition")
assert "destination (changed)" in changed and "new.example.org" in changed
key("k")
ready(0)
assert view("warnings") == ids[:1]
assert view("missing") == ids[3:]
key("j")
assert "No prior activity in 30 days" in ready(3)
assert view("matches") == ids[2:3]
key("j")
assert "Approved daily backup" in ready(2)
assert read('document.querySelector(".explanation blockquote").textContent') == "Approved daily backup"
assert read('document.querySelector(".activity table a").pathname') == "/alerts/" + ids[3]
assert read('document.querySelector("#investigate").pathname') == "/alerts/" + ids[2]
assert view("") == ids
visual.palette(page, "recognition")
assert read('''(() => {
    const pin = getComputedStyle(document.querySelector(".explanation"));
    const history = getComputedStyle(document.querySelector("[data-history]"));
    return pin.backgroundColor !== history.backgroundColor &&
        pin.borderInlineStartColor === getComputedStyle(document.querySelector(".history-heading h3")).color;
})()''')
visual.capture(page, "match")
position = 'document.querySelector("#cursor").getBoundingClientRect().top'
top = read(position)
key("f")
assert read("document.activeElement.id") == "review-comment"
assert read('document.querySelector("#disposition-review").getAttribute("action")') == "/alerts/disposition/recognition"
assert read('document.querySelector("#disposition-review [name=pin]")?.checked') is False
read('document.querySelector("#review-comment").value = "Checked the exception"')
wait("late detection", '''(() => {
    if (document.querySelector("#preview-content").textContent.includes("Destination on block list")) return true;
    document.querySelector("#alert-page").dispatchEvent(new Event("ace-refresh"));
})()''')
assert read('document.querySelector("#disposition-review [name=confirm]").disabled')
assert read('document.querySelector(".explanation") === null')
assert read("document.activeElement.id") == "review-comment"
assert read(position) == top
visual.capture(page, "stale")
click("#disposition-review a")
wait("saved draft", 'document.querySelector("#cursor textarea").value === "Checked the exception"')
assert read('document.querySelector("[data-preview][aria-current]").dataset.preview') == ids[2]
assert read('document.querySelector("#preview-content .activity-warning a").hash.startsWith("#d")')
assert read('document.querySelector("#preview-content").innerText.indexOf("Destination on block list") < document.querySelector("#preview-content").innerText.indexOf("Approved daily backup")')
assert read('document.querySelector("#activity-view button[value=warnings] b").textContent') == "2"
assert read('getComputedStyle(document.querySelector("#preview-content .activity-warning"), "::before").content.includes("⚠")')
read("window.confirm = message => { window.warning = message; return false; }")
click("#activity-view button[value=missing]")
assert read("window.warning")
assert read('document.querySelector("#activity-view [aria-pressed=true]").value') == ""
assert read('document.querySelector("[data-preview][aria-current]").dataset.preview') == ids[2]
assert read('document.querySelector("#preview-content h2 a").pathname') == "/alerts/" + ids[2]
assert read('document.querySelector("#cursor textarea").value') == "Checked the exception"
visual.capture(page, "conflict")
key("f")
visual.capture(page, "confirm")
assert read('document.querySelector("#review-comment").value') == "Checked the exception"
assert read('document.querySelector("#disposition-review [name=pin]") === null')
click("#disposition-review button[name=confirm]")
ready(3)

click(".explanation button")
wait("revoked pin", '!document.querySelector(".explanation") && document.querySelector("#preview-content").innerText.includes("Approved daily backup")')
