"""Review synthetic recurring activity in the pinned Chromium browser."""
import json
import runpy
import sys
from pathlib import Path

shots = runpy.run_path(str(Path(__file__).resolve().parents[3] / "tools/help-screenshots/run"))
page = shots["open_browser"](gui=sys.argv[1], port=9419, password=sys.argv[2])
read, wait = page.evaluate, page.wait


def key(name):
    page.call("Input.dispatchKeyEvent", type="keyDown", key=name)
    page.call("Input.dispatchKeyEvent", type="keyUp", key=name)


def click(selector):
    read(f"document.querySelector('{selector}').click()")


def view(name):
    read(f'''{{const view = document.querySelector("#activity-view");
          view.value = "{name}"; view.dispatchEvent(new Event("change"));}}''')
    return read('[...document.querySelectorAll("[data-preview]")].filter(a => a.offsetHeight).map(a => a.dataset.preview)')


def ready(i):
    wait(f"preview {i}", f'''document.querySelector("#preview-content h2 a")?.pathname === "/alerts/{ids[i]}" &&
             !document.querySelector("#cursor fieldset").disabled''')
    assert read("document.activeElement.dataset.preview") == ids[i]
    return read('document.querySelector("#preview-content").innerText')


page.open("/?workspace=recognition&sort=alert_date&dir=desc")
assert not read('Object.keys(sessionStorage).some(key => key.startsWith("ace-workbench:"))')
ids = view("")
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
    sys.exit()

if sys.argv[3] == "unavailable":
    assert view("missing") == ids
    key("j")
    text = ready(0)
    assert "History unavailable" in text and "No prior activity" not in text
    key("j")
    ready(1)
    sys.exit()

assert view("changes") == ids[:2]
assert read('document.querySelector("#activity-count").textContent') == "2 shown on this page"
key("j")
outside = ready(0)
for text in ["Outside window", "In window", "Failed check", "Analysis incomplete", "Mixed prior decisions"]:
    assert text in outside, outside
assert outside.index("Failed check") < outside.index("Recurring activity")
key("j")
changed = ready(1)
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
assert read('document.querySelector(".activity table a").pathname') == "/alerts/" + ids[3]
assert read('document.querySelector("#investigate").pathname') == "/alerts/" + ids[2]
assert view("") == ids
position = 'document.querySelector("#cursor").getBoundingClientRect().top'
top = read(position)
key("f")
assert read("document.activeElement.id") == "review-comment"
assert read('document.querySelector("#disposition-review").getAttribute("action")') == "/alerts/disposition/recognition"
read('document.querySelector("#review-comment").value = "Checked the exception"')
wait("late detection", '''(() => {
    if (document.querySelector("#preview-content").textContent.includes("Destination on block list")) return true;
    document.querySelector("#alert-page").dispatchEvent(new Event("ace-refresh"));
})()''')
assert read('document.querySelector("#disposition-review [name=confirm]").disabled')
assert read("document.activeElement.id") == "review-comment"
assert read(position) == top
click("#disposition-review a")
wait("saved draft", 'document.querySelector("#cursor textarea").value === "Checked the exception"')
assert read('document.querySelector("[data-preview][aria-current]").dataset.preview') == ids[2]
assert read('document.querySelector("#preview-content .activity-warning a").hash.startsWith("#d")')
assert read('document.querySelector("#preview-content").innerText.indexOf("Destination on block list") < document.querySelector("#preview-content").innerText.indexOf("Approved daily backup")')
key("f")
assert read('document.querySelector("#review-comment").value') == "Checked the exception"
click("#disposition-review button[name=confirm]")
ready(3)
