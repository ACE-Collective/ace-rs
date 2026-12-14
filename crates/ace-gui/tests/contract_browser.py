"""Run the same investigation in every registered workspace with and without measurements."""
import json
import sys

from browser_fixture import open_fixture

workspace, alert, threat, metrics = sys.argv[3:]
page = open_fixture(9222)
read, wait = page.evaluate, page.wait


def key(name):
    page.call("Input.dispatchKeyEvent", type="keyDown", key=name)
    page.call("Input.dispatchKeyEvent", type="keyUp", key=name)


def click(selector):
    read(f"document.querySelector('{selector}').click()")


page.call("Network.enable", maxPostDataSize=8192)
endpoint = f"{page.gui}/workspace/metrics?workspace={workspace}"
page.open(f"/?sort=alert_date&dir=desc&workspace={workspace}")
assert read("document.body.dataset.workspace") == workspace
ids = read('[...document.querySelectorAll("[data-preview]")].map(a => a.dataset.preview)')
assert ids[:2] == [alert, threat], ids
click(f'[data-preview="{threat}"]')
wait("threat in preview", 'document.querySelector("#preview-content")?.innerText.includes("Destination on block list")')
assert read('document.querySelector("#preview-content h2 a").pathname') == "/alerts/" + threat

if metrics == "true":
    wait("preview measurements", f'performance.getEntriesByName("{endpoint}").length > 0')
page.open(f"/alerts/{alert}?workspace={workspace}")
assert read("document.body.dataset.workspace") == workspace
if metrics == "true":
    wait("investigation measurements", f'performance.getEntriesByName("{endpoint}").length > 0')
    requests = [e["params"]["request"] for e in page.events if e["method"] == "Network.requestWillBeSent"]
    batch = next(json.loads(r["postData"]) for r in requests
                 if r["url"] == endpoint and json.loads(r["postData"])["screen"] == "investigation")
    assert batch["alert"] == alert and batch["version"] == 1 and batch["events"], batch
    # Older servers reject any unknown field, even on a Classic-only deployment.
    fields = {"version", "screen", "alert", "review_id", "events"}
    versions = {"workbench": 3, "recognition": 2, "triage": 1, "pulse": 1, "casefile": 1, "console": 1}
    if workspace in versions:
        fields.add("workspace_version")
        assert batch.get("workspace_version") == versions[workspace], batch
    assert set(batch) == fields, batch

read('document.querySelector("#new-comment").value = "Check the destination"')
read('document.querySelector("#new-comment").focus()')
key("f")
assert not read('document.querySelector("#disposition-dialog").open')
assert read("document.activeElement.id") == "new-comment"
assert read('document.querySelector("#new-comment").value') == "Check the destination"

read('document.querySelector("form.disposition select").value = "REVIEWED"')
click("form.disposition button.primary")
assert read('document.querySelector("#disposition-dialog").open')
assert read('document.querySelector("#disposition-review [name=confirm]").value') == "REVIEWED"
click("#disposition-review a")
assert not read('document.querySelector("#disposition-dialog").open')

read("document.activeElement.blur()")
key("f")
assert read('document.querySelector("#disposition-dialog").open')
assert read('document.querySelector("#disposition-review [name=alert]").value') == alert
read('document.querySelector("#review-comment").value = "Matched"')
click('#disposition-review button[name=confirm]')
wait("saved decision", f'document.querySelector(".bulk-result .done a")?.textContent === "{alert}"')
if metrics == "false":
    assert not any("/workspace/metrics" in e["params"]["request"]["url"]
                   for e in page.events if e["method"] == "Network.requestWillBeSent")
