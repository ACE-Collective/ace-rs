"""Capture the synthetic previews, never a live queue."""
import base64
import json
import sys
from pathlib import Path
from browser_fixture import open_fixture

layout, renderer, folder, cards, targets = sys.argv[3:]
if not __debug__:
    raise SystemExit("Capture requires Python assertions")
page = open_fixture(9222)
page.call("Network.enable")
# Test the GUI's same-origin policy against another loopback origin before
# opening the trial. Nothing outside the container can receive this probe.
probe = page.gui.replace("127.0.0.1", "localhost") + "/__workspace_fixture"
page.evaluate("""document.addEventListener("securitypolicyviolation", e => {
    window.violation = [e.violatedDirective, e.blockedURI];
})""")
page.evaluate(f"fetch('{probe}').catch(() => null)")
if page.wait("blocked cross-origin request", "window.violation") != ["connect-src", probe]:
    raise SystemExit("The fixture did not block cross-origin connections")
page.events.clear()
page.call("Emulation.setDeviceMetricsOverride", width=1600, height=1440,
          deviceScaleFactor=1, mobile=False)
targets = json.loads(targets)
for card, case in json.loads(cards).items():
    ids = targets[card]
    assert len(ids) == (2 if case.startswith("bulk/") else 1), (card, case, ids)
    for index, alert in enumerate(ids, 1):
        page.open(f"/?workspace={layout}")
        assert page.evaluate("document.body.dataset.workspace") == layout
        assert page.evaluate("document.body.dataset.renderer") == renderer
        target = Path(folder) / "cards" / f"{card}-{index}.png"
        page.evaluate(f"""document.querySelector('[data-preview="{alert}"]').click()""")
        page.wait("selected alert", f'document.querySelector("#preview-content h2 a")?.pathname === "/alerts/{alert}"')
        page.wait("preview visible", 'document.querySelector("#preview-content")?.getBoundingClientRect().height > 0')
        text = page.evaluate('document.querySelector("#preview-content").innerText')
        threat = case == "threat" or (case == "bulk/threat" and index == 2)
        assert ("Destination on block list" in text) == threat, (card, case, index, text)
        assert ("Scheduled transfer" in text) != threat, text
        assert ("lookup incomplete" in text) == (case == "incomplete"), text
        assert ("other.example.org" if case == "changed" else "store.example.org") in text, text
        data = page.call("Page.captureScreenshot", format="png")["data"]
        target.write_bytes(base64.b64decode(data))
        assert target.read_bytes().startswith(b"\x89PNG")
for event in page.events:
    if event["method"] == "Network.requestWillBeSent":
        request = event["params"]["request"]
        assert request["url"].startswith(page.gui + "/") and request["method"] == "GET", request["url"]
