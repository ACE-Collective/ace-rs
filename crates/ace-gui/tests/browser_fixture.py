"""Only the GUI test router serving TestDb exposes this marker."""

import http.client
import os
import re
import runpy
import sys
from pathlib import Path

shots = runpy.run_path(str(Path(__file__).resolve().parents[3] / "tools/help-screenshots/run"))


def open_fixture(port):
    gui = sys.argv[1]
    address = re.fullmatch(r"http://127\.0\.0\.1:([0-9]{1,5})", gui)
    if not address:
        raise SystemExit("Workspace checks require the test server on loopback")
    # Do not follow a redirect to a marked server and then log in to the original URL.
    server = http.client.HTTPConnection("127.0.0.1", int(address[1]), timeout=5)
    try:
        server.request("GET", "/__workspace_fixture")
        response = server.getresponse()
        if response.status != 200 or response.read(64) != b"ace-gui TestDb":
            raise SystemExit("Refusing workspace checks without the TestDb marker")
    finally:
        server.close()
    return shots["open_browser"](gui=gui, port=int(os.getenv("ACE_RS_TEST_BROWSER_PORT", port)), password=sys.argv[2])


def track_measurements(page):
    # The server admits two concurrent writes per analyst. Check each measurement
    # before driving another screen change that could flush the next batch.
    page.call("Page.addScriptToEvaluateOnNewDocument", source="""
window.measurements = [];
const fetchPage = window.fetch;
window.fetch = async (...args) => {
    const response = await fetchPage(...args);
    if (String(args[0]).includes("/workspace/metrics?")) {
        const {alert, review_id, events} = JSON.parse(args[1].body);
        for (const {kind, timing} of events) {
            window.measurements.push({alert, review_id, kind, ...timing, status: response.status});
        }
    }
    return response;
};
""")


def measured_event(page, alert, kind, phase):
    event = page.wait(f"{kind} {phase} for {alert}", f"""window.measurements?.find(e =>
        e.alert === "{alert}" && e.kind === "{kind}" && e.phase === "{phase}")""")
    assert event["status"] == 204, event
    return event
