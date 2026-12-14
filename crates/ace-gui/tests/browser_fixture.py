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
