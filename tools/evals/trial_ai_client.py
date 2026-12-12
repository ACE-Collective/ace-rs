"""Call only this trial's mock, without proxies, redirects or a shell."""

import argparse
from http.client import HTTPConnection
import json
from pathlib import Path
import re
from urllib.parse import urlsplit


def request(config: Path, method: str, target: str, body: dict | None = None):
    trial = json.loads(config.read_text())
    base = trial["base_url"]
    if not re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", base):
        raise ValueError("Invalid trial URL")
    if target.startswith(base + "/"):
        target = target[len(base):]
    path = target.partition("?")[0]
    if (method not in ("GET", "POST") or "#" in target or not re.fullmatch(r"[!-~]+", target)
            or not re.fullmatch(r"/api/(health/v1/ping|ai/v1/[a-zA-Z0-9_/-]+)", path)):
        raise ValueError("Expected a trial API request")
    connection = HTTPConnection("127.0.0.1", urlsplit(base).port, timeout=5)
    try:
        connection.request(method, target, json.dumps(body) if body is not None else None,
                           {"Authorization": "Bearer " + trial["token"], "Content-Type": "application/json"})
        response = connection.getresponse()
        return response.status, json.load(response)
    finally:
        connection.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("method", choices=["GET", "POST"])
    parser.add_argument("target")
    parser.add_argument("body", nargs="?", type=json.loads)
    args = parser.parse_args()
    print(json.dumps(request(args.config, args.method, args.target, args.body)))
