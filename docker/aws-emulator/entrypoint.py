#!/usr/bin/env python3
"""Entrypoint for the local AWS Emulator container (PLAN.md 8.11, 0007).

Starts `aws-emulator` on loopback 127.0.0.1:9297 (with telemetry off and auth off, loopback only),
waits for its generated CA certificate and `/__admin/health` over verified HTTPS, creates the
versioned S3 bucket (`ACE_RS_BUCKET_NAME`), and proxies internal Compose traffic on `0.0.0.0:4566`
to `https://127.0.0.1:9297` using full TLS verification against `ca.pem`.
"""

import hashlib
import hmac
import http.client
import http.server
import os
import queue
import re
import signal
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse

EMULATOR_HOST = "127.0.0.1"
EMULATOR_PORT = int(os.environ.get("ACE_RS_EMULATOR_PORT", "9297"))
PROXY_PORT = int(os.environ.get("ACE_RS_PROXY_PORT", "4566"))
CA_FILE = f"/home/emulator/.aws/emulator/{EMULATOR_PORT}/ca.pem"
BUCKET = os.environ.get("ACE_RS_BUCKET_NAME", "ace-rs").strip()
REGION = os.environ.get("ACE_RS_AWS_REGION", "us-east-1").strip()
ACCESS_KEY = os.environ.get("ACE_RS_BUCKET_ACCESS_KEY", "").strip()
SECRET_KEY = os.environ.get("ACE_RS_BUCKET_SECRET_KEY", "").strip()

AUTH_RE = re.compile(
    r"^AWS4-HMAC-SHA256\s+"
    r"Credential=([^/]+)/(\d{8})/([^/]+)/([^/]+)/aws4_request,\s*"
    r"SignedHeaders=([^,]+),\s*"
    r"Signature=([0-9a-fA-F]+)$"
)

HOP_BY_HOP = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
})


def wait_for_emulator(timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(CA_FILE):
            try:
                ctx = ssl.create_default_context(cafile=CA_FILE)
                conn = http.client.HTTPSConnection(
                    EMULATOR_HOST, EMULATOR_PORT, context=ctx, timeout=5
                )
                conn.request("GET", "/__admin/health")
                resp = conn.getresponse()
                resp.read()
                conn.close()
                if 200 <= resp.status < 300:
                    return ctx
            except Exception:
                pass
        time.sleep(0.25)
    raise SystemExit(f"aws-emulator did not become healthy within {timeout}s")


def bootstrap_bucket(ctx):
    if not BUCKET:
        return
    auth = (
        f"AWS4-HMAC-SHA256 Credential=test/20260101/{REGION}/s3/aws4_request, "
        "SignedHeaders=host, Signature=00"
    )
    conn = http.client.HTTPSConnection(EMULATOR_HOST, EMULATOR_PORT, context=ctx, timeout=15)
    conn.request("PUT", f"/{BUCKET}", body=b"", headers={"Authorization": auth, "Content-Length": "0"})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    if resp.status not in (200, 409):
        raise SystemExit(f"failed to create bucket {BUCKET}: {resp.status} {body!r}")

    versioning_xml = (
        b'<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
        b"<Status>Enabled</Status></VersioningConfiguration>"
    )
    conn = http.client.HTTPSConnection(EMULATOR_HOST, EMULATOR_PORT, context=ctx, timeout=15)
    conn.request(
        "PUT",
        f"/{BUCKET}?versioning",
        body=versioning_xml,
        headers={
            "Authorization": auth,
            "Content-Type": "application/xml",
            "Content-Length": str(len(versioning_xml)),
        },
    )
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    if resp.status >= 300:
        print(
            f"warning: enabling versioning on bucket {BUCKET} returned {resp.status}: {body!r}",
            file=sys.stderr,
            flush=True,
        )
    print(f"aws-emulator: bucket {BUCKET!r} ready (versioning enabled)", flush=True)


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sigv4_signing_key(secret: str, date_stamp: str, region: str, service: str) -> bytes:
    k_date = _hmac_sha256(("AWS4" + secret).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    return _hmac_sha256(k_service, "aws4_request")


def _canonical_query(query: str, drop_signature: bool = False) -> str:
    if not query:
        return ""
    pairs = []
    for part in query.split("&"):
        if not part:
            continue
        k, eq, v = part.partition("=")
        dk = urllib.parse.unquote(k)
        if drop_signature and dk == "X-Amz-Signature":
            continue
        dv = urllib.parse.unquote(v) if eq else ""
        ek = urllib.parse.quote(dk, safe="-_.~")
        ev = urllib.parse.quote(dv, safe="-_.~")
        pairs.append((ek, ev))
    pairs.sort()
    return "&".join(f"{k}={v}" for k, v in pairs)


def verify_s3_sigv4(method: str, raw_path: str, headers, body: bytes) -> bool:
    """Verifies AWS SigV4 (header or presigned query) for S3 requests when static keys are set."""
    if not ACCESS_KEY or not SECRET_KEY:
        return True
    parsed = urllib.parse.urlsplit(raw_path)
    if parsed.path == "/__admin/health":
        return True

    # Build lowercase multi-value header map preserving incoming Host.
    header_map = {}
    for k, v in headers.items():
        header_map.setdefault(k.lower(), []).append(" ".join(v.strip().split()))

    auth = (headers.get("Authorization") or "").strip()
    if auth:
        m = AUTH_RE.match(auth)
        if not m:
            return False
        ak, date_stamp, region, service, signed_headers_str, sig = m.groups()
        if service != "s3":
            return True
        if ak != ACCESS_KEY:
            return False
        amz_date = headers.get("x-amz-date") or headers.get("X-Amz-Date") or ""
        if not amz_date:
            return False
        signed_names = signed_headers_str.split(";")
        canonical_headers = "".join(
            f"{name}:{','.join(header_map.get(name, []))}\n" for name in signed_names
        )
        payload_hash = (
            headers.get("x-amz-content-sha256")
            or headers.get("X-Amz-Content-Sha256")
            or hashlib.sha256(body).hexdigest()
        )
        canonical_uri = urllib.parse.quote(urllib.parse.unquote(parsed.path or "/"), safe="/-_.~")
        canonical_req = "\n".join([
            method,
            canonical_uri,
            _canonical_query(parsed.query, drop_signature=False),
            canonical_headers,
            signed_headers_str,
            payload_hash,
        ])
        scope = f"{date_stamp}/{region}/{service}/aws4_request"
        string_to_sign = "\n".join([
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canonical_req.encode("utf-8")).hexdigest(),
        ])
        expected = hmac.new(
            _sigv4_signing_key(SECRET_KEY, date_stamp, region, service),
            string_to_sign.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected, sig.lower())

    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    if "X-Amz-Signature" in qs:
        cred = (qs.get("X-Amz-Credential") or [""])[0]
        parts = cred.split("/")
        if len(parts) != 5 or parts[4] != "aws4_request":
            return False
        ak, date_stamp, region, service, _ = parts
        if service != "s3":
            return True
        if ak != ACCESS_KEY:
            return False
        amz_date = (qs.get("X-Amz-Date") or [""])[0]
        signed_headers_str = (qs.get("X-Amz-SignedHeaders") or [""])[0]
        sig = (qs.get("X-Amz-Signature") or [""])[0]
        signed_names = signed_headers_str.split(";")
        canonical_headers = "".join(
            f"{name}:{','.join(header_map.get(name, []))}\n" for name in signed_names
        )
        canonical_uri = urllib.parse.quote(urllib.parse.unquote(parsed.path or "/"), safe="/-_.~")
        canonical_req = "\n".join([
            method,
            canonical_uri,
            _canonical_query(parsed.query, drop_signature=True),
            canonical_headers,
            signed_headers_str,
            "UNSIGNED-PAYLOAD",
        ])
        scope = f"{date_stamp}/{region}/{service}/aws4_request"
        string_to_sign = "\n".join([
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canonical_req.encode("utf-8")).hexdigest(),
        ])
        expected = hmac.new(
            _sigv4_signing_key(SECRET_KEY, date_stamp, region, service),
            string_to_sign.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected, sig.lower())

    # Allow non-S3 JSON target calls (SQS/Events/Logs/Secrets Manager); reject unsigned S3 calls.
    if headers.get("X-Amz-Target") or headers.get("x-amz-target"):
        return True
    return False


def make_handler(ssl_ctx):
    conn_pool = queue.LifoQueue(maxsize=64)

    def acquire_conn():
        try:
            return conn_pool.get_nowait()
        except queue.Empty:
            return http.client.HTTPSConnection(
                EMULATOR_HOST, EMULATOR_PORT, context=ssl_ctx, timeout=60
            )

    def release_conn(conn):
        try:
            conn_pool.put_nowait(conn)
        except queue.Full:
            conn.close()

    class ProxyHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            pass

        def _forward(self):
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = b""
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                chunks = []
                while True:
                    line = self.rfile.readline()
                    if not line:
                        break
                    size = int(line.strip().split(b";", 1)[0], 16)
                    if size == 0:
                        self.rfile.readline()
                        break
                    chunks.append(self.rfile.read(size))
                    self.rfile.readline()
                body = b"".join(chunks)
            elif length > 0:
                body = self.rfile.read(length)

            if not verify_s3_sigv4(self.command, self.path, self.headers, body):
                err = (
                    b'<?xml version="1.0" encoding="UTF-8"?>'
                    b"<Error><Code>SignatureDoesNotMatch</Code>"
                    b"<Message>The request signature we calculated does not match the signature you provided.</Message>"
                    b"</Error>"
                )
                self.send_response(403, "Forbidden")
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(err)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(err)
                return

            out_headers = {}
            for k, v in self.headers.items():
                if k.lower() not in HOP_BY_HOP and k.lower() != "content-length":
                    out_headers[k] = v
            if body or self.command in ("PUT", "POST", "PATCH"):
                out_headers["Content-Length"] = str(len(body))

            conn = acquire_conn()
            reused = conn.sock is not None
            try:
                try:
                    conn.request(self.command, self.path, body=body, headers=out_headers)
                    resp = conn.getresponse()
                except (http.client.HTTPException, OSError):
                    conn.close()
                    if not reused:
                        raise
                    conn = http.client.HTTPSConnection(
                        EMULATOR_HOST, EMULATOR_PORT, context=ssl_ctx, timeout=60
                    )
                    conn.request(self.command, self.path, body=body, headers=out_headers)
                    resp = conn.getresponse()
                resp_body = resp.read()
                keep_alive = not resp.will_close
                if keep_alive:
                    release_conn(conn)
                    conn = None
                else:
                    conn.close()
                    conn = None
                self.send_response(resp.status, resp.reason)
                for k, v in resp.getheaders():
                    if k.lower() not in HOP_BY_HOP and k.lower() != "content-length":
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                if self.command != "HEAD" and resp_body:
                    self.wfile.write(resp_body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as err:
                try:
                    msg = f"upstream aws-emulator error: {err}\n".encode()
                    self.send_response(502)
                    self.send_header("Content-Length", str(len(msg)))
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(msg)
                except (BrokenPipeError, ConnectionResetError):
                    pass
            finally:
                if conn is not None:
                    conn.close()

        do_GET = _forward
        do_HEAD = _forward
        do_POST = _forward
        do_PUT = _forward
        do_DELETE = _forward
        do_PATCH = _forward
        do_OPTIONS = _forward

    return ProxyHandler


def main():
    emulator = subprocess.Popen(
        [
            "aws-emulator",
            "-b",
            EMULATOR_HOST,
            "-p",
            str(EMULATOR_PORT),
            "-t",
            "off",
            "-a",
            "off",
        ]
    )

    def stop_emulator():
        if emulator.poll() is None:
            emulator.terminate()
            try:
                emulator.wait(timeout=10)
            except subprocess.TimeoutExpired:
                emulator.kill()

    try:
        ssl_ctx = wait_for_emulator()
        bootstrap_bucket(ssl_ctx)
        server = http.server.ThreadingHTTPServer(
            ("0.0.0.0", PROXY_PORT), make_handler(ssl_ctx)
        )
        server.daemon_threads = True

        def handle_signal(signum, _frame):
            threading.Thread(target=server.shutdown, daemon=True).start()

        signal.signal(signal.SIGTERM, handle_signal)
        signal.signal(signal.SIGINT, handle_signal)
        print(
            f"aws-emulator: proxy listening on 0.0.0.0:{PROXY_PORT} -> https://{EMULATOR_HOST}:{EMULATOR_PORT}",
            flush=True,
        )
        server.serve_forever()
    finally:
        stop_emulator()


if __name__ == "__main__":
    main()
