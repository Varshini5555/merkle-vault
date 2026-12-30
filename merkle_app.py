"""Merkle Vault - RFC 6962 append-only log. Stdlib only, no dependencies.

Run locally:   PORT=8000 ATTEST_KEY=yourkey python merkle_app.py
Deploy (Render): start command  python merkle_app.py   (it reads $PORT),
                 and set ATTEST_KEY in the service's environment variables.
"""
import os, json, hashlib, hmac, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

ATTEST_KEY = os.environ.get("ATTEST_KEY", "").encode()   # your key's raw bytes
logs = {}                     # run_id -> list of entry bytes
lock = threading.Lock()


def sha(b):                     return hashlib.sha256(b).digest()
def leaf_hash(entry_bytes):     return sha(b"\x00" + entry_bytes)          # RFC 6962 leaf


def lpo2(n):
    """Largest power of two strictly below n (n >= 2)."""
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def mth(entries):
    """Merkle Tree Hash of a list of entry-byte-strings (RFC 6962 section 2.1)."""
    n = len(entries)
    if n == 0:
        return sha(b"")                                   # empty log
    if n == 1:
        return leaf_hash(entries[0])
    k = lpo2(n)
    return sha(b"\x01" + mth(entries[:k]) + mth(entries[k:]))


def audit_path(m, entries):
    """Inclusion path for leaf index m (RFC 6962 section 2.1.1). Returns list of raw hashes."""
    n = len(entries)
    if n <= 1:
        return []
    k = lpo2(n)
    if m < k:
        return audit_path(m, entries[:k]) + [mth(entries[k:])]
    return audit_path(m - k, entries[k:]) + [mth(entries[:k])]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):   # quiet
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json_body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            data = self._json_body()
        except Exception:
            return self._send(400, {"error": "bad json"})
        if path == "/reset":
            with lock:
                logs[data.get("run_id", "")] = []
            return self._send(200, {"ok": True})
        if path == "/append":
            rid = data.get("run_id", "")
            entry = str(data.get("data", "")).encode("utf-8")
            with lock:
                e = logs.setdefault(rid, [])
                e.append(entry)
                idx, snapshot = len(e) - 1, list(e)
            return self._send(200, {
                "index": idx,
                "leaf_hash": leaf_hash(entry).hex(),
                "root": mth(snapshot).hex(),
            })
        return self._send(404, {"error": "not found"})

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/proof":
            rid = q.get("run_id", [""])[0]
            try:
                idx = int(q.get("index", [""])[0])
            except Exception:
                return self._send(400, {"error": "bad index"})
            with lock:
                e = list(logs.get(rid, []))
            if idx < 0 or idx >= len(e):                   # out of range MUST be rejected
                return self._send(400, {"error": "index out of range"})
            return self._send(200, {
                "leaf_hash": leaf_hash(e[idx]).hex(),
                "root": mth(e).hex(),
                "audit_path": [h.hex() for h in audit_path(idx, e)],
            })
        if u.path == "/attest":
            nonce = q.get("nonce", [""])[0]
            proof = hmac.new(ATTEST_KEY, nonce.encode(), hashlib.sha256).hexdigest()
            return self._send(200, {"proof": proof})
        if u.path == "/":                                  # handy health check
            return self._send(200, {"ok": True, "service": "merkle-vault"})
        return self._send(404, {"error": "not found"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    print(f"merkle vault on :{port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
