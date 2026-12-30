"""A small 1Password Connect server for the CI Splunk legs.

gendeploytoken's 1Password destination talks to a Connect server when the
destination has a `connect_host`. This mock answers the four calls it makes
(list vaults, list items, read an item, create or update an item) for one vault,
and only to a request whose bearer is one of the tokens below. Everything it
answers is a pure function of the request and the items created so far.

It never keeps a secret: the request log records which known token was used
(`auth`), never the bearer itself, and for the Splunk token written into an item
only whether it looks like a Splunk JWT, its length and a short hash.

    GET /__mock/requests   the request log, oldest first
    GET /__mock/health     200 once listening
"""
import hashlib
import json
import re
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Long, distinctive sentinels, so a grep cannot match them by accident.
SERVICE_ACCOUNT_TOKEN = "ops_scdeploy_ci_service_account_6b1f0e9d2c7a4e58b3d1"
CONNECT_TOKEN = "scdeploy_ci_connect_token_0a7c3e91f4d24b6c8e5f"
MASK = "******"
VAULT = {"id": "vltscdeployci0000000000001", "name": "scdeploy-ci"}

_lock = threading.Lock()
_log = []
_items = {}  # item id -> item


def _auth_kind(header):
    if not header:
        return "none"
    if not header.startswith("Bearer "):
        return "other"
    bearer = header[len("Bearer "):]
    return {SERVICE_ACCOUNT_TOKEN: "service_account", CONNECT_TOKEN: "connect", MASK: "mask"}.get(bearer, "other")


def _value_facts(item):
    """Facts about the concealed values written, never the values."""
    out = []
    for f in (item or {}).get("fields", []) or []:
        v = str(f.get("value") or "")
        out.append({
            "field": f.get("id") or f.get("label"),
            "splunk_jwt": v.startswith("eyJ") and v.count(".") == 2,
            "length": len(v),
            "sha12": hashlib.sha256(v.encode()).hexdigest()[:12] if v else None,
        })
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # quiet: the log endpoint is the record
        pass

    def _send(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            return json.loads(raw or b"null")
        except ValueError:
            return None

    def _handle(self, method):
        path = self.path.split("?", 1)[0]
        if path == "/__mock/health":
            return self._send(200, {"ok": True})
        if path == "/__mock/requests":
            with _lock:
                return self._send(200, {"data": list(_log)})

        body = self._body() if method in ("POST", "PUT") else None
        auth = _auth_kind(self.headers.get("Authorization"))
        entry = {"method": method, "path": path, "auth": auth}
        if body is not None:
            entry["title"] = body.get("title") if isinstance(body, dict) else None
            entry["values"] = _value_facts(body if isinstance(body, dict) else None)

        status, resp = self._route(method, path, body, auth)
        entry["status"] = status
        with _lock:
            _log.append(entry)
        return self._send(status, resp)

    def _route(self, method, path, body, auth):
        if auth not in ("service_account", "connect"):
            return 401, {"status": 401, "message": "Invalid bearer token"}
        if method == "GET" and path == "/v1/vaults":
            return 200, [VAULT]
        m = re.fullmatch(r"/v1/vaults/([^/]+)/items(?:/([^/]+))?", path)
        if not m:
            return 404, {"status": 404, "message": "not found"}
        vault_id, item_id = m.groups()
        if vault_id != VAULT["id"]:
            return 404, {"status": 404, "message": "vault not found"}
        with _lock:
            if method == "GET" and not item_id:
                return 200, [{"id": i["id"], "title": i["title"]} for i in _items.values()]
            if method == "POST" and not item_id:
                if not isinstance(body, dict) or not body.get("title"):
                    return 400, {"status": 400, "message": "title required"}
                item = dict(body, id=uuid.uuid4().hex[:26], vault={"id": vault_id})
                _items[item["id"]] = item
                return 200, item
            if item_id not in _items:
                return 404, {"status": 404, "message": "item not found"}
            if method == "GET":
                return 200, _items[item_id]
            if method == "PUT":
                if not isinstance(body, dict):
                    return 400, {"status": 400, "message": "body required"}
                _items[item_id] = dict(body, id=item_id, vault={"id": vault_id})
                return 200, _items[item_id]
        return 405, {"status": 405, "message": "method not allowed"}

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._handle("PUT")


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
