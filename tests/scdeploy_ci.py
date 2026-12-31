"""Small helpers shared by the CI tests that drive the app over splunkd's REST API
and read the 1Password Connect mock (docker/mock/mock_op_connect.py).

Every oracle here is outside the app: splunkd's raw configs/conf-* and
storage/passwords endpoints, and the mock's own request log.
"""
import json
import os
import sys
import time
import urllib.parse

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

sys.path.insert(0, os.path.join(os.path.dirname(__file__), os.pardir, "docker", "mock"))
import mock_op_connect as mock  # noqa: E402,F401  (sentinels shared with the mock)

APP = "splunk_app_scdeploy"
NS = f"/servicesNS/nobody/{APP}"
MGMT = os.environ.get("SPLUNK_MGMT_URL", "https://localhost:8089").rstrip("/")
AUTH = (os.environ.get("SPLUNK_USER", "admin"), os.environ.get("SPLUNK_PASSWORD", "Chang3d!"))
MOCK_URL = os.environ.get("OP_MOCK_URL", "http://127.0.0.1:8081").rstrip("/")
# The address the app (inside the Splunk container) uses for the mock.
MOCK_FROM_SPLUNK = "http://mock:8080"
OP_CONF = f"{APP}_dest_1password"
OP_REALM = f"__REST_CREDENTIAL__#{APP}#configs/conf-{OP_CONF}"
CRED_SEP = "``splunk_cred_sep``"


def rest(method, path, **kw):
    params = dict(kw.pop("params", {}) or {}, output_mode="json")
    return requests.request(method, MGMT + path, params=params, auth=AUTH, verify=False, timeout=120, **kw)


def entry(path):
    r = rest("GET", path)
    assert r.status_code == 200, f"GET {path} -> {r.status_code}: {r.text[:300]}"
    return r.json()["entry"][0]["content"]


def raw_conf(conf, stanza):
    """[stanza] of <conf>.conf as splunkd merges it, or None. The app never reads this route."""
    r = rest("GET", f"{NS}/configs/conf-{conf}/{urllib.parse.quote(stanza, safe='')}")
    if r.status_code == 404:
        return None
    assert r.status_code == 200, f"conf-{conf}/{stanza} -> {r.status_code}: {r.text[:300]}"
    return r.json()["entry"][0]["content"]


def credential_chunks(stanza, realm=OP_REALM):
    """storage/passwords entries UCC keeps for [stanza] (passwords never returned to the caller's log)."""
    r = rest("GET", f"{NS}/storage/passwords", params={"count": "0"})
    assert r.status_code == 200, f"storage/passwords -> {r.status_code}"
    out = []
    for e in r.json().get("entry", []):
        c = e["content"]
        u = str(c.get("username", ""))
        if c.get("realm") == realm and (u == stanza or u.startswith(stanza + CRED_SEP)):
            out.append(c)
    return out


def stored_secret_fields(stanza, realm=OP_REALM):
    """{field: value} of the JSON UCC stored for [stanza], reassembled from its chunks; {} if none."""
    chunks = credential_chunks(stanza, realm)

    def order(c):
        tail = str(c["username"])[len(stanza) + len(CRED_SEP):]
        return int(tail) if tail.isdigit() else 0
    parts = [str(c.get("clear_password", "")) for c in sorted(chunks, key=order)]
    for n in range(len(parts), 0, -1):
        try:
            return json.loads("".join(parts[:n]))
        except ValueError:
            continue
    return {}


def wait_ready(timeout=600):
    """Three management API answers in a row, then the KV store ready."""
    deadline, good = time.time() + timeout, 0
    while time.time() < deadline and good < 3:
        try:
            good = good + 1 if rest("GET", "/services/server/info").status_code == 200 else 0
        except requests.RequestException:
            good = 0
        time.sleep(5)
    assert good >= 3, "Splunk did not come back"
    last = None
    while time.time() < deadline:
        try:
            r = rest("GET", "/services/kvstore/status")
            last = r.json()["entry"][0]["content"]["current"]["status"] if r.status_code == 200 else r.status_code
        except (requests.RequestException, ValueError, KeyError):
            last = "unreachable"
        if last == "ready":
            return
        time.sleep(5)
    raise AssertionError(f"KV store not ready (last status {last!r})")


def enable_token_auth():
    r = rest("POST", "/services/admin/token-auth/tokens_auth", data={"disabled": "false"})
    assert r.status_code == 200, f"enable token auth -> {r.status_code}: {r.text[:300]}"


def create_op_destination(name, item_title, service_account_token, connect_token=""):
    """Save a 1Password destination through the app's own handler, as the Configuration page does."""
    data = {
        "name": name, "vault": mock.VAULT["name"], "item_title": item_title, "item_field": "password",
        "connect_host": MOCK_FROM_SPLUNK, "service_account_token": service_account_token,
        "limit_role": "admin",
    }
    if connect_token:
        data["connect_token"] = connect_token
    r = rest("POST", f"{NS}/{OP_CONF}", data=data)
    assert r.status_code in (200, 201), f"create {OP_CONF}/{name} -> {r.status_code}: {r.text[:400]}"


def delete_op_destination(name):
    rest("DELETE", f"{NS}/{OP_CONF}/{name}")


def gendeploytoken(destination_name, destination_type="1password"):
    """Run the command as admin; returns (results, messages text)."""
    spl = f"| gendeploytoken destination_type={destination_type} destination_name={destination_name} user=admin expires_on=+5m"
    r = rest("POST", "/services/search/jobs", data={"search": spl, "exec_mode": "oneshot", "count": "0"})
    try:
        body = r.json()
    except ValueError:
        return [], r.text[:600]
    msgs = " | ".join(str(m.get("text", "")) for m in body.get("messages", []))
    return body.get("results", []), msgs


def mock_requests():
    r = requests.get(MOCK_URL + "/__mock/requests", timeout=30)
    r.raise_for_status()
    return r.json()["data"]


def item_writes(reqs, title):
    """The create (POST) and update (PUT) calls that wrote `title`."""
    return [q for q in reqs if q["method"] in ("POST", "PUT") and q.get("title") == title]
