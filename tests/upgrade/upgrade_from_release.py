"""
Upgrade from the latest GitHub release to this build, on the running Splunk.

Not collected by `pytest tests/` (the file name does not start with test_): CI runs it
on its own, last, because it swaps the app under Splunk and restarts it twice.

  1. Install the release tarball over the app directory (local/ and metadata/local.meta
     kept, as an upgrade keeps them) and restart.
  2. With the released code, through its own REST handlers (the ones the Configuration
     and Inputs pages call): set the Logging tab to DEBUG, save a 1Password destination
     whose service account token is stored encrypted and whose Connect host is the mock,
     and create an Expired Token Remover input. Run `| gendeploytoken` once: the release
     decrypts the token, authenticates to the mock and creates the vault item.
  3. Install this build the same way and restart. Run `| gendeploytoken` again.

The new code must use what the release left: the stored token (the mock answers only
its known bearer, and logs which one it saw, never the token), the destination's
settings (it finds the release's item and updates it rather than failing or creating a
second one), the input's settings and the Logging tab's level. Every oracle is outside
the app: the mock's request log and splunkd's raw conf and storage/passwords endpoints.

Environment: UPGRADE_FROM (a release tarball) or GITHUB_REPOSITORY and GITHUB_TOKEN (the
latest release's tarball is downloaded); NEW_BUILD (an untouched unpack of the shipped
tarball, kept apart from output/app, which is the running app; default
build/splunk_app_scdeploy); SPLUNK_CONTAINER (else found by its compose service label).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import uuid

import pytest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), os.pardir))
import release_skip  # noqa: E402
import scdeploy_ci as ci  # noqa: E402
from scdeploy_ci import APP, NS, mock  # noqa: E402

APP_DIR = f"/opt/splunk/etc/apps/{APP}"
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
NEW_BUILD = os.path.abspath(os.environ.get("NEW_BUILD", os.path.join(ROOT, "build", APP)))
DEST = "upg_op"
ITEM = f"scdeploy-upgrade-{uuid.uuid4().hex[:8]}"
INPUT = "upg_cleaner"
INPUT_SETTINGS = {"min_expiry": "86400", "limit": "3", "interval": "86400"}
SETTINGS_CONF = f"{APP}_settings"


def _container():
    name = os.environ.get("SPLUNK_CONTAINER")
    if name:
        return name
    out = subprocess.run(["docker", "ps", "-q", "--filter", "label=com.docker.compose.service=splunk"],
                         capture_output=True, text=True, check=True).stdout.split()
    assert len(out) == 1, f"expected one splunk container, found {out}"
    return out[0]


def _docker(*args, user="root", timeout=600):
    p = subprocess.run(["docker", "exec", "-u", user, _container(), *args], capture_output=True, text=True,
                       timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def _release_tarball(workdir):
    local = os.environ.get("UPGRADE_FROM")
    if local:
        return local
    repo, token = os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GITHUB_TOKEN")
    if not repo:
        pytest.fail("set UPGRADE_FROM, or GITHUB_REPOSITORY (and GITHUB_TOKEN) to fetch the latest release")
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "scdeploy-upgrade-test"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest", headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        release = json.loads(r.read())
    assets = [a for a in release["assets"] if a["name"].startswith(APP + "-") and a["name"].endswith(".tar.gz")]
    assert assets, f"release {release.get('tag_name')} has no {APP} tarball"
    path = os.path.join(workdir, assets[0]["name"])
    req = urllib.request.Request(assets[0]["url"], headers={**headers, "Accept": "application/octet-stream"})
    with urllib.request.urlopen(req, timeout=300) as r, open(path, "wb") as f:
        f.write(r.read())
    print(f"release {release.get('tag_name')}: {assets[0]['name']}")
    return path


def _extract(tarball, workdir):
    dest = os.path.join(workdir, "release")
    os.makedirs(dest)
    with tarfile.open(tarball) as t:
        for m in t.getmembers():
            assert not (m.name.startswith("/") or ".." in m.name.split("/")), f"unsafe member {m.name}"
        t.extractall(dest)
    app = os.path.join(dest, APP)
    assert os.path.isfile(os.path.join(app, "default", "app.conf")), f"{tarball} holds no {APP}/default/app.conf"
    return app


def _version(app_dir):
    """[launcher] version from an app directory's default/app.conf."""
    section = None
    for line in open(os.path.join(app_dir, "default", "app.conf")):
        line = line.strip()
        if line.startswith("["):
            section = line
        elif section == "[launcher]" and line.replace(" ", "").startswith("version="):
            return line.split("=", 1)[1].strip()
    raise AssertionError(f"no [launcher] version in {app_dir}")


def install(app_dir):
    """Replace the app with app_dir as an upgrade does (local/ and metadata/local.meta
    kept), restart Splunk and wait for it. Returns the version Splunk then reports."""
    rc, out = _docker("sh", "-c", "rm -r -f /tmp/upgrade-src && mkdir -p /tmp/upgrade-src")
    assert rc == 0, out
    p = subprocess.run(["docker", "cp", app_dir, f"{_container()}:/tmp/upgrade-src/{APP}"], capture_output=True,
                       text=True, timeout=300)
    assert p.returncode == 0, p.stderr
    script = f"""
set -e
cd {APP_DIR}
find . -mindepth 1 -maxdepth 1 ! -name local ! -name metadata -exec rm -r {{}} +
find metadata -mindepth 1 ! -name local.meta -exec rm -r {{}} + 2>/dev/null || true
cp -R /tmp/upgrade-src/{APP}/. .
chown -R splunk:splunk .
chmod -R a+rwX .
"""
    rc, out = _docker("sh", "-c", script)
    assert rc == 0, f"installing {app_dir} failed: {out[-2000:]}"
    rc, out = _docker("/opt/splunk/bin/splunk", "restart", "--accept-license", "--answer-yes", "--no-prompt",
                      user="splunk", timeout=900)
    assert rc == 0, f"splunk restart failed: {out[-2000:]}"
    ci.wait_ready()
    return ci.entry(f"/services/apps/local/{APP}").get("version")


def _run_command():
    """Run gendeploytoken once; return the mock requests it made and its result rows."""
    before = len(ci.mock_requests())
    results, msgs = ci.gendeploytoken(DEST)
    time.sleep(2)
    return ci.mock_requests()[before:], results, msgs


def _secret_view():
    """What splunkd holds for the destination's secrets, as booleans (no secret leaves this function)."""
    conf = ci.raw_conf(ci.OP_CONF, DEST) or {}
    stored = ci.stored_secret_fields(DEST)
    return {
        # UCC leaves a placeholder of asterisks in the conf (six since splunktaucclib 8.x).
        "conf_value_is_mask": set(str(conf.get("service_account_token") or "")) == {"*"},
        "conf_holds_plain": mock.SERVICE_ACCOUNT_TOKEN in json.dumps(conf),
        "stored_matches": stored.get("service_account_token") == mock.SERVICE_ACCOUNT_TOKEN,
        "credential_chunks": len(ci.credential_chunks(DEST)),
    }


@pytest.fixture(scope="module")
def upgrade():
    release_skip.skip_if_build_is_release()  # this build IS the latest release: nothing to upgrade from
    assert os.path.isfile(os.path.join(NEW_BUILD, "default", "app.conf")), f"no build at {NEW_BUILD}"
    work = tempfile.mkdtemp(prefix="upgrade_")
    release_dir = _extract(_release_tarball(work), work)
    out = {"release_version": _version(release_dir), "new_version": _version(NEW_BUILD)}
    try:
        # 1-2: the release, configured through its own handlers.
        out["installed_release"] = install(release_dir)
        ci.enable_token_auth()
        r = ci.rest("POST", f"{NS}/{APP}_settings/logging", data={"loglevel": "DEBUG"})
        assert r.status_code == 200, f"save the Logging tab with the release -> {r.status_code}: {r.text[:400]}"
        ci.create_op_destination(DEST, ITEM, mock.SERVICE_ACCOUNT_TOKEN)
        r = ci.rest("POST", f"{NS}/{APP}_token_cleaner", data={"name": INPUT, **INPUT_SETTINGS})
        assert r.status_code in (200, 201), f"create input with the release -> {r.status_code}: {r.text[:400]}"
        r = ci.rest("POST", f"{NS}/{APP}_token_cleaner/{INPUT}", data={"disabled": "1"})
        assert r.status_code == 200, f"disable input -> {r.status_code}: {r.text[:300]}"
        out["release_requests"], out["release_results"], out["release_msgs"] = _run_command()
        out["release_secret"] = _secret_view()

        # 3: this build over it.
        out["installed_new"] = install(NEW_BUILD)
        out["new_requests"], out["new_results"], out["new_msgs"] = _run_command()
        out["new_secret"] = _secret_view()
        out["logging"] = ci.raw_conf(SETTINGS_CONF, "logging") or {}
        out["destination"] = ci.raw_conf(ci.OP_CONF, DEST) or {}
        out["input"] = ci.raw_conf("inputs", f"token_cleaner://{INPUT}") or {}
        r = ci.rest("GET", f"{NS}/{ci.OP_CONF}/{DEST}")
        out["handler_status"], out["handler_body"] = r.status_code, r.text
        yield out
    finally:
        ci.rest("DELETE", f"{NS}/{APP}_token_cleaner/{INPUT}")
        ci.delete_op_destination(DEST)
        ci.rest("POST", f"{NS}/{APP}_settings/logging", data={"loglevel": "INFO"})
        if out.get("installed_new") != out["new_version"]:
            install(NEW_BUILD)  # never leave the release installed


def _diag(u):
    def short(reqs):
        return [(q["method"], q["path"].split("/v1/")[-1][:40], q["auth"], q["status"]) for q in reqs or []]
    return (f"\nrelease {u['release_version']} -> build {u['new_version']}"
            f"\nrelease requests {short(u.get('release_requests'))}"
            f"\nrelease command: results {u.get('release_results')} messages {u.get('release_msgs')!r}"
            f"\nnew requests {short(u.get('new_requests'))}"
            f"\nnew command: results {u.get('new_results')} messages {u.get('new_msgs')!r}"
            f"\nsecret: release {u.get('release_secret')} new {u.get('new_secret')}")


def test_each_version_was_really_installed(upgrade):
    assert upgrade["installed_release"] == upgrade["release_version"], _diag(upgrade)
    assert upgrade["installed_new"] == upgrade["new_version"], _diag(upgrade)
    assert upgrade["release_version"] != upgrade["new_version"], "release and build have the same version"


def test_the_release_used_its_stored_token(upgrade):
    # Precondition for everything below: the release really stored the token encrypted,
    # decrypted it and created the vault item with a Splunk token in it.
    reqs = upgrade["release_requests"]
    assert reqs and all(q["auth"] == "service_account" and q["status"] == 200 for q in reqs), _diag(upgrade)
    writes = ci.item_writes(reqs, ITEM)
    assert [w["method"] for w in writes] == ["POST"], _diag(upgrade)
    assert writes[0]["values"][0]["splunk_jwt"], _diag(upgrade)
    assert upgrade["release_secret"]["stored_matches"], _diag(upgrade)


def test_new_code_authenticates_with_the_token_the_release_stored(upgrade):
    reqs = upgrade["new_requests"]
    assert reqs, "the upgraded command made no 1Password Connect call" + _diag(upgrade)
    assert all(q["auth"] == "service_account" and q["status"] == 200 for q in reqs), _diag(upgrade)


def test_new_code_updates_the_item_the_release_created(upgrade):
    # It finds the release's item by the stored vault and title and updates it with a new
    # Splunk token; it does not fail, and does not create a second item.
    writes = ci.item_writes(upgrade["new_requests"], ITEM)
    assert [w["method"] for w in writes] == ["PUT"], _diag(upgrade)
    new_value = [v for v in writes[0]["values"] if v["field"] == "password"]
    old_value = ci.item_writes(upgrade["release_requests"], ITEM)[0]["values"][0]
    assert new_value and new_value[0]["splunk_jwt"], _diag(upgrade)
    assert new_value[0]["sha12"] != old_value["sha12"], "the item was rewritten with the old token" + _diag(upgrade)


def test_the_token_is_still_encrypted_at_rest(upgrade):
    s = upgrade["new_secret"]
    assert s["stored_matches"] and s["credential_chunks"] >= 1, _diag(upgrade)
    assert s["conf_value_is_mask"] and not s["conf_holds_plain"], _diag(upgrade)
    assert upgrade["handler_status"] == 200, upgrade["handler_body"][:300]
    assert mock.SERVICE_ACCOUNT_TOKEN not in upgrade["handler_body"], "the handler returns the token in clear"


def test_destination_kept_its_settings(upgrade):
    d = upgrade["destination"]
    assert d.get("vault") == mock.VAULT["name"] and d.get("item_title") == ITEM, d
    assert d.get("connect_host") == ci.MOCK_FROM_SPLUNK and d.get("limit_role") == "admin", d


def test_input_kept_its_settings(upgrade):
    i = upgrade["input"]
    assert {k: i.get(k) for k in INPUT_SETTINGS} == INPUT_SETTINGS, i
    assert str(i.get("disabled")).lower() in ("1", "true"), i


def test_logging_tab_survived(upgrade):
    assert upgrade["logging"].get("loglevel") == "DEBUG", upgrade["logging"]
