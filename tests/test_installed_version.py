"""The Splunk under test runs the package that ships, not a second build.

CI unpacks dist/splunk_app_scdeploy-<version>.tar.gz (the artefact the release
publishes) into the app directory and passes the version its own app.conf
declares as EXPECT_APP_VERSION, read from the tarball by tar, never from the
running app. A job that builds the app itself (the old `make build`, stamped by
scripts/get-version.sh) reports another string, so these tests go red.

The running app is read two ways that do not share a route with the tarball
read: the apps endpoint and the raw conf-app stanzas splunkd serves.
"""
import json
import os

import pytest
from splunklib import binding

APP = "splunk_app_scdeploy"
EXPECTED = os.environ.get("EXPECT_APP_VERSION", "")


@pytest.fixture(scope="module")
def expected():
    if not EXPECTED:
        if os.environ.get("CI"):
            pytest.fail("EXPECT_APP_VERSION is not set in CI: the version the shipped tarball declares must be passed in")
        pytest.skip("EXPECT_APP_VERSION not set (not testing a packaged tarball)")
    return EXPECTED


def _content(splunk, path):
    resp = binding.connect(**splunk).get(path, output_mode="json")
    entries = json.loads(resp.body.read().decode("utf-8", "replace")).get("entry", [])
    assert entries, f"{path} returned no entry"
    return entries[0]["content"]


def test_app_reports_the_packaged_version(splunk, expected):
    got = _content(splunk, f"/services/apps/local/{APP}").get("version")
    assert got == expected, f"the running app reports version {got!r}, the shipped tarball declares {expected!r}"


def test_app_conf_stanzas_agree_with_the_packaged_version(splunk, expected):
    # [launcher] and [id] both carry the version; read them as splunkd serves them.
    for stanza in ("launcher", "id"):
        got = _content(splunk, f"/servicesNS/nobody/{APP}/configs/conf-app/{stanza}").get("version")
        assert got == expected, f"[{stanza}] version {got!r}, the shipped tarball declares {expected!r}"


def test_the_version_is_a_stamped_release_build(expected):
    # The package job stamps <last release>+<commit>; a hand-made or `make build`
    # tree would not carry the commit.
    assert "+" in expected, f"{expected!r} does not look like a stamped package version"
