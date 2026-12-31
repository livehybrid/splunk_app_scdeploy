"""gendeploytoken's 1Password destination, end to end against a Connect server mock.

The destination is saved through the app's own handler (as the Configuration page
does), so its tokens are stored the way UCC stores them: encrypted in
storage/passwords, with a placeholder in the conf file. The command then has to
decrypt the right token, authenticate to the Connect server and write a fresh
Splunk token into the item. The oracle is the mock's request log, which records
which known bearer each request carried (never the bearer itself).
"""
import uuid

import pytest

import scdeploy_ci as ci
from scdeploy_ci import mock


@pytest.fixture
def destination():
    ci.wait_ready()
    ci.enable_token_auth()
    made = []

    def make(**kw):
        name = f"ci_op_{uuid.uuid4().hex[:8]}"
        item = f"scdeploy-ci-{uuid.uuid4().hex[:8]}"
        ci.create_op_destination(name, item, **kw)
        made.append(name)
        return name, item

    yield make
    for name in made:
        ci.delete_op_destination(name)


def _run(name):
    before = len(ci.mock_requests())
    results, msgs = ci.gendeploytoken(name)
    return ci.mock_requests()[before:], results, msgs


def test_the_service_account_token_reaches_connect_and_the_item_gets_a_splunk_token(destination):
    name, item = destination(service_account_token=mock.SERVICE_ACCOUNT_TOKEN)
    reqs, results, msgs = _run(name)
    diag = f"\nrequests {[(q['method'], q['auth'], q['status']) for q in reqs]}\nresults {results}\nmessages {msgs!r}"
    assert reqs, "the command made no 1Password Connect call" + diag
    assert all(q["auth"] == "service_account" and q["status"] == 200 for q in reqs), diag
    writes = ci.item_writes(reqs, item)
    assert [w["method"] for w in writes] == ["POST"], diag
    assert writes[0]["values"][0]["splunk_jwt"], diag
    # The command reports success and never echoes the Splunk token it minted.
    assert results and "Token created in 1Password" in results[0].get("message", ""), diag
    assert results[0].get("token") == "[REDACTED]", "the command returned the minted token"


@pytest.mark.xfail(strict=True, reason=(
    "Fault: gendeploytoken reads connect_token from the conf (remote_config), where UCC keeps only "
    "the '******' placeholder, instead of the decrypted credential, so a destination with a Connect "
    "token sends 'Bearer ******'. Remove this marker when fixed."))
def test_a_saved_connect_token_is_the_bearer(destination):
    name, _ = destination(service_account_token=mock.SERVICE_ACCOUNT_TOKEN, connect_token=mock.CONNECT_TOKEN)
    reqs, results, msgs = _run(name)
    diag = f"\nrequests {[(q['method'], q['auth'], q['status']) for q in reqs]}\nresults {results}\nmessages {msgs!r}"
    assert reqs, "the command made no 1Password Connect call" + diag
    assert all(q["auth"] == "connect" for q in reqs), diag
