"""_session()'s own body -- every other gsm test monkeypatches _session
wholesale (see with_session/fake fixtures elsewhere), so its actual
construction -- the retry-adapter mount, the DefaultCredentialsError mapping
-- had zero coverage. Mutation-proven: deleting the HTTPAdapter mount line
left the suite fully green at 41 passed.

Fully offline: only google.auth.default is faked. AuthorizedSession itself is
REAL, but constructing one makes no network call -- it only calls the network
when a request method (.get/.post/...) is actually invoked, which nothing
here does.
"""
import json

import pytest
from google.auth.credentials import AnonymousCredentials
from google.auth.exceptions import DefaultCredentialsError
from sfsecrets import _gsm


@pytest.fixture(autouse=True)
def _reset_session():
    """Must not leak the session built here into other tests, nor pick up a
    session another test left cached."""
    _gsm._session_reset()
    yield
    _gsm._session_reset()


def test_session_mounts_a_retry_adapter_with_total_3(monkeypatch):
    monkeypatch.setattr("google.auth.default",
                         lambda scopes: (AnonymousCredentials(), None))
    session = _gsm._session()
    adapter = session.get_adapter("https://secretmanager.googleapis.com/")
    assert adapter.max_retries.total == 3


def test_no_default_credentials_raises_runtime_error_with_the_diagnostic_ladder(monkeypatch):
    """Covers _session()'s DefaultCredentialsError -> RuntimeError mapping,
    also previously untested since every other test monkeypatches _session
    away entirely."""
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)

    def _raise(scopes):
        raise DefaultCredentialsError("no ADC found")

    monkeypatch.setattr("google.auth.default", _raise)

    with pytest.raises(RuntimeError) as err:
        _gsm._session()
    assert "GOOGLE_APPLICATION_CREDENTIALS is not set" in str(err.value)
    assert "gcloud auth application-default login" in str(err.value)


# ---- 0.2.1: the review of 18.12.2026 (Asana 1221588964319822) ----
# These run the REAL google.auth.default() against key files in tmp_path. Each
# fails while loading the local file, before any network call.

FAKE_KEY_MATERIAL = "FAKE-PRIVATE-KEY-MATERIAL-0123456789"


def _service_account_key(private_key):
    return {
        "type": "service_account",
        "project_id": "test-project",
        "client_email": "sa@test-project.iam.gserviceaccount.com",
        "token_uri": "https://oauth2.googleapis.com/token",
        "private_key": private_key,
    }


def _reachable(exc):
    """Every exception reachable from exc through __cause__ and __context__."""
    seen = []
    while exc is not None and exc not in seen:
        seen.append(exc)
        exc = exc.__cause__ or exc.__context__
    return seen


def test_a_malformed_key_file_does_not_stay_reachable_from_the_error(monkeypatch, tmp_path):
    """F2: google-auth chains the JSONDecodeError of a key file it cannot parse,
    and its .doc is the whole file, private key included -- the shape
    _payload_of already refuses to raise inside an except block. A UTF-8 BOM,
    as PowerShell 5.1's Out-File -Encoding utf8 writes it, is enough."""
    gac = tmp_path / "sa.json"
    key = _service_account_key(
        f"-----BEGIN PRIVATE KEY-----\n{FAKE_KEY_MATERIAL}\n-----END PRIVATE KEY-----\n")
    gac.write_text(json.dumps(key), encoding="utf-8-sig")
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(gac))

    with pytest.raises(RuntimeError) as err:
        _gsm._session()
    assert str(err.value).startswith("GSM: ")
    assert "not valid service-account key JSON" in str(err.value)
    assert err.value.__cause__ is None
    assert err.value.__context__ is None
    assert FAKE_KEY_MATERIAL not in repr(_reachable(err.value))


def test_a_directory_at_the_credentials_path_gets_a_gsm_message(monkeypatch, tmp_path):
    """F5: google-auth checks only that the path exists, then opens it outside
    its own try, so a directory (the 2026-09-02 outage shape) escaped as a bare
    OSError, without the "GSM: " prefix the crawler resolver prints."""
    gac = tmp_path / "sa.json"
    gac.mkdir()
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(gac))

    with pytest.raises(RuntimeError) as err:
        _gsm._session()
    assert str(err.value).startswith("GSM: ")
    assert "is a directory" in str(err.value)
    assert err.value.__context__ is None


def test_a_key_this_process_cannot_open_gets_a_gsm_message(monkeypatch):
    """F5: a 0400 key owned by another uid makes google-auth's open() raise
    PermissionError, which escaped bare. chmod cannot produce that here, so the
    PermissionError is raised by a fake google.auth.default."""
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)

    def _raise(scopes):
        raise PermissionError(13, "Permission denied", "/etc/studyflix/sa.json")

    monkeypatch.setattr("google.auth.default", _raise)
    with pytest.raises(RuntimeError) as err:
        _gsm._session()
    assert str(err.value).startswith("GSM: ")
    assert err.value.__context__ is None


def test_a_key_whose_private_key_does_not_parse_is_not_blamed_on_google(monkeypatch, tmp_path):
    """F6: every field is present, but the private key does not parse, so
    google-auth refuses the key locally. It never reached Google, so "rejected
    by Google" (revoked, disabled, clock drift) sent the reader the wrong way."""
    gac = tmp_path / "sa.json"
    key = _service_account_key(
        "-----BEGIN PRIVATE KEY-----\nnot-a-key\n-----END PRIVATE KEY-----\n")
    gac.write_text(json.dumps(key), encoding="utf-8")
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(gac))

    with pytest.raises(RuntimeError) as err:
        _gsm._session()
    assert "never sent to Google" in str(err.value)
    assert "rejected by Google" not in str(err.value)
