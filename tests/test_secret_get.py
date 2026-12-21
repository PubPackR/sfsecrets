import os
import warnings

import pytest
import sfsecrets


def test_production_refuses_a_non_gsm_backend(tmp_path, monkeypatch):
    """A readable GOOGLE_APPLICATION_CREDENTIALS means production, and then
    only gsm is allowed. secretsR checks EXISTENCE, not readability -- a key
    the process cannot open still counts, which is why a directory at that path
    once took every dashboard down."""
    gac = tmp_path / "sa.json"
    gac.write_text("{}")
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(gac))
    monkeypatch.setenv("SF_SECRET_BACKEND", "env")
    monkeypatch.setenv("SF_SECRET_STUDYFLIX_POSTGRESQL_CONNECTION", "must-not-be-read")

    assert sfsecrets.is_production() is True
    with pytest.raises(RuntimeError, match="production mode"):
        sfsecrets.secret_get("studyflix-postgresql-connection")


# ---- 0.2.0: the file backend is gone ----

def test_an_unset_backend_means_gsm(monkeypatch):
    """Unset meant the file backend until 0.2.0. Every production runtime sets
    gsm explicitly, so the default matters only on a laptop or in CI."""
    monkeypatch.delenv("SF_SECRET_BACKEND", raising=False)
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setattr(sfsecrets, "secret_get_gsm", lambda n, v: "from-gsm")
    assert sfsecrets.backend() == "gsm"
    assert sfsecrets.secret_get("studyflix-test") == "from-gsm"


def test_an_empty_backend_means_gsm(monkeypatch):
    monkeypatch.setenv("SF_SECRET_BACKEND", "")
    assert sfsecrets.backend() == "gsm"


@pytest.mark.parametrize("value", ["file", "FILE"])
def test_the_removed_file_backend_is_refused_with_a_message(monkeypatch, value):
    """backend() lowercases, so FILE is the same removed backend. Callers ask
    backend() directly, so it raises there, not only in secret_get()."""
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setenv("SF_SECRET_BACKEND", value)
    with pytest.raises(RuntimeError, match="removed in sfsecrets 0.2.0"):
        sfsecrets.backend()
    with pytest.raises(RuntimeError, match="removed in sfsecrets 0.2.0"):
        sfsecrets.secret_get("studyflix-postgresql-connection")


def test_an_unknown_backend_is_still_refused(monkeypatch):
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setenv("SF_SECRET_BACKEND", "s3")
    with pytest.raises(RuntimeError, match="unknown SF_SECRET_BACKEND"):
        sfsecrets.secret_get("studyflix-test")


@pytest.mark.parametrize(("args", "kwargs"), [
    ((), {"key_dir": "../../keys"}),
    ((), {"key": "k"}),
    ((), {"key_dir": "PostgreSQL_DB", "key": b"k"}),
    (("latest", "../../keys"), {}),  # key_dir by position
], ids=["key_dir", "key", "both", "positional"])
def test_key_dir_and_key_are_refused_with_a_type_error(monkeypatch, args, kwargs):
    """0.3.0 removed key_dir and key. They belonged to the file backend, which
    0.2.0 removed and which ignored them with a DeprecationWarning. Python's
    own TypeError is the refusal, before any backend is asked: no caller on
    main passed either when they went (checked 21.12.2026)."""
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setenv("SF_SECRET_BACKEND", "gsm")
    reached = []
    monkeypatch.setattr(sfsecrets, "secret_get_gsm", lambda n, v: reached.append(n))
    with pytest.raises(TypeError):
        sfsecrets.secret_get("studyflix-postgresql-connection", *args, **kwargs)
    assert reached == []


def test_a_plain_call_raises_no_warning(monkeypatch):
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setenv("SF_SECRET_BACKEND", "gsm")
    monkeypatch.setattr(sfsecrets, "secret_get_gsm", lambda n, v: "from-gsm")
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert sfsecrets.secret_get("studyflix-test") == "from-gsm"


def test_the_cache_does_not_cross_backends(monkeypatch):
    """The backend is part of the cache key, as in secretsR. Before 0.2.0 it
    was not, so switching SF_SECRET_BACKEND inside a process served the other
    backend's cached value."""
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setenv("SF_SECRET_STUDYFLIX_TEST", "from-env")
    monkeypatch.setattr(sfsecrets, "secret_get_gsm", lambda n, v: "from-gsm")
    monkeypatch.setenv("SF_SECRET_BACKEND", "env")
    assert sfsecrets.secret_get("studyflix-test") == "from-env"
    monkeypatch.setenv("SF_SECRET_BACKEND", "gsm")
    assert sfsecrets.secret_get("studyflix-test") == "from-gsm"


def test_the_file_map_is_gone_and_the_service_names_stay():
    assert "FILES" not in sfsecrets.__all__
    assert not hasattr(sfsecrets, "FILES")
    assert sfsecrets.SERVICES == {
        "postgresql": "studyflix-postgresql-connection",
        "admanager": "studyflix-admanager-service-account",
    }


def test_a_missing_credentials_path_is_not_production(monkeypatch):
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", "/nonexistent/sa.json")
    assert sfsecrets.is_production() is False


def test_the_value_is_cached_for_the_process(monkeypatch):
    """secret_get memoises with no TTL, as secretsR does. Jobs are short-lived
    so it rarely bites -- but a long-running process serves a rotated
    credential until it restarts, and the rotation runbook says so."""
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setenv("SF_SECRET_BACKEND", "env")
    monkeypatch.setenv("SF_SECRET_STUDYFLIX_CRM_API_KEY", "first")

    assert sfsecrets.secret_get("studyflix-crm-api-key") == "first"
    monkeypatch.setenv("SF_SECRET_STUDYFLIX_CRM_API_KEY", "second")
    assert sfsecrets.secret_get("studyflix-crm-api-key") == "first"


def test_gsm_is_routed_to_the_gsm_backend(monkeypatch):
    """secret_get must dispatch to the gsm backend, not merely accept the name."""
    monkeypatch.setenv("SF_SECRET_BACKEND", "gsm")
    monkeypatch.setattr(sfsecrets, "secret_get_gsm", lambda n, v: "from-gsm")
    assert sfsecrets.secret_get("studyflix-postgresql-connection") == "from-gsm"


def test_a_directory_at_the_credentials_path_is_production(tmp_path, monkeypatch):
    """On 2026-09-02 a misconfigured bind mount put a DIRECTORY at
    GOOGLE_APPLICATION_CREDENTIALS. os.path.exists() is True for a directory,
    so the R equivalent of this code entered production mode and refused the
    file backend -- deliberately, not an oversight. The outage happened twice,
    on two successive deploys that day, while three different designs for
    where the key lives were tried: 0400 owned by uid 997 (caught before any
    deploy by the role's own uid probe), 0700 root:root under /etc (deployed,
    failed), and /home/application-user/gsm (deployed, worked). is_production()
    must keep keying off EXISTENCE, never readability or file-ness (os.path.isfile
    / os.access), or a future refactor would silently reverse this."""
    gac = tmp_path / "sa.json"
    gac.mkdir()
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(gac))

    assert sfsecrets.is_production() is True


@pytest.mark.skipif(
    os.name == "nt",
    reason="os.chmod cannot make a directory unreadable to its own owner on "
           "Windows, so exists() and access(R_OK) can't be forced apart here. "
           "The production host is Linux, where this guard is meaningful.",
)
def test_an_unreadable_credentials_path_is_still_production(tmp_path, monkeypatch):
    """exists() and access(R_OK) agree on an ordinary readable directory, so a
    mutation from exists() to an os.access() readability check would slip past
    every other test here undetected. An unreadable directory is the only way
    to force the two apart: exists() stays True, access(..., os.R_OK) becomes
    False. is_production() must still say True -- existence, not readability,
    is what secretsR checks and what this mirrors."""
    gac = tmp_path / "sa.json"
    gac.mkdir()
    os.chmod(gac, 0o000)
    try:
        monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(gac))
        assert sfsecrets.is_production() is True
    finally:
        os.chmod(gac, 0o700)


# ---- 0.2.1: the review of 18.12.2026 (Asana 1221588964319822) ----

def test_the_cache_does_not_cross_projects(monkeypatch):
    """F1: the project is part of the cache key, as in secretsR. Without it,
    switching SF_GSM_PROJECT inside a process served the first project's value
    without asking Secret Manager."""
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setenv("SF_SECRET_BACKEND", "gsm")
    monkeypatch.setattr(sfsecrets, "secret_get_gsm",
                        lambda n, v: "from-" + os.environ["SF_GSM_PROJECT"])
    monkeypatch.setenv("SF_GSM_PROJECT", "project-a")
    assert sfsecrets.secret_get("studyflix-test") == "from-project-a"
    monkeypatch.setenv("SF_GSM_PROJECT", "project-b")
    assert sfsecrets.secret_get("studyflix-test") == "from-project-b"


def test_the_env_backend_refuses_a_pinned_version(monkeypatch):
    """F9: env has no versions. Returning the variable for version "3" looked
    like a pinned read and was not one; secretsR refuses it too."""
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setenv("SF_SECRET_BACKEND", "env")
    monkeypatch.setenv("SF_SECRET_STUDYFLIX_TEST", "unversioned")
    with pytest.raises(RuntimeError, match="cannot honour version"):
        sfsecrets.secret_get("studyflix-test", version="3")
    assert sfsecrets.secret_get("studyflix-test") == "unversioned"


def test_the_env_backend_refuses_an_empty_value(monkeypatch):
    """F9: an empty SF_SECRET_ variable is a mistake, not a credential."""
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setenv("SF_SECRET_BACKEND", "env")
    monkeypatch.setenv("SF_SECRET_STUDYFLIX_TEST", "")
    with pytest.raises(RuntimeError, match="SF_SECRET_STUDYFLIX_TEST is set but empty"):
        sfsecrets.secret_get("studyflix-test")


def test_a_missing_env_variable_still_raises_key_error(monkeypatch):
    """Kept on purpose: pgaccessPy's tests/test_credentials.py asserts this
    KeyError and its message, and its docstring documents it."""
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setenv("SF_SECRET_BACKEND", "env")
    monkeypatch.delenv("SF_SECRET_STUDYFLIX_TEST", raising=False)
    with pytest.raises(KeyError, match="SF_SECRET_STUDYFLIX_TEST is not set"):
        sfsecrets.secret_get("studyflix-test")


@pytest.mark.parametrize("name", [None, "", ".", "..", "a/b", "with space", "a.b",
                                  "trailing-newline\n", 7])
def test_an_invalid_name_is_refused_before_any_backend(monkeypatch, name):
    """F13: Secret Manager ids, and secretsR, allow letters, digits, hyphen and
    underscore only. Before, None escaped as a bare TypeError and ".." changed
    the request path."""
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setenv("SF_SECRET_BACKEND", "gsm")
    reached = []
    monkeypatch.setattr(sfsecrets, "secret_get_gsm", lambda n, v: reached.append(n))
    with pytest.raises(RuntimeError, match="not a valid secret name"):
        sfsecrets.secret_get(name)
    assert reached == []


@pytest.mark.parametrize("name", ["studyflix-postgresql-connection", "A_b-9"])
def test_a_valid_name_passes(monkeypatch, name):
    monkeypatch.delenv("GOOGLE_APPLICATION_CREDENTIALS", raising=False)
    monkeypatch.setenv("SF_SECRET_BACKEND", "gsm")
    monkeypatch.setattr(sfsecrets, "secret_get_gsm", lambda n, v: "from-gsm")
    assert sfsecrets.secret_get(name) == "from-gsm"
