"""The gsm backend: Secret Manager over REST.

Apart from _backends.py because this is the only backend with a network, a
retry policy and an authentication story. _backends.py promises "one function
per backend, no shared state"; gsm needs helpers env does not.

Parity with secretsR is deliberate and is not transcription. Where secretsR
works around a gap in R's tooling that Python does not have -- its hand-rolled
token cache, its file:-name guard -- the workaround is not ported. Where the
CAUSE exists in both, the behaviour is.
"""
import base64
import binascii
import json
import os
from urllib.parse import quote

DEFAULT_PROJECT = "studyflix-secrets"
SCOPE = "https://www.googleapis.com/auth/cloud-platform"
TIMEOUT_SECONDS = 10
RETRY_STATUSES = (408, 429, 500, 502, 503, 504)
_SESSION = None
_UNSET = object()  # marks "no value produced" without attaching implicit
                    # exception context -- see _payload_of.


def _retry_policy():
    """Retries transient statuses and connection failures, on top of the
    initial request.

    Safe ONLY because versions/{v}:access is an idempotent GET. Do not copy this
    policy to a mutating call.

    raise_on_status=False so an exhausted 5xx comes back as a response and can be
    mapped to a message naming the secret; urllib3's own RetryError names neither
    the secret nor the status, which is useless in a job resolving several. The
    worst case is bounded by arithmetic rather than a total-time setting, which
    urllib3 does not offer: total=3 permits 3 retries IN ADDITION TO the initial
    request, so 4 attempts at a 10s timeout plus backoff sleeps of 0s, 2s and 4s
    is roughly 46 seconds.

    respect_retry_after_header=False keeps that bound true. urllib3 honours a
    Retry-After header on 413, 429 and 503 by default, for up to 6 hours per
    retry, so one 503 asking for an hour would hold the job for an hour.
    studyflix-apps' crawler resolver budgets with the 46 seconds
    (READ_WORST_SECONDS), so the bound is a contract, not a comment.
    """
    from urllib3.util.retry import Retry

    return Retry(total=3, backoff_factor=1, status_forcelist=list(RETRY_STATUSES),
                 allowed_methods=["GET"], raise_on_status=False,
                 respect_retry_after_header=False)


def _project_from_key():
    """project_id out of the service-account key, or None."""
    gac = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")
    if not gac or not os.path.exists(gac):
        return None
    try:
        with open(gac, encoding="utf-8") as fh:
            parsed = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(parsed, dict):
        return None
    return parsed.get("project_id")


def _credentials_file_type():
    """The "type" of the file GOOGLE_APPLICATION_CREDENTIALS names, or None.

    Silent on purpose, like _project_from_key(): a missing, unreadable or
    unparsable file is _no_credentials_message()'s to explain, and a parse
    error could quote the key.
    """
    gac = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")
    if not gac or not os.path.isfile(gac):
        return None
    try:
        with open(gac, encoding="utf-8") as fh:
            parsed = json.load(fh)
    except (OSError, ValueError):
        return None
    return parsed.get("type") if isinstance(parsed, dict) else None


def gsm_project():
    """Which project holds the secrets.

    SF_GSM_PROJECT is honoured ONLY outside production; in production it is
    neutralised in favour of _project_from_key(). That is defence against
    MISCONFIGURATION, not against an actor with control of the job's
    environment: _project_from_key() reads the file named by
    GOOGLE_APPLICATION_CREDENTIALS, an environment variable of exactly the
    same writability as SF_SECRET_BACKEND. Someone who can set one can set the
    other. On this host such an actor can also edit the command itself, so
    they are not meaningfully constrained by this function either way --
    pinning the compiled-in DEFAULT_PROJECT in production would close that,
    and is deferred as cleanup rather than treated as a fix here.
    """
    from . import is_production

    if not is_production():
        return os.environ.get("SF_GSM_PROJECT", "") or DEFAULT_PROJECT
    from_key = _project_from_key()
    return from_key if from_key else DEFAULT_PROJECT


# For a gcloud login named by GOOGLE_APPLICATION_CREDENTIALS. google.auth reads
# the variable before gcloud's default login, so a new login helps only once the
# variable no longer names the old file.
_GAC_LOGIN_ADVICE = ("Run gcloud auth application-default login, then unset "
                     "GOOGLE_APPLICATION_CREDENTIALS or point it at the new login "
                     "file: the variable is read before gcloud's default login.")


def _no_credentials_message(during_load=False):
    """Explain why authentication could not be obtained.

    google.auth raises one generic DefaultCredentialsError, so a missing key, an
    unreadable key and a malformed key are indistinguishable. Without this
    ladder every production auth failure reads as "run gcloud auth
    application-default login" -- useless on a server, and actively misleading
    when the real cause is a key this uid cannot read. Ported from secretsR,
    where the same gap exists for the same reason.

    during_load is True when google.auth.default() itself refused the file.
    It does so before any network call, so a key it refused never reached
    Google, and the last branch must not say Google rejected it.

    Never contains key contents.
    """
    gac = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")
    if not gac:
        return ("no Application Default Credentials found, and "
                "GOOGLE_APPLICATION_CREDENTIALS is not set.\n"
                "On a laptop run: gcloud auth application-default login\n"
                "On a server point GOOGLE_APPLICATION_CREDENTIALS at the "
                "service-account key.")
    if not os.path.exists(gac):
        return f"GOOGLE_APPLICATION_CREDENTIALS points at {gac!r}, which does not exist."
    if os.path.isdir(gac):
        # The 2026-09-02 outage shape: a bind mount whose source file is
        # missing creates a directory at the target. Before this branch it read
        # "is readable but is not valid service-account key JSON".
        return (f"GOOGLE_APPLICATION_CREDENTIALS {gac!r} is a directory, not a key "
                "file (a bind mount of a missing file creates one).")
    unreadable = (f"GOOGLE_APPLICATION_CREDENTIALS {gac!r} exists but is not readable "
                  "by this process (uid mismatch on a 0400 key?).")
    if not os.access(gac, os.R_OK):
        return unreadable
    try:
        with open(gac, encoding="utf-8") as fh:
            parsed = json.load(fh)
    except OSError:
        # os.access() can say yes where open() says no (an ACL, a security
        # module, a root-squashed mount). open() decides.
        return unreadable
    except ValueError:
        parsed = None
    if not isinstance(parsed, dict) or "type" not in parsed:
        return (f"GOOGLE_APPLICATION_CREDENTIALS {gac!r} is readable but is not valid "
                "service-account key JSON.")
    if parsed.get("type") == "service_account":
        # google.auth.default() wraps the ValueError that
        # from_service_account_info() raises for a missing/garbled required
        # field into the same generic DefaultCredentialsError as every other
        # cause here -- so a key that is valid JSON with the right "type" but a
        # missing client_email/token_uri or a garbled private_key would
        # otherwise fall through to the "rejected by Google" branch below,
        # which is wrong: Google never saw this key, it never left the host.
        missing = [field for field in ("client_email", "token_uri", "private_key")
                   if not parsed.get(field)]
        if missing:
            return (f"the service-account key at {gac!r} is missing required field(s): "
                    f"{', '.join(missing)}. This is a locally malformed key -- it was "
                    "never sent to Google.")
    if parsed.get("type") == "authorized_user":
        # A gcloud login, not a key. The load branch's "every required field"
        # and the last branch's key and clock advice are written for a
        # service-account key; for a login the cure is a new login.
        cause = ("google-auth could not load it (an incomplete or damaged file)"
                 if during_load else "Google refused it (it has expired or was revoked)")
        return (f"the gcloud login in GOOGLE_APPLICATION_CREDENTIALS {gac!r} is not "
                f"usable: {cause}.\n{_GAC_LOGIN_ADVICE}")
    if during_load:
        # Every required field is present, yet google-auth refused the file
        # while loading it: most often a private_key that does not parse.
        return (f"the credentials file at {gac!r} has every required field, but "
                "google-auth could not load it (most often a private_key that does "
                "not parse). This is a locally malformed key -- it was never sent "
                "to Google.")
    return (f"the service-account key at {gac!r} was rejected by Google.\n"
            "Common causes: the key was revoked or deleted, the service account "
            "is disabled, or this host's clock has drifted -- service-account "
            "auth is JWT-signed and clock-sensitive.")


def _session():
    """An authorized session, built once per process.

    google.auth mints, caches and refreshes the token, and AuthorizedSession
    re-authenticates once on a 401. secretsR hand-rolls all of that because
    gargle::token_fetch() does not cache across calls -- gargle is its token
    layer, httr2 only its HTTP layer. Porting the hand-rolled cache here would
    reimplement the library and leave two things to keep correct.

    Raises outside the except block, for the reason _payload_of gives: google-auth
    chains the JSONDecodeError of a key file it cannot parse, and its .doc is the
    whole file, private key included. OSError is caught too, because google-auth
    checks only that the path exists and then opens it outside its own try, so a
    directory or a key this uid cannot read escaped as a bare OSError.
    """
    global _SESSION
    if _SESSION is not None:
        return _SESSION
    import google.auth
    from google.auth.exceptions import DefaultCredentialsError
    from google.auth.transport.requests import AuthorizedSession
    from requests.adapters import HTTPAdapter

    credentials = None
    try:
        credentials, _ = google.auth.default(scopes=[SCOPE])
    except (DefaultCredentialsError, OSError):
        pass
    if credentials is None:
        raise RuntimeError(f"GSM: {_no_credentials_message(during_load=True)}")
    _SESSION = AuthorizedSession(credentials)
    _SESSION.mount("https://", HTTPAdapter(max_retries=_retry_policy()))
    return _SESSION


def _session_reset():
    """Drop the cached session. For tests, and for a key that changed on disk."""
    global _SESSION
    _SESSION = None


def secret_get_gsm(name, version="latest"):
    # Deferred, matching _session()'s own lazy google.auth imports: the module
    # must stay importable on the env path, where google-auth may not even be
    # what's on the Python path (local development, CI). requests is deferred
    # for the same reason -- it is used here ONLY for these two exception
    # classes, and the env backend must not drag in requests/urllib3 as a hard
    # import-time dependency.
    import requests
    from google.auth.exceptions import RefreshError, TransportError

    project = gsm_project()
    url = (f"https://secretmanager.googleapis.com/v1/projects/{project}/secrets/"
           f"{quote(name, safe='')}/versions/{quote(str(version), safe='')}:access")
    # Every handler only BUILDS its message; the raise comes after the try
    # statement. requests attaches the PreparedRequest to its exceptions, and
    # its headers carry the bearer token -- on a laptop, google-auth's token
    # refresh also carries the refresh token and client secret in its body. A
    # raise inside an except block keeps the caught exception on __context__,
    # `from None` or not (see _payload_of), so nothing caught here may stay
    # reachable from what this function raises.
    failure = None
    try:
        response = _session().get(url, timeout=TIMEOUT_SECONDS)
    except requests.exceptions.ConnectionError as exc:
        failure = (
            f"GSM: could not reach Secret Manager for {name!r} after retries ({exc}). "
            "Check network and DNS from this host.")
    except requests.exceptions.Timeout:
        failure = (
            f"GSM: request for {name!r} timed out after retries. Check network and DNS "
            "from this host.")
    except requests.exceptions.RequestException as exc:
        # Every other requests error: a body cut off mid-transfer
        # (ChunkedEncodingError, whose chain holds the bytes read so far -- on
        # a 200, payload.data), a body that does not decompress, a malformed
        # header, a redirect loop. They used to escape without the "GSM: "
        # prefix. Only the class name goes into the message, because str() of
        # some of them quotes a header value.
        failure = (
            f"GSM: request for {name!r} in project {project!r} failed with "
            f"{type(exc).__name__}. Check network, proxy and TLS settings on this "
            "host.")
    except RefreshError as exc:
        # Raised by credentials.before_request() inside AuthorizedSession.request,
        # BEFORE any HTTP call -- so it is neither a ConnectionError nor a
        # Timeout and would otherwise propagate raw, naming neither the secret
        # nor the project. Google refused to issue a token.
        failure = _refresh_failure(exc, name, project)
    except TransportError as exc:
        # Also raised from credentials.before_request() during the pre-request
        # token refresh, BEFORE any HTTP call to Secret Manager -- but unlike
        # RefreshError this is NOT Google rejecting the credentials. It is
        # google-auth's own requests.Session (internal to the token refresh,
        # separate from _session()'s AuthorizedSession) wrapping a
        # requests.exceptions.RequestException it hit while reaching
        # oauth2.googleapis.com. TransportError subclasses GoogleAuthError, not
        # requests.exceptions.*, so it is caught by none of the handlers above
        # and would otherwise propagate raw, naming neither the secret nor the
        # project. The fix is a network problem reaching the TOKEN endpoint,
        # not Secret Manager itself.
        failure = (
            "GSM: could not reach the token endpoint (oauth2.googleapis.com) "
            f"while refreshing credentials for {name!r} in project {project!r} "
            f"({exc}). Check network and DNS from this host.")
    if failure is not None:
        raise RuntimeError(failure)

    status = response.status_code
    if status == 401:
        _session_reset()
        # A token was found and sent, so "no Application Default Credentials
        # found" -- the ladder's first branch -- would be false on a laptop.
        # The ladder explains a key file; without one, the credential is the
        # gcloud login.
        if os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", ""):
            cause = _no_credentials_message()
        else:
            cause = ("The token came from this machine's gcloud login. Run: "
                     "gcloud auth application-default login")
        raise RuntimeError(
            f"GSM: authentication rejected for {name!r}. The session has been "
            f"discarded; the next call will re-authenticate. {cause}")
    if status == 403:
        raise RuntimeError(
            f"GSM: access denied for {name!r} in project {project!r}. The calling "
            "principal needs roles/secretmanager.secretAccessor on this secret.")
    if status == 404:
        raise RuntimeError(
            f"GSM: secret {name!r} (version {version}) not found in project "
            f"{project!r}.")
    if status == 400:
        raise RuntimeError(
            f"GSM: bad request for {name!r} version {version}. If the newest version "
            "is disabled, 'latest' fails -- pin an explicit version.")
    if status != 200:
        raise RuntimeError(
            f"GSM: request for {name!r} version {version} failed after retries with "
            f"HTTP {status} in project {project!r}. Check the Secret Manager service "
            "status.")
    return _payload_of(response, name, version)


def _refresh_failure(exc, name, project):
    """The message for a RefreshError: Google refused to issue a token.

    The advice depends on whose credential it was. GOOGLE_APPLICATION_CREDENTIALS
    set means a service-account key, as on every server (is_production() keys
    off the same variable), unless the file is a gcloud login (type
    authorized_user); unset means this machine's gcloud login. A login expires
    and is revoked. Google's reason ("invalid_grant: Invalid JWT
    Signature.") is appended. google-auth builds args[0] from the token
    endpoint's error response, or uses fixed text, so it holds no token; it is
    capped and flattened because a non-JSON error page lands there whole.
    """
    reason = " ".join(str(exc.args[0]).split())[:200] if exc.args else ""
    if os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", ""):
        if _credentials_file_type() == "authorized_user":
            advice = ("The credential is the gcloud login in "
                      "GOOGLE_APPLICATION_CREDENTIALS, which has expired or was "
                      f"revoked. {_GAC_LOGIN_ADVICE}")
        else:
            advice = ("Common causes: the key was revoked or deleted, the service "
                      "account is disabled, or this host's clock has drifted.")
    else:
        advice = ("The credential is this machine's gcloud login, which has expired "
                  "or was revoked. Run: gcloud auth application-default login")
    detail = f" ({reason})" if reason else ""
    return (f"GSM: Google refused to issue a token for {name!r} in project "
            f"{project!r}{detail}. {advice}")


def _payload_of(response, name, version):
    body = _UNSET
    try:
        body = response.json()
    except ValueError:
        # requests raises RequestsJSONDecodeError here, which subclasses
        # ValueError (not ConnectionError or Timeout, so it would otherwise
        # escape secret_get_gsm's handler ladder unprefixed and unnamed). Its
        # .doc attribute holds the ENTIRE response body -- on a 200 that is
        # malformed mid-flight, that body contains payload.data, the base64 of
        # the credential.
        #
        # `from None` alone is NOT enough: it clears __cause__ and sets
        # __suppress_context__ so Python's own traceback printer stays quiet,
        # but it does not clear __context__ -- Python attaches that the moment
        # a `raise` executes lexically inside an active except block,
        # regardless of any `from` clause. Anything that walks __context__
        # directly instead of going through the traceback formatter --
        # Sentry-style exception capture, structured JSON logging -- still
        # reaches .doc and the credential inside it. Verified directly against
        # this exact shape (see tests/test_gsm_errors.py).
        #
        # The only complete fix is to raise OUTSIDE the except block, below,
        # where there is no active exception for Python to attach at all.
        pass
    if body is _UNSET:
        raise RuntimeError(
            f"GSM: response for {name!r} version {version} was not JSON")
    # A body that is valid JSON but not an object (a list, a string, null)
    # falls to the shape check below; .get() on it raised AttributeError.
    payload = body.get("payload") if isinstance(body, dict) else None
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, str):
        # A RuntimeError, not the TypeError TRY004 asks for: this checks Secret
        # Manager's answer, not an argument the caller passed, and a missing
        # payload.data lands here too. Every error this module raises itself is a
        # RuntimeError whose message starts with "GSM: ", and callers rely on it:
        # studyflix-apps' crawler resolver (images/crawler/resolver/resolve.py,
        # error_text) prints the message only for such a RuntimeError.
        raise RuntimeError(  # noqa: TRY004 -- a response check, see above
            f"GSM: unexpected response shape for {name!r} version {version} "
            "(no payload.data)")
    # validate=True: without it, b64decode silently DISCARDS characters outside
    # the base64 alphabet and complains only about padding, so a corrupted
    # payload decodes to something plausible instead of failing. That sits badly
    # beside the NUL and UTF-8 refusals below, which exist precisely because this
    # function does not trust the payload blindly.
    #
    # Raised outside the except block, like the UTF-8 step below: a non-ASCII
    # character makes b64decode raise with a UnicodeEncodeError on __context__,
    # and its .object is the whole of payload.data -- the secret's base64.
    raw = _UNSET
    try:
        raw = base64.b64decode(data, validate=True)
    except (ValueError, binascii.Error):
        pass
    if raw is _UNSET:
        raise RuntimeError(
            f"GSM: secret {name!r} version {version} did not decode as base64")
    # A NUL means the value was uploaded mis-encoded -- a UTF-16 file from a
    # PowerShell redirect is how this happens -- rather than that it is binary.
    # Returning it would give the caller something other than what was stored.
    # secretsR refuses these for a SECOND reason that does not apply here:
    # rawToChar()'s error embeds the decoded bytes verbatim, putting the
    # credential into a job log. Python's decode() does not, so only the
    # correctness reason is carried across.
    if b"\x00" in raw:
        raise RuntimeError(
            f"GSM: secret {name!r} version {version} contains NUL bytes; binary "
            "payloads are out of scope")
    decoded = _UNSET
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        # str(exc) is clean, but exc.args and repr(exc) embed the decoded
        # bytes verbatim (e.g. args = ('utf-8', b'...secret...', 19, 20,
        # 'invalid start byte')). `from None` clears __cause__ and
        # __suppress_context__ but NOT __context__ -- Python attaches that to
        # any `raise` executed lexically inside this except block regardless
        # of the `from` clause, and anything walking __context__ directly
        # (Sentry-style capture, structured JSON logging) would still reach
        # args and repr(). So the raise happens OUTSIDE this except block,
        # below, where no exception is active for Python to attach.
        pass
    if decoded is _UNSET:
        raise RuntimeError(
            f"GSM: secret {name!r} version {version} is not valid UTF-8")
    return decoded
