"""Credential resolution for Studyflix Python apps -- the twin of secretsR.

Resolution only. It knows nothing about databases or Ad Manager: shaping and
connecting belong to pgaccessPy and admanager_auth, one layer up.

Vendored as a git submodule, never pip-installed -- the FlowForce host runs no
dependency-installation step and the deploy only rsyncs files.

0.2.0 removed the file backend (Plan F). Every runtime resolves from Secret
Manager; `env` stays for tests and break-glass. 0.3.0 removed secret_get()'s
key_dir and key, which belonged to it.
"""
import os
import re

from ._backends import secret_get_env
from ._gsm import gsm_project, secret_get_gsm
from ._names import SERVICES

__all__ = [
    "SERVICES",
    "backend",
    "is_production",
    "secret_cache_clear",
    "secret_get",
]

_CACHE = {}

_BACKENDS = ("gsm", "env")

# Secret Manager's own rule for secret ids, and secretsR's.
_NAME = re.compile(r"[A-Za-z0-9_-]+")


def is_production():
    """True when this host may use no backend but gsm.

    Mirrors secretsR: the marker file, or GOOGLE_APPLICATION_CREDENTIALS naming
    a file that EXISTS -- existence, not readability, exactly as R checks it.
    """
    if os.path.exists("/etc/studyflix/production"):
        return True
    gac = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "")
    return bool(gac) and os.path.exists(gac)


def backend():
    """The backend this process uses, from SF_SECRET_BACKEND.

    Unset or empty means gsm since 0.2.0; before, it meant the file backend.
    Every production runtime sets gsm explicitly, and production refuses any
    other backend anyway, so the default matters only on a laptop or in CI.

    "file" raises here rather than in secret_get(), because callers ask this
    directly (admanager_auth's `backend() == "file"`), and a profile still
    naming the removed backend should say what happened. Any other unknown
    value is returned as before and refused by secret_get().
    """
    chosen = os.environ.get("SF_SECRET_BACKEND", "").lower() or "gsm"
    if chosen == "file":
        raise RuntimeError(
            "SF_SECRET_BACKEND=file: the file backend was removed in sfsecrets "
            "0.2.0. Set SF_SECRET_BACKEND=gsm, or unset it.")
    return chosen


def secret_get(name, version="latest"):
    """Resolve one secret by its NAME -- the same name secretsR uses.

    0.3.0 removed `key_dir` and `key`. They belonged to the file backend, which
    0.2.0 removed, and 0.2.0 ignored them with a DeprecationWarning. Passing
    either now raises Python's own TypeError.
    """
    # As in secretsR. Before 0.2.1 a None escaped as a bare TypeError, and a
    # name such as ".." changed the request path. fullmatch, not a $ anchor,
    # which also matches before a trailing newline.
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise RuntimeError(
            f"secret_get(): {name!r} is not a valid secret name (letters, digits, "
            "hyphen, underscore only)")

    chosen = backend()
    if is_production() and chosen != "gsm":
        raise RuntimeError(
            f"this host is in production mode, so the {chosen!r} backend is refused. "
            "Set SF_SECRET_BACKEND=gsm.")
    if chosen not in _BACKENDS:
        raise RuntimeError(f"unknown SF_SECRET_BACKEND: {chosen!r}")

    # Only Secret Manager has versions. env used to accept a pin and ignore it,
    # so a call that pinned version 3 got whatever the variable held and looked
    # like it had worked. secretsR refuses it the same way.
    if chosen != "gsm" and str(version) != "latest":
        raise RuntimeError(
            f"secret_get(): backend {chosen!r} cannot honour version {version!r} -- "
            "only Secret Manager has versions. Drop the version argument, or set "
            "SF_SECRET_BACKEND=gsm.")

    # Everything that changes what a name resolves to is part of the cache key,
    # as in secretsR: the backend, so switching SF_SECRET_BACKEND does not serve
    # the other backend's value, and for gsm the project, so switching
    # SF_GSM_PROJECT does not serve the other project's. In production
    # gsm_project() reads the key file on every call, cache hits included; that
    # is a small local read.
    project = gsm_project() if chosen == "gsm" else None
    cache_key = (chosen, project, name, version)
    if cache_key in _CACHE:
        return _CACHE[cache_key]

    if chosen == "env":
        value = secret_get_env(name)
    else:
        value = secret_get_gsm(name, version)

    _CACHE[cache_key] = value
    return value


def secret_cache_clear():
    """Drop every cached value, so the next secret_get reads the backend again.

    For a long-lived interactive session that must pick up a rotated secret
    without restarting. A connection opened before keeps the old credential;
    a long-running service is restarted instead (README).
    """
    _CACHE.clear()
