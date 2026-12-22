# sfsecrets

Credential resolution for Studyflix Python apps -- the Python twin of the R
package `secretsR`. One function, two backends:

```python
import sfsecrets

conn = sfsecrets.secret_get("studyflix-postgresql-connection")
```

`secret_get` resolves a secret by **name** -- the same name `secretsR` uses on
the R side. Resolution only: this package knows nothing about databases or Ad
Manager. Shaping the resolved value into a connection belongs one layer up, in
packages like `pgaccessPy`.

## Backends

Selected via the `SF_SECRET_BACKEND` environment variable (default `gsm`):

| Backend | Selected by | Behaviour |
|---|---|---|
| `gsm` | `SF_SECRET_BACKEND=gsm`, or unset | Reads the secret from Google Secret Manager over REST, authenticating via Application Default Credentials. |
| `env` | `SF_SECRET_BACKEND=env` | Reads `SF_SECRET_<NAME>` (name upper-cased, `-` to `_`). For local dev / CI. A missing variable raises `KeyError`, an empty one `RuntimeError`, and a pinned `version` is refused: only Secret Manager has versions. |

On a host `sfsecrets.is_production()` considers production (the marker file
`/etc/studyflix/production` exists, or `GOOGLE_APPLICATION_CREDENTIALS` names a
file that exists), any backend other than `gsm` is refused with a
`RuntimeError`.

The secret names are a **contract with R**: `secretsR` resolves the same
strings, so a name is never invented on the Python side or altered without
updating both. `sfsecrets.SERVICES` maps service names to them. A name may
hold letters, digits, `-` and `_` only, as in Secret Manager and `secretsR`;
anything else raises a `RuntimeError` before any backend is asked.

A resolved value is cached for the life of the process, keyed on the backend,
the name, the version and, for `gsm`, the project. A scheduled job is a new
process on every run and picks up a rotated secret by itself; a process that
lives across a rotation keeps the old value until it is restarted, as the
rotation runbook says (`Shiny-0-studyflix-infrastructure/docs/credential-rotation.md`).
In a long-lived interactive session, `sfsecrets.secret_cache_clear()` makes the
next `secret_get` read the backend again; a connection opened before keeps the
old credential.

## Errors

Every failure of the `gsm` backend is a `RuntimeError` whose message starts
with `GSM: ` and names the secret; callers such as `studyflix-apps`' crawler
resolver print only such messages. No message holds a secret value, and
nothing the backend caught stays attached to what it raises (`__cause__` and
`__context__` are empty): a key file, a response body or a request with its
bearer token would otherwise be reachable by anything that walks the chain.

A request is bounded at about 46 seconds: four attempts at a 10-second
timeout plus backoff. A `Retry-After` header is ignored, because it could
stretch that bound to hours.

## The file backend is gone (0.2.0)

0.2.0 removed the `file` backend, which decrypted the legacy keyfiles under
`keys/` with Fernet, together with its routing table (`FILES`) and the
`cryptography` dependency (Plan F). Every runtime resolves from Secret
Manager.

- `SF_SECRET_BACKEND=file` raises a `RuntimeError` naming the removal, from
  `backend()` and from `secret_get()`.
- `secret_get()` takes no `key_dir` or `key` since 0.3.0: passing either
  raises a `TypeError`. 0.2.0 still accepted them, ignored them as the `gsm`
  and `env` backends always had, and emitted a `DeprecationWarning`.
- `DB_MASTER_KEY`, `ADMANAGER_DECRYPT_KEY` and `SF_KEY_DIR` are read by nothing.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SF_SECRET_BACKEND` | `gsm` | `gsm` or `env` |
| `SF_GSM_PROJECT` | `studyflix-secrets` | The project that holds the secrets. Ignored in production, where the key's `project_id` decides. |

## Installation

**This package is vendored as a git submodule, never pip-installed.** The
FlowForce host runs no dependency-installation step -- deploys only rsync
files, so whatever is hand-installed on the host is what actually gets
imported. `pyproject.toml` exists so the package is legible and testable on
its own, not because anything installs it from here.

The third-party dependencies -- `google-auth`, `requests` and `urllib3` -- are
pinned in `pyproject.toml` to the versions measured installed
on `shiny.studyflix.info`. The rule is not "add nothing": it is add nothing the
host does not already have, since the deploy only rsyncs files and runs no
install step.

### Local development

```sh
uv sync
uv run pytest tests -v
```

## Tests

`tests/test_secret_get.py` covers dispatch, the production guard, the cache,
name and version checks and the 0.2.0 removal; the `tests/test_gsm_*.py`
files cover the gsm backend without a network.
