"""One function per backend. No shared state, no cross-calls.

Only the env backend lives here: gsm has its own module (_gsm.py), and 0.2.0
removed the file backend.
"""
import os


def secret_get_env(name):
    """The value of SF_SECRET_<NAME>.

    A missing variable raises KeyError, which pgaccessPy's tests and docstring
    rely on. An empty one raises RuntimeError, as in secretsR: a credential
    that silently becomes "" fails far from its cause.
    """
    var = "SF_SECRET_" + name.replace("-", "_").upper()
    if var not in os.environ:
        raise KeyError(f"{var} is not set")
    value = os.environ[var]
    if not value:
        raise RuntimeError(f"env backend: {var} is set but empty")
    return value
