"""Shared PostgreSQL connection configuration.

Connection parameters are resolved in this precedence order (highest
first): a real environment variable already set in the shell -> a value
in .env at the repo root (auto-loaded below via python-dotenv, without
ever overriding a variable you already set manually) -> a value passed by
the caller as `overrides` (e.g. the `db:` section of a loaded YAML config)
-> safe non-secret local-development defaults (password is never defaulted).

This module is the single place every database connection in this
project goes through (leakguard/, benchmark/, tests/, experiments/,
app/services/engine.py) -- adding a new source of configuration here
(like .env auto-loading, or Streamlit Secrets in app/services/engine.py)
automatically applies everywhere with no per-file changes.
"""

import os

from dotenv import load_dotenv

# Load .env from the repo root exactly once, on first import of this
# module. load_dotenv() never overrides a variable that is already set in
# the environment (e.g. from a manual $env:/export command), so this is
# safe to add without changing behavior for anyone already setting
# variables manually.
_ENV_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".env")
load_dotenv(_ENV_PATH)


def get_db_params(overrides: dict | None = None) -> dict:
    """Build a psycopg2.connect(**kwargs) dict.

    Precedence, highest first: environment variable (including one loaded
    from .env above) -> ``overrides`` dict (typically the ``db:`` section
    of a loaded YAML config, or Streamlit Secrets -- see
    app/services/engine.py) -> safe non-secret local defaults. The PostgreSQL
    password must be explicitly supplied.
    """
    overrides = overrides or {}
    password = os.environ.get("LEAKGUARD_DB_PASSWORD")
    if password is None:
        password = overrides.get("password")
    if not password:
        raise RuntimeError(
            "PostgreSQL password is not configured. Set "
            "LEAKGUARD_DB_PASSWORD in .env/environment variables, or provide "
            "the password through the configured Streamlit [postgres] secret."
        )

    return {
        "host": os.environ.get("LEAKGUARD_DB_HOST", overrides.get("host", "localhost")),
        "port": int(os.environ.get("LEAKGUARD_DB_PORT", overrides.get("port", 5432))),
        "user": os.environ.get("LEAKGUARD_DB_USER", overrides.get("user", "postgres")),
        "password": password,
        "dbname": os.environ.get("LEAKGUARD_DB_NAME", overrides.get("dbname", "leakguard")),
        "sslmode": os.environ.get("LEAKGUARD_DB_SSLMODE", overrides.get("sslmode", "prefer")),
    }
