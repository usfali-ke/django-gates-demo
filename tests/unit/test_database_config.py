from pathlib import Path

import pytest
from django.core.exceptions import ImproperlyConfigured

from config.settings import database_config

PG = {"DJANGO_DB_HOST": "pg.svc", "DJANGO_DB_NAME": "app", "DJANGO_DB_USER": "u", "DJANGO_DB_PASSWORD": "p"}
BASE = Path("/srv/app")


def test_host_selects_postgres():
    cfg = database_config(PG, False, BASE)
    assert cfg["ENGINE"] == "django.db.backends.postgresql"
    assert (cfg["HOST"], cfg["PORT"], cfg["NAME"], cfg["USER"]) == ("pg.svc", "5432", "app", "u")
    assert cfg["CONN_HEALTH_CHECKS"] is True
    assert cfg["OPTIONS"]["connect_timeout"] == 5


def test_postgres_wins_over_a_sqlite_path():
    assert database_config({**PG, "DJANGO_DB_PATH": "/x.db"}, True, BASE)["ENGINE"].endswith("postgresql")


@pytest.mark.parametrize("missing", ["DJANGO_DB_NAME", "DJANGO_DB_USER", "DJANGO_DB_PASSWORD"])
def test_host_without_credentials_refuses(missing):
    env = {k: v for k, v in PG.items() if k != missing}
    with pytest.raises(ImproperlyConfigured, match=missing):
        database_config(env, False, BASE)


def test_no_database_refuses_outside_debug():
    with pytest.raises(ImproperlyConfigured):
        database_config({}, False, BASE)


def test_sqlite_only_when_explicit_or_debug():
    assert database_config({"DJANGO_DB_PATH": ":memory:"}, False, BASE)["NAME"] == ":memory:"
    assert database_config({}, True, BASE)["NAME"] == str(BASE / "db.sqlite3")
