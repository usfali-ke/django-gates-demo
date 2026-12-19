from unittest import mock

import pytest

from config import startup


def _cursor(results):
    cur = mock.MagicMock()
    cur.__enter__.return_value = cur
    cur.fetchone.side_effect = [(r,) for r in results]
    return cur


def test_sqlite_migrates_without_a_lock():
    with mock.patch.object(startup, "connection", mock.MagicMock(vendor="sqlite")), \
            mock.patch.object(startup, "call_command") as cc, mock.patch.object(startup, "connections") as conns:
        startup.migrate()
    cc.assert_called_once_with("migrate", interactive=False, verbosity=1)
    conns.close_all.assert_called_once()


def test_postgres_takes_the_lock_and_closes_connections():
    cur = _cursor([True])
    fake = mock.MagicMock(vendor="postgresql")
    fake.cursor.return_value = cur
    with mock.patch.object(startup, "connection", fake), mock.patch.object(startup, "call_command") as cc, \
            mock.patch.object(startup, "connections") as conns:
        startup.migrate()
    cur.execute.assert_called_once_with("SELECT pg_try_advisory_lock(%s)", [startup.MIGRATE_LOCK_KEY])
    cc.assert_called_once()
    conns.close_all.assert_called_once()


def test_waits_for_another_pod_then_proceeds():
    cur = _cursor([False, False, True])
    fake = mock.MagicMock()
    fake.cursor.return_value = cur
    with mock.patch.object(startup, "connection", fake), mock.patch.object(startup.time, "sleep") as sl:
        startup._take_migration_lock()
    assert sl.call_count == 2


def test_gives_up_when_the_lock_is_never_released():
    cur = _cursor([False])
    fake = mock.MagicMock()
    fake.cursor.return_value = cur
    with mock.patch.object(startup, "connection", fake), mock.patch.object(startup.time, "sleep"):
        with pytest.raises(RuntimeError, match="migration lock"):
            startup._take_migration_lock(wait=-1)


def test_connections_close_even_when_migrate_fails():
    with mock.patch.object(startup, "connection", mock.MagicMock(vendor="sqlite")), \
            mock.patch.object(startup, "call_command", side_effect=RuntimeError("boom")), \
            mock.patch.object(startup, "connections") as conns:
        with pytest.raises(RuntimeError):
            startup.migrate()
    conns.close_all.assert_called_once()
