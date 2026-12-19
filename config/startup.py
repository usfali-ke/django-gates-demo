"""Start-up work done once per pod, in the gunicorn master, before the workers fork."""

import time

from django.core.management import call_command
from django.db import connection, connections

# Any constant works as long as every pod uses the same one.
MIGRATE_LOCK_KEY = 7_321_004
LOCK_WAIT_SECONDS = 120


def _take_migration_lock(wait: float = LOCK_WAIT_SECONDS) -> None:
    """Wait for the PostgreSQL advisory lock that serialises migrations (see `migrate`)."""
    deadline = time.monotonic() + wait
    with connection.cursor() as cursor:
        while True:
            cursor.execute("SELECT pg_try_advisory_lock(%s)", [MIGRATE_LOCK_KEY])
            if cursor.fetchone()[0]:
                return
            if time.monotonic() > deadline:
                raise RuntimeError(f"another pod has held the migration lock for more than {wait:.0f}s")
            time.sleep(1)


def migrate() -> None:
    """Apply the migrations that are missing.

    On PostgreSQL several pods start together (the replicas, and a canary next to the stable
    ones) and Django's `migrate` is not safe to run concurrently: two of them race to create the
    same table and one crashes. A session advisory lock makes them take turns; the pod that
    waited finds nothing left to do. SQLite is a private file per pod, so there is nothing to
    serialise.

    Migrations must stay backward compatible for one release: while a canary migrates the schema,
    the stable pods of the previous version are still serving it.
    """
    try:
        if connection.vendor == "postgresql":
            _take_migration_lock()
        call_command("migrate", interactive=False, verbosity=1)
    finally:
        # Releases the lock, and leaves no open connection for the forked workers to inherit
        # (two processes sharing one database socket corrupt each other's traffic).
        connections.close_all()
