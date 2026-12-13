# The database connection: a small pool, instead of a fresh TLS handshake on every request.

import atexit
import os

from psycopg.rows import namedtuple_row
from psycopg_pool import ConnectionPool

DATABASE_URL = os.environ["DATABASE_URL"]
# Times are shown in Dutch time; the database runs on UTC.
TIMEZONE = "Europe/Amsterdam"

# Made at the first query, not at import: otherwise its thread outlives a process that stops on a config check (MIT-23).
_pool = None


def _get_pool():
    global _pool
    if _pool is None:
        # At most 4: the threads per worker (app/Dockerfile). check tests a connection before lending it, so after a
        # restart of the database a dead one is replaced instead of giving a visitor a 500.
        _pool = ConnectionPool(
            DATABASE_URL,
            min_size=1,
            max_size=4,
            check=ConnectionPool.check_connection,
            kwargs={"autocommit": True, "row_factory": namedtuple_row, "options": f"-c TimeZone={TIMEZONE}"},
        )
        # Closed when the worker exits, while Python still runs. Otherwise its __del__ closes it during the shutdown of
        # the interpreter, joining its threads fails there, and every deploy left two tracebacks (seen on 10-12-2026).
        atexit.register(_pool.close)
    return _pool


# One SQL statement, on a connection borrowed from the pool and returned right after.
def query(sql, params=(), one=False):
    with _get_pool().connection() as conn:
        cur = conn.execute(sql, params)
        rows = cur.fetchall() if cur.description else []
    return (rows[0] if rows else None) if one else rows
