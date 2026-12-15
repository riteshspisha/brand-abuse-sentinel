"""The store structure a snapshot must have: schema v5, exactly.

`STRUCTURE_SHA256` is the sha256 of `canonical_structure()` over a database built by
`store.db.migrate()` at schema v5. A test rebuilds it from the migrations, so this
constant cannot drift from them silently. Any difference (an extra table, view, trigger,
index or `sqlite_stat*` table, or a changed column) refuses the snapshot.
"""

import hashlib
import json
import sqlite3

SCHEMA_VERSION = 5

STRUCTURE_SHA256 = "ba2aae89f6867e3a64f6e6741d9d618cb81e9e19a7003a2f324d761ec45fee67"

STRUCTURE_QUERY = "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name"


def canonical_structure(conn: sqlite3.Connection) -> str:
    rows = [list(r) for r in conn.execute(STRUCTURE_QUERY)]
    return json.dumps(rows, ensure_ascii=True, separators=(",", ":"))


def structure_sha256(conn: sqlite3.Connection) -> str:
    return hashlib.sha256(canonical_structure(conn).encode("ascii")).hexdigest()
