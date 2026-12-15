"""Values for dashboard search filters' suggestions.

A search filter is linked to a text column in each widget's resource. Its
suggestions come from a copy of those columns' distinct values, kept in the
DataStore database next to the tables they come from, in schema ``sse_search``
with a trigram index. DataPusher+ rebuilds a resource's table on every load,
so indexes on the table itself would not last; this copy does.

Each copy records the version of the table it was read from: the table's oid
and Postgres's count of rows written to it. A lookup that finds a copy missing
or out of date queues a refresh and answers from the old copy, or from the
table itself when there is none yet.
"""
import hashlib
import logging
import re
from datetime import datetime, timedelta

import ckan.plugins.toolkit as tk
from sqlalchemy import text

log = logging.getLogger(__name__)

SCHEMA = "sse_search"
MIN_TERM_CHARS = 3
MAX_TERM_CHARS = 200
MAX_SUGGESTIONS = 10
MAX_SOURCES = 20
# Values longer than this are notes or descriptions, not something to search for.
MAX_VALUE_CHARS = 500
# A queued refresh is not queued again for this long.
REFRESH_GRACE = timedelta(minutes=15)
REFRESH_TIMEOUT = 30 * 60

TEXT_TYPES = frozenset({"text", "varchar", "character varying", "char", "bpchar", "citext", "name"})
# Postgres spells sized types with their size, e.g. "character varying(20)".
_TYPE_SIZE_RE = re.compile(r"\(\d+\)$")

RESOURCE_ID_RE = re.compile(r"^[A-Za-z0-9-]{1,100}$")

_ready = False
_indexed = False


def is_text_type(datastore_type):
    return _TYPE_SIZE_RE.sub("", (datastore_type or "").lower()) in TEXT_TYPES


def _engine():
    from ckanext.datastore.backend.postgres import get_write_engine

    return get_write_engine()


def ensure_schema():
    """The schema and tables, created on first use in their own transaction,
    so a caller's rollback cannot undo them after they are marked ready."""
    global _ready
    if _ready:
        return
    with _engine().begin() as conn:
        _create_schema(conn)
    _ready = True


def _create_schema(conn):
    conn.execute(text("CREATE SCHEMA IF NOT EXISTS {}".format(SCHEMA)))
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS {s}.source (
            resource_id text NOT NULL,
            column_name text NOT NULL,
            version text,
            refreshed_at timestamp,
            queued_at timestamp,
            value_count integer,
            PRIMARY KEY (resource_id, column_name)
        )""".format(s=SCHEMA)))
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS {s}.value (
            resource_id text NOT NULL,
            column_name text NOT NULL,
            value text NOT NULL
        )""".format(s=SCHEMA)))
    conn.execute(text(
        "CREATE INDEX IF NOT EXISTS value_source ON {s}.value (resource_id, column_name)".format(s=SCHEMA)
    ))


def ensure_trigram_index():
    """The trigram index on the copied values. Built by the refresh job, never
    in a request: on a few million values it takes seconds."""
    global _indexed
    if _indexed:
        return
    with _engine().begin() as conn:
        if not _ensure_trgm(conn):
            return
        conn.execute(text(
            "CREATE INDEX IF NOT EXISTS value_trgm ON {s}.value USING gin (value gin_trgm_ops)".format(s=SCHEMA)
        ))
    _indexed = True


def _ensure_trgm(conn):
    """pg_trgm, which the DataStore user may not be allowed to create.

    Without it lookups still work, scanning the copied values instead of using
    the trigram index. Enable it once as a superuser:
    ``CREATE EXTENSION pg_trgm;`` in the DataStore database.
    """
    if conn.execute(text("SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm'")).fetchone():
        return True
    savepoint = conn.begin_nested()
    try:
        conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
        savepoint.commit()
        return True
    except Exception:
        savepoint.rollback()
        log.warning("pg_trgm is not enabled in the DataStore database and could not be created: "
                    "search filter suggestions work, without the trigram index")
        return False


def _ident(name):
    # Colons are escaped so text() does not read ":name" as a bind parameter.
    return '"{}"'.format(name.replace('"', '""').replace(":", "\\:"))


def _table(resource_id):
    if not RESOURCE_ID_RE.match(resource_id or ""):
        raise tk.ValidationError({"resource_id": ["is not a valid resource id"]})
    return '"{}"'.format(resource_id)


def table_version(conn, resource_id):
    """The table's oid and rows written to it, or None when it has no table."""
    row = conn.execute(text("""
        SELECT c.oid::text || ':' || COALESCE(s.n_tup_ins + s.n_tup_upd + s.n_tup_del, 0)::text
        FROM pg_class c
        LEFT JOIN pg_stat_all_tables s ON s.relid = c.oid
        WHERE c.relname = :rid AND c.relnamespace = 'public'::regnamespace AND c.relkind = 'r'
    """), {"rid": resource_id}).fetchone()
    return row[0] if row else None


def _column_type(conn, resource_id, column):
    row = conn.execute(text("""
        SELECT format_type(a.atttypid, a.atttypmod)
        FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
        WHERE c.relname = :rid AND c.relnamespace = 'public'::regnamespace
          AND a.attname = :col AND a.attnum > 0 AND NOT a.attisdropped
    """), {"rid": resource_id, "col": column}).fetchone()
    return row[0] if row else None


def _job_id(resource_id, column):
    digest = hashlib.sha1("{}\n{}".format(resource_id, column).encode("utf8")).hexdigest()[:16]
    return "sse-search-values-{}".format(digest)


def mark_queued(conn, resource_id, column, force=False):
    """Record that a refresh is due, unless one was queued recently.

    Returns whether to queue it. The caller queues it with ``enqueue`` once
    its transaction has committed, so the job always sees the mark.
    """
    now = datetime.utcnow()
    row = conn.execute(text(
        "SELECT queued_at FROM {s}.source WHERE resource_id = :r AND column_name = :c".format(s=SCHEMA)
    ), {"r": resource_id, "c": column}).fetchone()
    if row and row[0] and not force and now - row[0] < REFRESH_GRACE:
        return False
    conn.execute(text("""
        INSERT INTO {s}.source (resource_id, column_name, queued_at) VALUES (:r, :c, :now)
        ON CONFLICT (resource_id, column_name) DO UPDATE SET queued_at = :now
    """.format(s=SCHEMA)), {"r": resource_id, "c": column, "now": now})
    return True


def enqueue(pairs):
    """Queue refreshes. Never raises: a refresh that cannot be queued has its
    mark cleared, so the next search or save queues it again."""
    for resource_id, column in pairs:
        try:
            tk.enqueue_job(
                refresh, [resource_id, column],
                title="Search filter values of {} {}".format(resource_id, column),
                rq_kwargs={"timeout": REFRESH_TIMEOUT, "job_id": _job_id(resource_id, column)},
            )
        except Exception:
            log.exception("Queuing search filter values of %s %s failed", resource_id, column)
            _release_mark(resource_id, column)


def _release_mark(resource_id, column):
    try:
        with _engine().begin() as conn:
            conn.execute(text(
                "UPDATE {s}.source SET queued_at = NULL WHERE resource_id = :r AND column_name = :c".format(s=SCHEMA)
            ), {"r": resource_id, "c": column})
    except Exception:
        log.exception("Clearing the queue mark of %s %s failed", resource_id, column)


def refresh(resource_id, column):
    """Job: copy a column's distinct values. Readers keep the old copy until it commits."""
    ensure_schema()
    ensure_trigram_index()
    if not _readable(resource_id):
        # Made private, restricted or deleted since this was queued.
        drop_resource(resource_id)
        return
    with _engine().begin() as conn:
        version = table_version(conn, resource_id)
        current = conn.execute(text(
            "SELECT version, refreshed_at FROM {s}.source WHERE resource_id = :r AND column_name = :c".format(s=SCHEMA)
        ), {"r": resource_id, "c": column}).fetchone()
        if version is not None and current and current[0] == version and current[1] is not None:
            # Queued for a change that left the table as it was, e.g. a metadata edit.
            conn.execute(text(
                "UPDATE {s}.source SET queued_at = NULL WHERE resource_id = :r AND column_name = :c".format(s=SCHEMA)
            ), {"r": resource_id, "c": column})
            return
        if version is None or _column_type(conn, resource_id, column) is None:
            conn.execute(text("DELETE FROM {s}.value WHERE resource_id = :r AND column_name = :c".format(s=SCHEMA)),
                         {"r": resource_id, "c": column})
            conn.execute(text("DELETE FROM {s}.source WHERE resource_id = :r AND column_name = :c".format(s=SCHEMA)),
                         {"r": resource_id, "c": column})
            return
        conn.execute(text("DELETE FROM {s}.value WHERE resource_id = :r AND column_name = :c".format(s=SCHEMA)),
                     {"r": resource_id, "c": column})
        col = _ident(column)
        result = conn.execute(text("""
            INSERT INTO {s}.value (resource_id, column_name, value)
            SELECT DISTINCT :r, :c, {col}::text FROM {t}
            WHERE {col} IS NOT NULL AND {col}::text <> '' AND length({col}::text) <= :maxlen
        """.format(s=SCHEMA, col=col, t=_table(resource_id))), {"r": resource_id, "c": column, "maxlen": MAX_VALUE_CHARS})
        conn.execute(text("""
            INSERT INTO {s}.source (resource_id, column_name, version, refreshed_at, value_count)
            VALUES (:r, :c, :v, :now, :n)
            ON CONFLICT (resource_id, column_name) DO UPDATE
            SET version = :v, refreshed_at = :now, value_count = :n, queued_at = NULL
        """.format(s=SCHEMA)), {"r": resource_id, "c": column, "v": version, "now": datetime.utcnow(), "n": result.rowcount})
        log.info("Search filter values of %s %s: %s", resource_id, column, result.rowcount)


def _readable(resource_id):
    """Whether every signed-in user may read the resource's data now."""
    from ckan import model
    from .dashboards import eligible_package

    resource = model.Resource.get(resource_id)
    return bool(resource and resource.state == "active" and eligible_package(resource.package))


def drop_resource(resource_id):
    """Job: forget every copy taken from a resource."""
    with _engine().begin() as conn:
        ensure_schema()
        for table in ("value", "source"):
            conn.execute(text("DELETE FROM {s}.{t} WHERE resource_id = :r".format(s=SCHEMA, t=table)),
                         {"r": resource_id})
    log.info("Search filter values of %s removed", resource_id)


def _copied_columns(resource_id):
    """Columns of a resource that have a copy: one indexed lookup."""
    with _engine().begin() as conn:
        ensure_schema()
        return [r[0] for r in conn.execute(text(
            "SELECT column_name FROM {s}.source WHERE resource_id = :r".format(s=SCHEMA)
        ), {"r": resource_id})]


def resource_changed(resource_id, readable):
    """A resource was updated: refresh its copies, or remove them when its data
    is no longer readable by every signed-in user. Never raises.

    DataPusher+ loads in the background, so this can run before the new data
    is in. Searches still compare versions and catch up after the load.
    """
    try:
        columns = _copied_columns(resource_id)
        if not columns:
            return
        if not readable:
            resource_removed(resource_id)
            return
        due = []
        with _engine().begin() as conn:
            for column in columns:
                if mark_queued(conn, resource_id, column):
                    due.append((resource_id, column))
        enqueue(due)
    except Exception:
        log.exception("Refreshing search filter values of %s failed", resource_id)


def resource_removed(resource_id):
    """A resource was deleted or its data is no longer readable by every
    signed-in user: its copies are removed in the background. Never raises."""
    try:
        if not _copied_columns(resource_id):
            return
        tk.enqueue_job(
            drop_resource, [resource_id],
            title="Remove search filter values of {}".format(resource_id),
            rq_kwargs={"timeout": REFRESH_TIMEOUT, "job_id": "sse-search-drop-{}".format(
                hashlib.sha1(resource_id.encode("utf8")).hexdigest()[:16])},
        )
    except Exception:
        log.exception("Removing search filter values of %s failed", resource_id)


def linked_sources(config):
    """(resource_id, column) pairs each search filter in a config is linked to."""
    search_ids = {
        f.get("id") for f in (config or {}).get("filters") or []
        if isinstance(f, dict) and f.get("type") == "search"
    }
    out = {fid: set() for fid in search_ids}
    if not search_ids:
        return out

    def take(item):
        bindings = item.get("filter_bindings") or {}
        if not isinstance(bindings, dict):
            return
        for fid, column in bindings.items():
            if fid in search_ids and isinstance(column, str) and item.get("resource_id"):
                out[fid].add((item["resource_id"], column))

    for row in (config or {}).get("rows") or []:
        for cell in (row or {}).get("cells") or []:
            if not isinstance(cell, dict):
                continue
            if cell.get("type") in ("chart", "kpi"):
                take(cell)
            elif cell.get("type") == "map":
                for layer in cell.get("layers") or []:
                    if isinstance(layer, dict) and layer.get("kind") in ("points", "shapes"):
                        take(layer)
    return out


def sync_config(config):
    """Queue copies for every column a config's search filters are linked to."""
    pairs = set().union(*linked_sources(config).values()) if config else set()
    if not pairs:
        return
    try:
        due = []
        with _engine().begin() as conn:
            ensure_schema()
            for resource_id, column in sorted(pairs):
                current = conn.execute(text(
                    "SELECT version FROM {s}.source WHERE resource_id = :r AND column_name = :c".format(s=SCHEMA)
                ), {"r": resource_id, "c": column}).fetchone()
                if not current or current[0] != table_version(conn, resource_id):
                    if mark_queued(conn, resource_id, column):
                        due.append((resource_id, column))
        enqueue(due)
    except Exception:
        # Saving a dashboard never fails because its suggestions could not be queued.
        log.exception("Queuing search filter values failed")


def _first_values(conn, copied, params):
    """The first values of each column, without searching."""
    parts = []
    for i, (resource_id, column) in enumerate(copied):
        params["r{}".format(i)] = resource_id
        params["c{}".format(i)] = column
        parts.append("""
            (SELECT value AS v FROM {s}.value
             WHERE resource_id = :r{i} AND column_name = :c{i} LIMIT :limit)""".format(s=SCHEMA, i=i))
    sql = "SELECT v FROM ({union}) u GROUP BY v ORDER BY v LIMIT :limit".format(union=" UNION ALL ".join(parts))
    return [r[0] for r in conn.execute(text(sql), params)]


def _escape_like(term):
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def suggest(sources, term):
    """Up to ten distinct values containing the term, from these columns.

    ``sources`` are checked (resource_id, column) pairs of text columns.
    Values that start with the term come first. An empty term gives the
    first values found, so viewers see what the columns hold.

    Only copies are read, never the DataStore tables: a column without one
    yet is left out and ``preparing`` is set, while its copy is made in the
    background. Returns ``{"values": [...], "preparing": bool}``.
    """
    pattern = "%{}%".format(_escape_like(term))
    prefix = "{}%".format(_escape_like(term))
    copied, pending, due = [], [], []
    with _engine().begin() as conn:
        ensure_schema()
        for resource_id, column in sources:
            if not is_text_type(_column_type(conn, resource_id, column)):
                continue
            row = conn.execute(text(
                "SELECT version, refreshed_at FROM {s}.source WHERE resource_id = :r AND column_name = :c".format(s=SCHEMA)
            ), {"r": resource_id, "c": column}).fetchone()
            version = table_version(conn, resource_id)
            if version is None:
                continue
            if (not row or row[0] != version) and mark_queued(conn, resource_id, column):
                due.append((resource_id, column))
            # A copy that is out of date still answers until the new one is ready.
            if row and row[1] is not None:
                copied.append((resource_id, column))
            else:
                pending.append((resource_id, column))
    enqueue(due)
    preparing = bool(pending)
    if not copied:
        return {"values": [], "preparing": preparing}

    with _engine().begin() as conn:
        parts, params = [], {"pattern": pattern, "prefix": prefix, "limit": MAX_SUGGESTIONS}
        if not term:
            return {"values": _first_values(conn, copied, params), "preparing": preparing}
        keys = []
        for i, (resource_id, column) in enumerate(copied):
            params["r{}".format(i)] = resource_id
            params["c{}".format(i)] = column
            keys.append("(:r{0}, :c{0})".format(i))
        # Values that start with the term separately, so many values that
        # merely contain it cannot crowd them out.
        for like in (":prefix", ":pattern"):
            parts.append("""
                (SELECT value AS v FROM {s}.value
                 WHERE (resource_id, column_name) IN ({keys}) AND value ILIKE {like}
                 LIMIT 200)""".format(s=SCHEMA, keys=", ".join(keys), like=like))
        sql = """
            SELECT v FROM ({union}) u GROUP BY v
            ORDER BY (v ILIKE :prefix) DESC, length(v), v
            LIMIT :limit
        """.format(union=" UNION ALL ".join(parts))
        return {"values": [r[0] for r in conn.execute(text(sql), params)], "preparing": preparing}
