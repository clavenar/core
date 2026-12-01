"""Read the host's reservation ledger after a leased broker exits."""

from contextlib import closing
import sqlite3


def accounting(path, machine_id, session, journal_id=None):
    if journal_id is not None:
        info = path.stat()
        if [info.st_dev, info.st_ino] != journal_id:
            raise ValueError("the service journal identity changed")
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        with db:
            db.execute("BEGIN")
            row = db.execute("SELECT session_id FROM machine_leases WHERE machine_id = ?", (machine_id,)).fetchone()
            if row is None or (session is not None and row != (session,)):
                raise ValueError("service journal does not belong to the recorded machine")
            session, = row
            total, denied, pending = db.execute("""
                SELECT count(*), count(*) FILTER (WHERE state='denied'),
                       count(*) FILTER (WHERE state='in_flight')
                FROM requests WHERE session_id=?
            """, (session,)).fetchone()
            reserved_units, reserved_calls = db.execute("""
                SELECT coalesce(sum(max_units) FILTER (WHERE m.request_id IS NULL), 0),
                       coalesce(sum(max_units) FILTER (WHERE m.request_id IS NOT NULL), 0)
                FROM requests r LEFT JOIN mcp_calls m USING (session_id, request_id)
                WHERE r.session_id=? AND state='in_flight'
            """, (session,)).fetchone()
            prompt, generated = db.execute("""
                SELECT coalesce(sum(prompt_tokens), 0), coalesce(sum(generation_tokens), 0)
                FROM token_usage WHERE session_id=?
            """, (session,)).fetchone()
            calls, = db.execute("""
                SELECT coalesce(sum(used_units), 0) FROM mcp_calls JOIN requests USING (session_id, request_id)
                WHERE session_id=?
            """, (session,)).fetchone()
    return {"broker_session": session, "outcome": "pending-reconciliation" if pending else "settled", "requests": total, "denied": denied, "in_flight": pending, "reserved_units": reserved_units,
            "reserved_tool_calls": reserved_calls,
            "prompt_tokens": prompt, "generation_tokens": generated, "tool_calls": calls}
