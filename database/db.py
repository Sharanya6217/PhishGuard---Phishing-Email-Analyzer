"""SQLite storage for analysis history.

The complete analysis is stored as JSON. The email body is stored ONLY when the user opts in.
Database file: phishguard.db in the project folder (git-ignored).
"""

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from analyzer.risk_scorer import CLASS_HIGH_RISK, CLASS_PHISHING, CLASS_SAFE, CLASS_SUSPICIOUS

DB_PATH = Path(__file__).resolve().parents[1] / "phishguard.db"

# Plain-language labels for indicator groups (used on the dashboard)
INSIGHT_GROUPS = {
    "Suspicious links": {"suspicious_url", "ip_url", "url_shortener", "insecure_http", "url_encoding"},
    "Sender impersonation": {"display_name_impersonation", "suspicious_sender_domain", "reply_to_mismatch",
                             "return_path_mismatch"},
    "Urgent or threatening wording": {"urgency_language"},
    "Requests for passwords or login details": {"credential_language"},
    "Payment or money-transfer requests": {"financial_language"},
    "Secrecy, rewards or gift card lures": {"social_engineering_language"},
    "Risky attachments": {"suspicious_attachment"},
    "Failed sender authentication": {"spf_fail", "dkim_fail", "dmarc_fail"},
}

SORT_ORDERS = {
    "Newest first": "analyzed_at DESC, rowid DESC",
    "Highest risk first": "risk_score DESC, analyzed_at DESC",
    "Lowest risk first": "risk_score ASC, analyzed_at DESC",
}


@contextmanager
def _conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _where(classification=None, since=None, search=None):
    """Build a WHERE clause from optional filters. Timestamps are 'YYYY-MM-DD HH:MM:SS' strings."""
    clauses, params = [], []
    if classification:
        clauses.append("classification = ?")
        params.append(classification)
    if since:
        clauses.append("analyzed_at >= ?")
        params.append(since)
    if search:
        clauses.append("(subject LIKE ? OR sender LIKE ?)")
        params += [f"%{search}%", f"%{search}%"]
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


def init_db():
    with _conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS analyses (
                id TEXT PRIMARY KEY,
                analyzed_at TEXT NOT NULL,
                source TEXT,
                subject TEXT,
                sender TEXT,
                classification TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                confidence TEXT,
                summary TEXT,
                indicator_keys TEXT,
                body_text TEXT,
                result_json TEXT NOT NULL
            )""")


def save_analysis(result, store_body=False):
    """Persist one analysis. The body is only written when store_body is True."""
    init_db()
    stored = {k: v for k, v in result.items() if k != "body_text"}
    keys = ",".join(sorted({i["key"] for i in result.get("indicators", [])}))
    with _conn() as conn:
        conn.execute(
            """INSERT OR REPLACE INTO analyses
               (id, analyzed_at, source, subject, sender, classification, risk_score, risk_level,
                confidence, summary, indicator_keys, body_text, result_json)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (result["id"], result["analyzed_at"], result.get("source"), result.get("subject", ""),
             result.get("sender", ""), result["classification"], int(result["risk_score"]),
             result["risk_level"], result.get("confidence", ""), result.get("summary", ""), keys,
             result.get("body_text") if store_body else None,
             json.dumps(stored, default=str, ensure_ascii=False)))


def list_analyses(search="", classification=None, since=None, order="Newest first", limit=None):
    init_db()
    where, params = _where(classification, since, search)
    sql = ("SELECT id, analyzed_at, source, subject, sender, classification, risk_score, risk_level, "
           "confidence, summary FROM analyses" + where
           + " ORDER BY " + SORT_ORDERS.get(order, SORT_ORDERS["Newest first"]))
    if limit:
        sql += " LIMIT ?"
        params.append(limit)
    with _conn() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def get_analysis(analysis_id):
    init_db()
    with _conn() as conn:
        row = conn.execute("SELECT result_json, body_text FROM analyses WHERE id = ?",
                           (analysis_id,)).fetchone()
    if row is None:
        return None
    result = json.loads(row["result_json"])
    result["body_text"] = row["body_text"]  # None when the user chose not to store bodies
    return result


def delete_analysis(analysis_id):
    init_db()
    with _conn() as conn:
        conn.execute("DELETE FROM analyses WHERE id = ?", (analysis_id,))


def clear_history():
    init_db()
    with _conn() as conn:
        conn.execute("DELETE FROM analyses")


def dashboard_stats(classification=None, since=None):
    init_db()
    where, params = _where(classification, since)
    with _conn() as conn:
        row = conn.execute(
            f"""SELECT COUNT(*) AS total,
                      COALESCE(SUM(CASE WHEN classification IN (?,?) THEN 1 ELSE 0 END), 0) AS phishing,
                      COALESCE(SUM(CASE WHEN classification = ? THEN 1 ELSE 0 END), 0) AS suspicious,
                      COALESCE(SUM(CASE WHEN classification = ? THEN 1 ELSE 0 END), 0) AS safe,
                      COALESCE(SUM(CASE WHEN risk_level = 'Critical' THEN 1 ELSE 0 END), 0) AS critical,
                      AVG(risk_score) AS avg_score
               FROM analyses{where}""",
            [CLASS_PHISHING, CLASS_HIGH_RISK, CLASS_SUSPICIOUS, CLASS_SAFE] + params).fetchone()
    return {
        "total": row["total"],
        "phishing": row["phishing"],
        "suspicious": row["suspicious"],
        "safe": row["safe"],
        "critical": row["critical"],
        "avg_score": round(row["avg_score"], 1) if row["avg_score"] is not None else None,
    }


def classification_counts(classification=None, since=None):
    init_db()
    where, params = _where(classification, since)
    counts = {label: 0 for label in (CLASS_SAFE, CLASS_SUSPICIOUS, CLASS_PHISHING, CLASS_HIGH_RISK)}
    with _conn() as conn:
        for r in conn.execute(f"SELECT classification, COUNT(*) AS n FROM analyses{where} "
                              f"GROUP BY classification", params):
            counts[r["classification"]] = r["n"]
    return counts


def risk_level_counts(classification=None, since=None):
    init_db()
    where, params = _where(classification, since)
    levels = {"Low": 0, "Moderate": 0, "High": 0, "Critical": 0}
    with _conn() as conn:
        for r in conn.execute(f"SELECT risk_level, COUNT(*) AS n FROM analyses{where} "
                              f"GROUP BY risk_level", params):
            levels[r["risk_level"]] = r["n"]
    return levels


def threat_insights(classification=None, since=None):
    """Return [(label, number of analyses containing that indicator group)], most frequent first."""
    init_db()
    where, params = _where(classification, since)
    with _conn() as conn:
        rows = conn.execute(f"SELECT indicator_keys FROM analyses{where}", params).fetchall()
    results = []
    for label, group in INSIGHT_GROUPS.items():
        count = sum(1 for r in rows if group & set((r["indicator_keys"] or "").split(",")))
        results.append((label, count))
    return sorted(results, key=lambda item: item[1], reverse=True)
