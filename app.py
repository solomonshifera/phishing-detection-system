import csv
from datetime import datetime
import io
import json
import os
import re
from flask import Flask, jsonify, make_response, redirect, render_template, request, url_for

from db import close_db, get_db, init_db
from detector import analyze_url

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-change-in-prod")
app.teardown_appcontext(close_db)

# Initialize database schema for Gunicorn / Render (where __main__ does not run)
try:
    with app.app_context():
        init_db()
except Exception as exc:
    app.logger.warning("init_db() on startup skipped/failed: %s", exc)


def get_blocklist_set():
    db = get_db()
    rows = db.execute("SELECT domain FROM blocklist").fetchall()
    return {row["domain"] for row in rows}


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    error = None

    if request.method == "POST":
        user_url = request.form.get("url", "").strip()
        if not user_url or not re.search(r"[a-zA-Z0-9]", user_url):
            error = "Please enter a valid website URL."
        else:
            result = analyze_url(user_url, custom_blocklist=get_blocklist_set())
            db = get_db()
            db.execute(
                """
                INSERT INTO scans (url, status, risk_score, indicators, breakdown, scanned_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    result["url"],
                    result["status"],
                    result["risk_score"],
                    " | ".join(result["indicators"]),
                    json.dumps(result["breakdown"]),
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                ),
            )
            db.commit()

    status_filter = request.args.get("status", "All")
    search_query = request.args.get("q", "").strip()

    db = get_db()
    stats_rows = db.execute(
        "SELECT status, COUNT(*) AS cnt FROM scans GROUP BY status"
    ).fetchall()
    counts = {row["status"]: row["cnt"] for row in stats_rows}
    stats = {
        "total": sum(counts.values()),
        "safe": counts.get("Likely Safe", 0),
        "risky": counts.get("Potentially Risky", 0),
        "suspicious": counts.get("Suspicious", 0),
    }

    sql = "SELECT * FROM scans WHERE 1=1"
    params = []
    if status_filter in ("Likely Safe", "Potentially Risky", "Suspicious"):
        sql += " AND status = ?"
        params.append(status_filter)
    if search_query:
        sql += " AND url LIKE ?"
        params.append(f"%{search_query}%")
    sql += " ORDER BY id DESC LIMIT 50"

    history_rows = db.execute(sql, params).fetchall()
    history = []
    for row in history_rows:
        item = dict(row)
        try:
            item["breakdown_list"] = json.loads(row["breakdown"] or "[]")
        except json.JSONDecodeError:
            item["breakdown_list"] = []
        history.append(item)

    blocklist = db.execute("SELECT * FROM blocklist ORDER BY id DESC").fetchall()

    return render_template(
        "index.html",
        result=result,
        error=error,
        history=history,
        stats=stats,
        status_filter=status_filter,
        search_query=search_query,
        blocklist=blocklist,
    )


@app.route("/api/scan", methods=["POST"])
def api_scan():
    payload = request.get_json(silent=True) or {}
    raw_url = (payload.get("url") or "").strip()
    if not raw_url or not re.search(r"[a-zA-Z0-9]", raw_url):
        return jsonify({"error": "Please provide a valid 'url' in JSON body."}), 400

    result = analyze_url(raw_url, custom_blocklist=get_blocklist_set())
    db = get_db()
    db.execute(
        """
        INSERT INTO scans (url, status, risk_score, indicators, breakdown, scanned_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            result["url"],
            result["status"],
            result["risk_score"],
            " | ".join(result["indicators"]),
            json.dumps(result["breakdown"]),
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ),
    )
    db.commit()
    return jsonify(result), 200


@app.route("/export.csv")
def export_csv():
    db = get_db()
    rows = db.execute(
        "SELECT id, scanned_at, url, status, risk_score, indicators FROM scans ORDER BY id DESC"
    ).fetchall()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "scanned_at", "url", "status", "risk_score", "indicators"])
    for r in rows:
        writer.writerow([r["id"], r["scanned_at"], r["url"], r["status"], r["risk_score"], r["indicators"]])

    resp = make_response(buf.getvalue())
    resp.headers["Content-Type"] = "text/csv; charset=utf-8"
    resp.headers["Content-Disposition"] = "attachment; filename=scan_history.csv"
    return resp


@app.route("/blocklist/add", methods=["POST"])
def add_blocklist():
    domain = (request.form.get("domain") or "").strip().lower()
    domain = domain.replace("https://", "").replace("http://", "").split("/")[0]
    if domain:
        db = get_db()
        db.execute(
            "INSERT OR IGNORE INTO blocklist (domain, added_at) VALUES (?, ?)",
            (domain, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        )
        db.commit()
    return redirect(url_for("index"))


@app.route("/blocklist/delete/<int:item_id>", methods=["POST"])
def delete_blocklist(item_id):
    db = get_db()
    db.execute("DELETE FROM blocklist WHERE id = ?", (item_id,))
    db.commit()
    return redirect(url_for("index"))


@app.route("/clear", methods=["POST"])
def clear_history():
    db = get_db()
    db.execute("DELETE FROM scans")
    db.commit()
    return redirect(url_for("index"))


if __name__ == "__main__":
    init_db()
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
