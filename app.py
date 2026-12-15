import os
import pymysql
from flask import Flask, redirect, render_template, request, url_for

app = Flask(__name__)

DB_CONFIG = {
    "host": "127.0.0.1",
    "user": "soc_app",
    "password": "soc_pass_123",
    "database": "soc_tracker",
    "cursorclass": pymysql.cursors.DictCursor,
    "autocommit": False,
}


def get_conn():
    return pymysql.connect(**DB_CONFIG)


@app.route("/")
def index():
    status_filter = request.args.get("status", "").strip()
    severity_filter = request.args.get("severity", "").strip()
    search_q = request.args.get("q", "").strip()

    allowed_statuses = {"new", "triaged", "investigating", "contained", "resolved", "closed"}
    allowed_severities = {"low", "medium", "high", "critical"}

    where_clauses = []
    params = []

    if status_filter in allowed_statuses:
        where_clauses.append("a.status = %s")
        params.append(status_filter)

    if severity_filter in allowed_severities:
        where_clauses.append("a.severity = %s")
        params.append(severity_filter)

    if search_q:
        like_pat = f"%{search_q}%"
        where_clauses.append("(a.alert_uid LIKE %s OR dr.rule_name LIKE %s OR asg.hostname LIKE %s OR asg.ip_address LIKE %s)")
        params.extend([like_pat, like_pat, like_pat, like_pat])

    where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                f"""SELECT a.alert_id, a.alert_uid, a.severity, a.confidence, a.status, a.disposition, a.detected_at,
                          dr.rule_code, dr.rule_name, asg.hostname, asg.ip_address, an.full_name AS analyst_name
                   FROM alerts a
                   JOIN detection_rules dr ON a.rule_id = dr.rule_id
                   JOIN assets asg ON a.asset_id = asg.asset_id
                   LEFT JOIN analysts an ON a.assigned_analyst_id = an.analyst_id
                   {where_sql}
                   ORDER BY a.alert_id DESC
                   LIMIT 50""",
                params,
            )
            alerts = cur.fetchall()

            cur.execute("SELECT COUNT(*) AS cnt FROM v_open_high_severity_alerts")
            open_high_cnt = cur.fetchone()["cnt"]

            cur.execute("SELECT COUNT(*) AS cnt FROM v_active_incidents_summary")
            active_inc_cnt = cur.fetchone()["cnt"]

            cur.execute("SELECT COUNT(*) AS cnt FROM audit_logs")
            audit_cnt = cur.fetchone()["cnt"]

            cur.execute("SELECT * FROM v_active_incidents_summary ORDER BY incident_id DESC")
            incidents = cur.fetchall()

            cur.execute("SELECT incident_id, incident_code, title FROM incidents ORDER BY incident_id DESC")
            incident_options = cur.fetchall()

            cur.execute(
                """SELECT ev.evidence_id, ev.evidence_type, ev.ioc_value, ev.notes, ev.collected_at,
                          i.incident_code, a.alert_uid
                   FROM evidence_items ev
                   LEFT JOIN incidents i ON ev.incident_id = i.incident_id
                   LEFT JOIN alerts a ON ev.alert_id = a.alert_id
                   ORDER BY ev.evidence_id DESC LIMIT 15"""
            )
            evidence = cur.fetchall()

            cur.execute("SELECT audit_id, entity_type, entity_id, action_type, old_value, new_value, changed_at FROM audit_logs ORDER BY audit_id DESC LIMIT 15")
            audits = cur.fetchall()
    finally:
        conn.close()

    return render_template(
        "index.html",
        alerts=alerts,
        incidents=incidents,
        incident_options=incident_options,
        evidence=evidence,
        audits=audits,
        open_high_cnt=open_high_cnt,
        active_inc_cnt=active_inc_cnt,
        audit_cnt=audit_cnt,
        status_filter=status_filter,
        severity_filter=severity_filter,
        search_q=search_q,
    )


@app.route("/alerts/<int:alert_id>/update", methods=["POST"])
def update_alert(alert_id):
    new_status = request.form.get("status", "triaged")
    new_disposition = request.form.get("disposition", "undetermined")
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """UPDATE alerts
                   SET status = %s,
                       disposition = %s,
                       triaged_at = COALESCE(triaged_at, NOW()),
                       closed_at = CASE WHEN %s IN ("resolved", "closed") THEN COALESCE(closed_at, NOW()) ELSE closed_at END
                   WHERE alert_id = %s""",
                (new_status, new_disposition, new_status, alert_id),
            )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return redirect(url_for("index"))


@app.route("/alerts/<int:alert_id>/link-incident", methods=["POST"])
def link_incident(alert_id):
    incident_id = int(request.form.get("incident_id"))
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """INSERT IGNORE INTO incident_alerts (incident_id, alert_id, linked_by_analyst_id)
                   VALUES (%s, %s, 1)""",
                (incident_id, alert_id),
            )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return redirect(url_for("index"))


@app.route("/evidence/add", methods=["POST"])
def add_evidence():
    incident_id_raw = request.form.get("incident_id", "").strip()
    alert_id_raw = request.form.get("alert_id", "").strip()
    ev_type = request.form.get("evidence_type", "note").strip()
    ioc_val = request.form.get("ioc_value", "").strip()
    notes = request.form.get("notes", "").strip()

    incident_id = int(incident_id_raw) if incident_id_raw else None
    alert_id = int(alert_id_raw) if alert_id_raw else None

    if not ioc_val or (incident_id is None and alert_id is None):
        return redirect(url_for("index"))

    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """INSERT INTO evidence_items (incident_id, alert_id, submitted_by_analyst_id, evidence_type, ioc_value, notes)
                   VALUES (%s, %s, 1, %s, %s, %s)""",
                (incident_id, alert_id, ev_type, ioc_val, notes or None),
            )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return redirect(url_for("index"))


@app.route("/evidence/<int:evidence_id>/delete", methods=["POST"])
def delete_evidence(evidence_id):
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM evidence_items WHERE evidence_id = %s", (evidence_id,))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return redirect(url_for("index"))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="127.0.0.1", port=port, debug=True)
