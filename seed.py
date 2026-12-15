import pymysql

DB_CONFIG = {
    "host": "127.0.0.1",
    "user": "soc_app",
    "password": "soc_pass_123",
    "database": "soc_tracker",
    "autocommit": False,
}


def seed():
    conn = pymysql.connect(**DB_CONFIG)
    try:
        with conn.cursor() as cur:
            cur.executemany(
                """INSERT IGNORE INTO analysts (analyst_id, full_name, email, soc_tier, is_active)
                   VALUES (%s, %s, %s, %s, %s)""",
                [
                    (1, "Aarav Nair", "aarav.nair@soc.local", 1, 1),
                    (2, "Meera Krishnan", "meera.k@soc.local", 2, 1),
                    (3, "Rohan Verma", "rohan.v@soc.local", 3, 1),
                ],
            )

            cur.executemany(
                """INSERT IGNORE INTO assets (asset_id, hostname, ip_address, asset_type, criticality)
                   VALUES (%s, %s, %s, %s, %s)""",
                [
                    (1, "auth-gw-01", "10.10.1.10", "server", "critical"),
                    (2, "db-prod-01", "10.10.2.20", "database", "critical"),
                    (3, "wkstn-fin-14", "10.10.5.114", "workstation", "medium"),
                    (4, "fw-edge-01", "10.10.0.1", "firewall", "high"),
                    (5, "app-node-02", "10.10.3.12", "cloud_host", "high"),
                ],
            )

            cur.executemany(
                """INSERT IGNORE INTO users (user_id, username, department, account_status)
                   VALUES (%s, %s, %s, %s)""",
                [
                    (1, "jsingh", "finance", "active"),
                    (2, "svc_backup", "it_ops", "active"),
                    (3, "kmenon", "engineering", "locked"),
                    (4, "rsharma", "hr", "active"),
                ],
            )

            cur.executemany(
                """INSERT IGNORE INTO detection_rules (rule_id, rule_code, rule_name, category, default_severity, is_enabled)
                   VALUES (%s, %s, %s, %s, %s, %s)""",
                [
                    (1, "RULE-AUTH-001", "Repeated SSH Brute Force Attempts", "authentication", "high", 1),
                    (2, "RULE-NET-004", "External Port Scan Detected", "network", "medium", 1),
                    (3, "RULE-DB-009", "Unusual Bulk Query / Exfiltration", "data_access", "critical", 1),
                    (4, "RULE-END-012", "Suspicious PowerShell / Script Execution", "endpoint", "high", 1),
                ],
            )

            cur.executemany(
                """INSERT IGNORE INTO incidents
                   (incident_id, incident_code, title, severity, status, assigned_analyst_id, detected_at, triaged_at, contained_at, resolved_at, summary)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                [
                    (1, "INC-2026-001", "Brute Force Campaign on Auth Gateway", "high", "investigating", 2,
                     "2026-12-14 08:30:00", "2026-12-14 08:45:00", None, None, "Sustained SSH login failures from external subnet"),
                    (2, "INC-2026-002", "High-Volume Query Spike on Prod DB", "critical", "contained", 3,
                     "2026-12-14 10:00:00", "2026-12-14 10:12:00", "2026-12-14 10:40:00", None, "Isolated suspicious session and revoked token"),
                    (3, "INC-2026-003", "Endpoint Script Alert Triage", "medium", "resolved", 1,
                     "2026-12-14 07:00:00", "2026-12-14 07:15:00", "2026-12-14 07:35:00", "2026-12-14 08:00:00", "Verified benign IT maintenance automation"),
                ],
            )

            alerts_rows = []
            severities = ["low", "medium", "high", "critical"]
            statuses = ["new", "triaged", "investigating", "contained", "resolved", "closed"]
            dispositions = ["undetermined", "true_positive", "false_positive", "benign_positive"]
            for i in range(1, 25):
                uid = f"ALT-2026-{i:03d}"
                rule_id = (i % 4) + 1
                asset_id = (i % 5) + 1
                user_id = (i % 4) + 1 if i % 3 != 0 else None
                analyst_id = (i % 3) + 1
                sev = severities[i % 4]
                conf = 45 + ((i * 7) % 55)
                st = statuses[i % len(statuses)]
                disp = dispositions[i % len(dispositions)]
                detected = f"2026-12-14 11:{(i % 50):02d}:00"
                triaged = f"2026-12-14 11:{min((i % 50) + 8, 59):02d}:00" if st != "new" else None
                closed = f"2026-12-14 12:{(i % 45):02d}:00" if st in ("resolved", "closed") else None
                details = f"Simulated telemetry #{i} for rule {rule_id} on asset {asset_id}"
                alerts_rows.append((uid, rule_id, asset_id, user_id, analyst_id, sev, conf, st, disp, detected, triaged, closed, details))

            cur.executemany(
                """INSERT IGNORE INTO alerts
                   (alert_uid, rule_id, asset_id, user_id, assigned_analyst_id, severity, confidence, status, disposition, detected_at, triaged_at, closed_at, raw_details)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                alerts_rows,
            )

            cur.execute("SELECT alert_id FROM alerts ORDER BY alert_id LIMIT 6")
            alert_ids = [r[0] for r in cur.fetchall()]
            for idx, aid in enumerate(alert_ids):
                inc_id = (idx % 3) + 1
                analyst_id = (idx % 3) + 1
                cur.execute(
                    """INSERT IGNORE INTO incident_alerts (incident_id, alert_id, linked_by_analyst_id)
                       VALUES (%s, %s, %s)""",
                    (inc_id, aid, analyst_id),
                )

            if alert_ids:
                cur.execute("SELECT COUNT(*) FROM evidence_items")
                if cur.fetchone()[0] == 0:
                    cur.executemany(
                        """INSERT INTO evidence_items (incident_id, alert_id, submitted_by_analyst_id, evidence_type, ioc_value, notes)
                           VALUES (%s, %s, %s, %s, %s, %s)""",
                        [
                            (1, alert_ids[0], 2, "ip", "203.0.113.45", "Repeat brute-force source IP"),
                            (2, alert_ids[1], 3, "log_snippet", "SELECT * FROM users_pii WHERE 1=1", "Flagged bulk query"),
                        ],
                    )

        conn.commit()
        print("Seeded soc_tracker successfully.")
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


if __name__ == "__main__":
    seed()
