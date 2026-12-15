# SOC Alert & Incident Tracker

A relational database and Flask triage web application built on **Arch Linux** with **MariaDB**, **Python**, **PyMySQL**, and **HTML/CSS**.

## Database Architecture (`soc_tracker`)
- **Easy Tables:** `analysts`, `assets`, `users`, `detection_rules`
- **Complex Tables:** `incidents`, `alerts`, `audit_logs`
- **Normal Tables:** `incident_alerts`, `evidence_items`
- **Triggers & Views:** `trg_ev_target_insert`, `trg_alerts_after_update`, `trg_incidents_after_update`, `v_open_high_severity_alerts`, `v_active_incidents_summary`, `v_rule_disposition_metrics`

## Entity-Relationship (ER) Diagram

```mermaid
erDiagram
    ANALYSTS ||--o{ ALERTS : "assigned_analyst_id"
    ANALYSTS ||--o{ INCIDENTS : "assigned_analyst_id"
    ANALYSTS ||--o{ INCIDENT_ALERTS : "linked_by_analyst_id"
    ANALYSTS ||--o{ EVIDENCE_ITEMS : "submitted_by_analyst_id"

    ASSETS ||--o{ ALERTS : "asset_id"
    USERS ||--o{ ALERTS : "user_id"
    DETECTION_RULES ||--o{ ALERTS : "rule_id"

    INCIDENTS ||--o{ INCIDENT_ALERTS : "incident_id"
    ALERTS ||--o{ INCIDENT_ALERTS : "alert_id"

    INCIDENTS ||--o{ EVIDENCE_ITEMS : "incident_id"
    ALERTS ||--o{ EVIDENCE_ITEMS : "alert_id"

    ANALYSTS {
        int analyst_id PK
        varchar full_name
        varchar email UK
        tinyint soc_tier
        boolean is_active
    }
    ASSETS {
        int asset_id PK
        varchar hostname UK
        varchar ip_address
        varchar asset_type
        varchar criticality
    }
    USERS {
        int user_id PK
        varchar username UK
        varchar department
        varchar account_status
    }
    DETECTION_RULES {
        int rule_id PK
        varchar rule_code UK
        varchar rule_name
        varchar category
        varchar default_severity
        boolean is_enabled
    }
    INCIDENTS {
        int incident_id PK
        varchar incident_code UK
        varchar title
        varchar severity
        varchar status
        int assigned_analyst_id FK
        datetime detected_at
        datetime triaged_at
        datetime contained_at
        datetime resolved_at
    }
    ALERTS {
        int alert_id PK
        varchar alert_uid UK
        int rule_id FK
        int asset_id FK
        int user_id FK
        int assigned_analyst_id FK
        varchar severity
        tinyint confidence
        varchar status
        varchar disposition
        datetime detected_at
        datetime triaged_at
        datetime closed_at
    }
    INCIDENT_ALERTS {
        int incident_alert_id PK
        int incident_id FK
        int alert_id FK
        int linked_by_analyst_id FK
        datetime linked_at
    }
    EVIDENCE_ITEMS {
        int evidence_id PK
        int incident_id FK
        int alert_id FK
        int submitted_by_analyst_id FK
        varchar evidence_type
        varchar ioc_value
        datetime collected_at
    }
    AUDIT_LOGS {
        bigint audit_id PK
        varchar entity_type
        int entity_id
        varchar action_type
        varchar changed_by
        varchar old_value
        varchar new_value
        datetime changed_at
    }
```

## Setup & Run (Arch Linux / Fish)
1. Start MariaDB and apply SQL scripts:
   ```fish
   sudo systemctl enable --now mariadb
   sudo mariadb < schema.sql
   sudo mariadb < triggers_views.sql
   sudo mariadb < queries_reports.sql
   ```
2. Create least-privilege app user (`soc_app`):
   ```fish
   sudo mariadb -D soc_tracker -e "CREATE USER IF NOT EXISTS 'soc_app'@'127.0.0.1' IDENTIFIED BY 'soc_pass_123'; CREATE USER IF NOT EXISTS 'soc_app'@'localhost' IDENTIFIED BY 'soc_pass_123'; GRANT SELECT, INSERT, UPDATE, DELETE ON soc_tracker.* TO 'soc_app'@'127.0.0.1'; GRANT SELECT, INSERT, UPDATE, DELETE ON soc_tracker.* TO 'soc_app'@'localhost'; FLUSH PRIVILEGES;"
   ```
3. Seed data and start Flask:
   ```fish
   python3 seed.py
   python3 app.py
   ```

## Security Highlights
- Dedicated `soc_app` MariaDB account scoped to `soc_tracker` (`SELECT`, `INSERT`, `UPDATE`, `DELETE`).
- Allowlist validation on status/severity filters and `%s` parameterized queries across all SQL operations.
- Automatic audit logging in `audit_logs` whenever alerts or incidents are updated.
