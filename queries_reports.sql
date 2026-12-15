USE soc_tracker;

-- ==========================================================
-- 1. SAMPLE SEED DATA (Run once to test queries & reports)
-- ==========================================================
INSERT IGNORE INTO analysts (analyst_id, full_name, email, soc_tier, is_active) VALUES
  (1, 'Aarav Nair', 'aarav.nair@soc.local', 1, TRUE),
  (2, 'Meera Krishnan', 'meera.k@soc.local', 2, TRUE),
  (3, 'Rohan Verma', 'rohan.v@soc.local', 3, TRUE);

INSERT IGNORE INTO assets (asset_id, hostname, ip_address, asset_type, criticality) VALUES
  (1, 'auth-gw-01', '10.10.1.10', 'server', 'critical'),
  (2, 'db-prod-01', '10.10.2.20', 'database', 'critical'),
  (3, 'wkstn-fin-14', '10.10.5.114', 'workstation', 'medium'),
  (4, 'fw-edge-01', '10.10.0.1', 'firewall', 'high');

INSERT IGNORE INTO users (user_id, username, department, account_status) VALUES
  (1, 'jsingh', 'finance', 'active'),
  (2, 'svc_backup', 'it_ops', 'active'),
  (3, 'kmenon', 'engineering', 'locked');

INSERT IGNORE INTO detection_rules (rule_id, rule_code, rule_name, category, default_severity, is_enabled) VALUES
  (1, 'RULE-AUTH-001', 'Repeated SSH Brute Force Attempts', 'authentication', 'high', TRUE),
  (2, 'RULE-NET-004', 'External Port Scan Detected', 'network', 'medium', TRUE),
  (3, 'RULE-DB-009', 'Unusual Bulk Query / Exfiltration', 'data_access', 'critical', TRUE),
  (4, 'RULE-END-012', 'Suspicious Script Execution', 'endpoint', 'high', TRUE);

INSERT IGNORE INTO incidents (incident_id, incident_code, title, severity, status, assigned_analyst_id, detected_at, triaged_at, contained_at, resolved_at, summary) VALUES
  (1, 'INC-2026-001', 'Credential Stuffing Against Auth Gateway', 'high', 'investigating', 2, '2026-12-14 09:00:00', '2026-12-14 09:15:00', NULL, NULL, 'Spike in failed logins targeting auth-gw-01'),
  (2, 'INC-2026-002', 'Anomalous Access to Production DB', 'critical', 'contained', 3, '2026-12-14 10:10:00', '2026-12-14 10:20:00', '2026-12-14 10:50:00', NULL, 'Blocked suspicious session and rotated credentials'),
  (3, 'INC-2026-003', 'Workstation Endpoint Alert Resolved', 'medium', 'resolved', 1, '2026-12-14 07:30:00', '2026-12-14 07:45:00', '2026-12-14 08:10:00', '2026-12-14 08:40:00', 'False positive administrative script');

INSERT IGNORE INTO alerts (alert_id, alert_uid, rule_id, asset_id, user_id, assigned_analyst_id, severity, confidence, status, disposition, detected_at, triaged_at, closed_at, raw_details) VALUES
  (1, 'ALT-1001', 1, 1, 1, 2, 'high', 88, 'investigating', 'true_positive', '2026-12-14 09:02:00', '2026-12-14 09:16:00', NULL, '45 failed SSH attempts in 2m from 198.51.100.24'),
  (2, 'ALT-1002', 2, 4, NULL, 1, 'medium', 65, 'new', 'undetermined', '2026-12-14 09:40:00', NULL, NULL, 'TCP SYN scan across ports 22, 80, 443, 3306'),
  (3, 'ALT-1003', 3, 2, 2, 3, 'critical', 94, 'contained', 'true_positive', '2026-12-14 10:12:00', '2026-12-14 10:21:00', NULL, 'Large SELECT dump outside maintenance window'),
  (4, 'ALT-1004', 4, 3, 3, 1, 'medium', 40, 'closed', 'false_positive', '2026-12-14 07:32:00', '2026-12-14 07:46:00', '2026-12-14 08:40:00', 'Approved IT deployment script');

INSERT IGNORE INTO incident_alerts (incident_id, alert_id, linked_by_analyst_id) VALUES
  (1, 1, 2),
  (2, 3, 3),
  (3, 4, 1);

INSERT IGNORE INTO evidence_items (incident_id, alert_id, submitted_by_analyst_id, evidence_type, ioc_value, notes) VALUES
  (1, 1, 2, 'ip', '198.51.100.24', 'Source IP observed in auth gateway logs'),
  (2, 3, 3, 'log_snippet', 'SELECT * FROM billing_ledger LIMIT 500000', 'Captured DB query audit log');

-- ==========================================================
-- 2. CRUD OPERATIONS (INSERT, SELECT, UPDATE, DELETE)
-- ==========================================================
-- CREATE (INSERT)
INSERT INTO alerts (alert_uid, rule_id, asset_id, user_id, assigned_analyst_id, severity, confidence, status, disposition, raw_details)
VALUES ('ALT-1005', 1, 1, 1, 1, 'high', 79, 'new', 'undetermined', 'New SSH anomaly test alert');

-- READ (SELECT)
SELECT alert_id, alert_uid, severity, confidence, status, disposition FROM alerts ORDER BY alert_id;

-- UPDATE (Fires trg_alerts_after_update -> writes to audit_logs)
UPDATE alerts SET status = 'triaged', triaged_at = NOW(), disposition = 'true_positive' WHERE alert_uid = 'ALT-1005';

-- DELETE (Clean up test alert)
DELETE FROM alerts WHERE alert_uid = 'ALT-1005';

-- ==========================================================
-- 3. FOUR DISTINCT JOINS (INNER, LEFT JOIN, Multi-Table)
-- ==========================================================
-- Join 1: INNER JOIN across alerts, detection_rules, and assets
SELECT a.alert_uid, dr.rule_name, asg.hostname, a.severity, a.status
FROM alerts a
INNER JOIN detection_rules dr ON a.rule_id = dr.rule_id
INNER JOIN assets asg ON a.asset_id = asg.asset_id;

-- Join 2: LEFT JOIN showing all analysts including any with 0 assigned alerts
SELECT an.full_name, an.soc_tier, COUNT(a.alert_id) AS assigned_alerts
FROM analysts an
LEFT JOIN alerts a ON an.analyst_id = a.assigned_analyst_id
GROUP BY an.analyst_id, an.full_name, an.soc_tier;

-- Join 3: Multi-table join linking incidents -> incident_alerts -> alerts -> assets
SELECT i.incident_code, i.title AS incident_title, a.alert_uid, asg.hostname, ia.linked_at
FROM incidents i
JOIN incident_alerts ia ON i.incident_id = ia.incident_id
JOIN alerts a ON ia.alert_id = a.alert_id
JOIN assets asg ON a.asset_id = asg.asset_id;

-- Join 4: LEFT JOIN connecting evidence_items to incidents, alerts, and analysts
SELECT ev.evidence_id, ev.evidence_type, ev.ioc_value, i.incident_code, a.alert_uid, an.full_name AS submitted_by
FROM evidence_items ev
LEFT JOIN incidents i ON ev.incident_id = i.incident_id
LEFT JOIN alerts a ON ev.alert_id = a.alert_id
LEFT JOIN analysts an ON ev.submitted_by_analyst_id = an.analyst_id;

-- ==========================================================
-- 4. SUBQUERIES (IN, Scalar Subquery, Correlated/NOT EXISTS)
-- ==========================================================
-- Subquery 1 (IN): Alerts on critical-criticality assets
SELECT alert_uid, severity, status, confidence
FROM alerts
WHERE asset_id IN (SELECT asset_id FROM assets WHERE criticality = 'critical');

-- Subquery 2 (Scalar in SELECT): Compare each alert confidence to overall average confidence
SELECT alert_uid, confidence,
  (SELECT ROUND(AVG(confidence), 1) FROM alerts) AS avg_confidence_all
FROM alerts;

-- Subquery 3 (NOT EXISTS): Assets that currently have zero alerts
SELECT hostname, ip_address, criticality
FROM assets asg
WHERE NOT EXISTS (SELECT 1 FROM alerts a WHERE a.asset_id = asg.asset_id);

-- ==========================================================
-- 5. FOUR SOC ANALYTICAL REPORTS (Aggregates: COUNT, AVG, MIN, MAX)
-- ==========================================================
-- Report 1: Incident Triage & Containment Duration Report (minutes)
SELECT
  incident_code,
  title,
  severity,
  status,
  TIMESTAMPDIFF(MINUTE, detected_at, triaged_at) AS minutes_to_triage,
  TIMESTAMPDIFF(MINUTE, triaged_at, contained_at) AS minutes_triage_to_contain
FROM incidents;

-- Report 2: Top Targeted Assets & Confidence Aggregates
SELECT
  asg.hostname,
  asg.ip_address,
  asg.criticality,
  COUNT(a.alert_id) AS alert_count,
  MIN(a.confidence) AS min_confidence,
  ROUND(AVG(a.confidence), 1) AS avg_confidence,
  MAX(a.confidence) AS max_confidence
FROM assets asg
LEFT JOIN alerts a ON asg.asset_id = a.asset_id
GROUP BY asg.asset_id, asg.hostname, asg.ip_address, asg.criticality
ORDER BY alert_count DESC, avg_confidence DESC;

-- Report 3: Detection Rule Volume & False Positive Rate Report
SELECT
  rule_code,
  rule_name,
  total_alerts,
  true_positives,
  false_positives,
  CASE WHEN total_alerts = 0 THEN 0
       ELSE ROUND((false_positives / total_alerts) * 100, 1)
  END AS false_positive_pct
FROM v_rule_disposition_metrics
ORDER BY total_alerts DESC;

-- Report 4: Audit Log Activity Summary by Entity & Action
SELECT
  entity_type,
  action_type,
  COUNT(*) AS event_count,
  MIN(changed_at) AS first_event,
  MAX(changed_at) AS last_event
FROM audit_logs
GROUP BY entity_type, action_type
ORDER BY event_count DESC;
