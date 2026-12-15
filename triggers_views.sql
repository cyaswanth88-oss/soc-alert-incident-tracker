USE soc_tracker;

DROP TRIGGER IF EXISTS trg_alerts_after_update;
DROP TRIGGER IF EXISTS trg_incidents_after_update;

DELIMITER //
CREATE TRIGGER trg_alerts_after_update
AFTER UPDATE ON alerts
FOR EACH ROW
BEGIN
  IF NOT (OLD.status <=> NEW.status) THEN
    INSERT INTO audit_logs (entity_type, entity_id, action_type, changed_by, old_value, new_value)
    VALUES ('alert', NEW.alert_id, 'status_change', COALESCE(USER(), 'system'), OLD.status, NEW.status);
  END IF;

  IF NOT (OLD.disposition <=> NEW.disposition) THEN
    INSERT INTO audit_logs (entity_type, entity_id, action_type, changed_by, old_value, new_value)
    VALUES ('alert', NEW.alert_id, 'disposition_change', COALESCE(USER(), 'system'), OLD.disposition, NEW.disposition);
  END IF;

  IF NOT (OLD.assigned_analyst_id <=> NEW.assigned_analyst_id) THEN
    INSERT INTO audit_logs (entity_type, entity_id, action_type, changed_by, old_value, new_value)
    VALUES ('alert', NEW.alert_id, 'analyst_reassigned', COALESCE(USER(), 'system'), COALESCE(CAST(OLD.assigned_analyst_id AS CHAR), 'unassigned'), COALESCE(CAST(NEW.assigned_analyst_id AS CHAR), 'unassigned'));
  END IF;
END //

CREATE TRIGGER trg_incidents_after_update
AFTER UPDATE ON incidents
FOR EACH ROW
BEGIN
  IF NOT (OLD.status <=> NEW.status) THEN
    INSERT INTO audit_logs (entity_type, entity_id, action_type, changed_by, old_value, new_value)
    VALUES ('incident', NEW.incident_id, 'status_change', COALESCE(USER(), 'system'), OLD.status, NEW.status);
  END IF;

  IF NOT (OLD.severity <=> NEW.severity) THEN
    INSERT INTO audit_logs (entity_type, entity_id, action_type, changed_by, old_value, new_value)
    VALUES ('incident', NEW.incident_id, 'severity_change', COALESCE(USER(), 'system'), OLD.severity, NEW.severity);
  END IF;

  IF NOT (OLD.assigned_analyst_id <=> NEW.assigned_analyst_id) THEN
    INSERT INTO audit_logs (entity_type, entity_id, action_type, changed_by, old_value, new_value)
    VALUES ('incident', NEW.incident_id, 'analyst_reassigned', COALESCE(USER(), 'system'), COALESCE(CAST(OLD.assigned_analyst_id AS CHAR), 'unassigned'), COALESCE(CAST(NEW.assigned_analyst_id AS CHAR), 'unassigned'));
  END IF;
END //
DELIMITER ;

CREATE OR REPLACE VIEW v_open_high_severity_alerts AS
SELECT
  a.alert_id,
  a.alert_uid,
  a.severity,
  a.confidence,
  a.status,
  a.disposition,
  a.detected_at,
  dr.rule_code,
  dr.rule_name,
  asg.hostname,
  asg.ip_address,
  asg.criticality AS asset_criticality,
  u.username,
  an.full_name AS assigned_analyst
FROM alerts a
JOIN detection_rules dr ON a.rule_id = dr.rule_id
JOIN assets asg ON a.asset_id = asg.asset_id
LEFT JOIN users u ON a.user_id = u.user_id
LEFT JOIN analysts an ON a.assigned_analyst_id = an.analyst_id
WHERE a.severity IN ('high', 'critical')
  AND a.status NOT IN ('resolved', 'closed');

CREATE OR REPLACE VIEW v_active_incidents_summary AS
SELECT
  i.incident_id,
  i.incident_code,
  i.title,
  i.severity,
  i.status,
  i.detected_at,
  an.full_name AS lead_analyst,
  COUNT(DISTINCT ia.alert_id) AS linked_alerts_count,
  COUNT(DISTINCT ev.evidence_id) AS evidence_count
FROM incidents i
LEFT JOIN analysts an ON i.assigned_analyst_id = an.analyst_id
LEFT JOIN incident_alerts ia ON i.incident_id = ia.incident_id
LEFT JOIN evidence_items ev ON i.incident_id = ev.incident_id
WHERE i.status NOT IN ('resolved', 'closed')
GROUP BY i.incident_id, i.incident_code, i.title, i.severity, i.status, i.detected_at, an.full_name;

CREATE OR REPLACE VIEW v_rule_disposition_metrics AS
SELECT
  dr.rule_id,
  dr.rule_code,
  dr.rule_name,
  dr.category,
  COUNT(a.alert_id) AS total_alerts,
  SUM(CASE WHEN a.disposition = 'true_positive' THEN 1 ELSE 0 END) AS true_positives,
  SUM(CASE WHEN a.disposition = 'false_positive' THEN 1 ELSE 0 END) AS false_positives,
  ROUND(AVG(a.confidence), 1) AS avg_confidence
FROM detection_rules dr
LEFT JOIN alerts a ON dr.rule_id = a.rule_id
GROUP BY dr.rule_id, dr.rule_code, dr.rule_name, dr.category;
