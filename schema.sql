CREATE DATABASE IF NOT EXISTS soc_tracker
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE soc_tracker;

CREATE TABLE analysts (
  analyst_id INT AUTO_INCREMENT PRIMARY KEY,
  full_name VARCHAR(100) NOT NULL,
  email VARCHAR(150) NOT NULL UNIQUE,
  soc_tier TINYINT NOT NULL DEFAULT 1,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT chk_analyst_tier CHECK (soc_tier IN (1, 2, 3))
) ENGINE=InnoDB;

CREATE TABLE assets (
  asset_id INT AUTO_INCREMENT PRIMARY KEY,
  hostname VARCHAR(120) NOT NULL UNIQUE,
  ip_address VARCHAR(45) NOT NULL,
  asset_type VARCHAR(40) NOT NULL DEFAULT 'workstation',
  criticality VARCHAR(20) NOT NULL DEFAULT 'medium',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT chk_asset_type CHECK (asset_type IN ('workstation', 'server', 'database', 'firewall', 'cloud_host')),
  CONSTRAINT chk_asset_criticality CHECK (criticality IN ('low', 'medium', 'high', 'critical'))
) ENGINE=InnoDB;

CREATE TABLE users (
  user_id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(80) NOT NULL UNIQUE,
  department VARCHAR(80) NOT NULL DEFAULT 'general',
  account_status VARCHAR(20) NOT NULL DEFAULT 'active',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT chk_user_status CHECK (account_status IN ('active', 'locked', 'disabled'))
) ENGINE=InnoDB;

CREATE TABLE detection_rules (
  rule_id INT AUTO_INCREMENT PRIMARY KEY,
  rule_code VARCHAR(40) NOT NULL UNIQUE,
  rule_name VARCHAR(150) NOT NULL,
  category VARCHAR(50) NOT NULL,
  default_severity VARCHAR(20) NOT NULL DEFAULT 'medium',
  is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  CONSTRAINT chk_rule_severity CHECK (default_severity IN ('low', 'medium', 'high', 'critical'))
) ENGINE=InnoDB;

CREATE TABLE incidents (
  incident_id INT AUTO_INCREMENT PRIMARY KEY,
  incident_code VARCHAR(30) NOT NULL UNIQUE,
  title VARCHAR(180) NOT NULL,
  severity VARCHAR(20) NOT NULL DEFAULT 'medium',
  status VARCHAR(30) NOT NULL DEFAULT 'open',
  assigned_analyst_id INT NULL,
  detected_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  triaged_at DATETIME NULL,
  contained_at DATETIME NULL,
  resolved_at DATETIME NULL,
  summary TEXT NULL,
  CONSTRAINT fk_incidents_analyst FOREIGN KEY (assigned_analyst_id)
    REFERENCES analysts(analyst_id) ON DELETE SET NULL ON UPDATE CASCADE,
  CONSTRAINT chk_inc_severity CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  CONSTRAINT chk_inc_status CHECK (status IN ('open', 'investigating', 'contained', 'resolved', 'closed')),
  CONSTRAINT chk_inc_triage_order CHECK (triaged_at IS NULL OR triaged_at >= detected_at),
  CONSTRAINT chk_inc_contain_order CHECK (contained_at IS NULL OR triaged_at IS NULL OR contained_at >= triaged_at),
  CONSTRAINT chk_inc_resolve_order CHECK (resolved_at IS NULL OR contained_at IS NULL OR resolved_at >= contained_at)
) ENGINE=InnoDB;

CREATE TABLE alerts (
  alert_id INT AUTO_INCREMENT PRIMARY KEY,
  alert_uid VARCHAR(40) NOT NULL UNIQUE,
  rule_id INT NOT NULL,
  asset_id INT NOT NULL,
  user_id INT NULL,
  assigned_analyst_id INT NULL,
  severity VARCHAR(20) NOT NULL DEFAULT 'medium',
  confidence TINYINT NOT NULL DEFAULT 50,
  status VARCHAR(30) NOT NULL DEFAULT 'new',
  disposition VARCHAR(30) NOT NULL DEFAULT 'undetermined',
  detected_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  triaged_at DATETIME NULL,
  closed_at DATETIME NULL,
  raw_details TEXT NULL,
  CONSTRAINT fk_alerts_rule FOREIGN KEY (rule_id)
    REFERENCES detection_rules(rule_id) ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT fk_alerts_asset FOREIGN KEY (asset_id)
    REFERENCES assets(asset_id) ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT fk_alerts_user FOREIGN KEY (user_id)
    REFERENCES users(user_id) ON DELETE SET NULL ON UPDATE CASCADE,
  CONSTRAINT fk_alerts_analyst FOREIGN KEY (assigned_analyst_id)
    REFERENCES analysts(analyst_id) ON DELETE SET NULL ON UPDATE CASCADE,
  CONSTRAINT chk_alert_severity CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  CONSTRAINT chk_alert_confidence CHECK (confidence BETWEEN 0 AND 100),
  CONSTRAINT chk_alert_status CHECK (status IN ('new', 'triaged', 'investigating', 'contained', 'resolved', 'closed')),
  CONSTRAINT chk_alert_disposition CHECK (disposition IN ('undetermined', 'true_positive', 'false_positive', 'benign_positive')),
  CONSTRAINT chk_alert_triage_order CHECK (triaged_at IS NULL OR triaged_at >= detected_at),
  CONSTRAINT chk_alert_close_order CHECK (closed_at IS NULL OR closed_at >= detected_at)
) ENGINE=InnoDB;

CREATE TABLE audit_logs (
  audit_id BIGINT AUTO_INCREMENT PRIMARY KEY,
  entity_type VARCHAR(20) NOT NULL,
  entity_id INT NOT NULL,
  action_type VARCHAR(40) NOT NULL,
  changed_by VARCHAR(100) NOT NULL DEFAULT 'system',
  old_value VARCHAR(255) NULL,
  new_value VARCHAR(255) NULL,
  changed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT chk_audit_entity CHECK (entity_type IN ('alert', 'incident'))
) ENGINE=InnoDB;

CREATE TABLE incident_alerts (
  incident_alert_id INT AUTO_INCREMENT PRIMARY KEY,
  incident_id INT NOT NULL,
  alert_id INT NOT NULL,
  linked_by_analyst_id INT NULL,
  linked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT uq_incident_alert UNIQUE (incident_id, alert_id),
  CONSTRAINT fk_ia_incident FOREIGN KEY (incident_id)
    REFERENCES incidents(incident_id) ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT fk_ia_alert FOREIGN KEY (alert_id)
    REFERENCES alerts(alert_id) ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT fk_ia_analyst FOREIGN KEY (linked_by_analyst_id)
    REFERENCES analysts(analyst_id) ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB;

CREATE TABLE evidence_items (
  evidence_id INT AUTO_INCREMENT PRIMARY KEY,
  incident_id INT NULL,
  alert_id INT NULL,
  submitted_by_analyst_id INT NULL,
  evidence_type VARCHAR(30) NOT NULL DEFAULT 'note',
  ioc_value VARCHAR(255) NOT NULL,
  notes TEXT NULL,
  collected_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_ev_incident FOREIGN KEY (incident_id)
    REFERENCES incidents(incident_id) ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT fk_ev_alert FOREIGN KEY (alert_id)
    REFERENCES alerts(alert_id) ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT fk_ev_analyst FOREIGN KEY (submitted_by_analyst_id)
    REFERENCES analysts(analyst_id) ON DELETE SET NULL ON UPDATE CASCADE,
  CONSTRAINT chk_ev_type CHECK (evidence_type IN ('ip', 'domain', 'hash', 'log_snippet', 'note')),
  CONSTRAINT chk_ev_target CHECK (incident_id IS NOT NULL OR alert_id IS NOT NULL)
) ENGINE=InnoDB;

CREATE INDEX idx_alerts_queue ON alerts (status, severity, detected_at);
CREATE INDEX idx_alerts_asset ON alerts (asset_id, detected_at);
CREATE INDEX idx_incidents_status ON incidents (status, severity, detected_at);
CREATE INDEX idx_audit_entity_time ON audit_logs (entity_type, entity_id, changed_at);
CREATE INDEX idx_assets_ip ON assets (ip_address);
