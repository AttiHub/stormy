CREATE INDEX idx_audit_timestamp ON audit_log(timestamp DESC);
CREATE INDEX idx_audit_event_type ON audit_log(event_type);
CREATE INDEX idx_audit_actor ON audit_log(actor_id);
CREATE INDEX idx_audit_session ON audit_log(session_id) WHERE session_id IS NOT NULL;

CREATE INDEX idx_clearance_history_pid ON clearance_history(personnel_id);
CREATE INDEX idx_clearance_history_changed ON clearance_history(changed_at DESC);

ALTER TABLE audit_log SET (autovacuum_vacuum_scale_factor = 0.01);
ALTER TABLE audit_log SET (autovacuum_analyze_scale_factor = 0.005);
