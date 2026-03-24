CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

CREATE TABLE personnel (
    id VARCHAR(64) PRIMARY KEY,
    full_name VARCHAR(256) NOT NULL,
    clearance_level VARCHAR(32) NOT NULL DEFAULT 'UNCLASSIFIED',
    polygraph_date DATE,
    sci_access TEXT[] DEFAULT '{}',
    sponsor VARCHAR(256),
    adjudicated_date TIMESTAMP WITH TIME ZONE,
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE TABLE clearance_history (
    id SERIAL PRIMARY KEY,
    personnel_id VARCHAR(64) NOT NULL REFERENCES personnel(id),
    clearance_level VARCHAR(32) NOT NULL,
    sci_access TEXT[] DEFAULT '{}',
    changed_by VARCHAR(64) NOT NULL,
    changed_at TIMESTAMP WITH TIME ZONE NOT NULL,
    justification TEXT
);

CREATE TABLE documents (
    id VARCHAR(64) PRIMARY KEY,
    title VARCHAR(512) NOT NULL,
    classification VARCHAR(32) NOT NULL DEFAULT 'UNCLASSIFIED',
    caveats TEXT[] DEFAULT '{}',
    uploaded_by VARCHAR(64) NOT NULL,
    uploaded_at TIMESTAMP WITH TIME ZONE NOT NULL,
    file_path VARCHAR(1024) NOT NULL,
    size BIGINT DEFAULT 0,
    checksum VARCHAR(128)
);

CREATE TABLE access_checks (
    id SERIAL PRIMARY KEY,
    personnel_id VARCHAR(64) NOT NULL,
    required_level VARCHAR(32) NOT NULL,
    required_sci TEXT[] DEFAULT '{}',
    result BOOLEAN NOT NULL,
    checked_at TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE TABLE audit_log (
    id VARCHAR(64) PRIMARY KEY,
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    actor_id VARCHAR(64),
    actor_ip VARCHAR(64),
    resource VARCHAR(512),
    action VARCHAR(64),
    result VARCHAR(64),
    details JSONB,
    session_id VARCHAR(128)
);

CREATE INDEX idx_personnel_clearance ON personnel(clearance_level);
CREATE INDEX idx_personnel_status ON personnel(status);
CREATE INDEX idx_documents_classification ON documents(classification);
CREATE INDEX idx_documents_uploaded_by ON documents(uploaded_by);
CREATE INDEX idx_access_checks_personnel ON access_checks(personnel_id);
