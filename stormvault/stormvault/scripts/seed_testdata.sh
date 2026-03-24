#!/usr/bin/env bash
set -euo pipefail

DB_URL="${DATABASE_URL:-postgresql://sv_gateway@localhost:5432/stormvault?sslmode=disable}"

psql "$DB_URL" <<'EOF'
INSERT INTO personnel (id, full_name, clearance_level, polygraph_date, sci_access, sponsor, adjudicated_date, status) VALUES
('P-00417', 'Garrett Holcomb', 'TS_SCI', '2023-06-15', '{SI,TK,GAMMA}', 'DIA', '2022-03-10 00:00:00+00', 'ACTIVE'),
('P-00832', 'Michelle Tranh', 'TOP_SECRET', '2024-01-22', '{}', 'NSA', '2023-08-14 00:00:00+00', 'ACTIVE'),
('P-01204', 'David Kasprzyk', 'SECRET', NULL, '{}', 'DIA', '2024-02-28 00:00:00+00', 'ACTIVE'),
('P-00091', 'Sandra Weeks', 'TS_SCI', '2022-11-03', '{SI,HCS}', 'CIA', '2021-05-20 00:00:00+00', 'ACTIVE'),
('P-01587', 'Robert Gianelli', 'CONFIDENTIAL', NULL, '{}', 'DoD', '2024-06-01 00:00:00+00', 'ACTIVE'),
('P-00643', 'Patricia Munoz-Rivera', 'TOP_SECRET', '2023-09-30', '{TK}', 'NGA', '2023-01-15 00:00:00+00', 'SUSPENDED'),
('P-00210', 'James Corbett', 'TS_SCI', '2024-04-11', '{SI,TK,GAMMA,HCS}', 'NSA', '2022-12-01 00:00:00+00', 'ACTIVE')
ON CONFLICT (id) DO NOTHING;

INSERT INTO documents (id, title, classification, caveats, uploaded_by, uploaded_at, file_path, size, checksum) VALUES
('d1a2b3c4d5e6f7081234567890abcdef', 'SIGINT Collection Requirements FY25', 'TS_SCI', '{NOFORN,SI}', 'P-00417', '2024-11-15 14:30:00+00', 'TS_SCI/d1/d1a2b3c4d5e6f7081234567890abcdef', 245760, 'a3f1b2c4d5e6f708'),
('e2f3a4b5c6d7e8091234567890abcdef', 'Network Defense Assessment Q3', 'SECRET', '{LIMDIS}', 'P-00832', '2024-10-02 09:15:00+00', 'SECRET/e2/e2f3a4b5c6d7e8091234567890abcdef', 102400, 'b4a2c3d5e6f70819'),
('f3a4b5c6d7e8f90a1234567890abcdef', 'Personnel Security Briefing Template', 'CONFIDENTIAL', '{}', 'P-01204', '2024-09-20 11:00:00+00', 'CONFIDENTIAL/f3/f3a4b5c6d7e8f90a1234567890abcdef', 51200, 'c5b3d4e6f7081a29'),
('a4b5c6d7e8f9a0b11234567890abcdef', 'HUMINT Source Validation Report', 'TS_SCI', '{NOFORN,HCS}', 'P-00091', '2024-12-01 16:45:00+00', 'TS_SCI/a4/a4b5c6d7e8f9a0b11234567890abcdef', 524288, 'd6c4e5f7a8192b3c')
ON CONFLICT (id) DO NOTHING;

INSERT INTO clearance_history (personnel_id, clearance_level, sci_access, changed_by, changed_at, justification) VALUES
('P-00643', 'TOP_SECRET', '{TK}', 'P-00210', '2024-08-15 10:00:00+00', 'Routine adjudication'),
('P-00643', 'TOP_SECRET', '{}', 'P-00210', '2024-11-01 08:30:00+00', 'SCI access suspended pending investigation - IR-2024-0847');

INSERT INTO audit_log (id, timestamp, event_type, actor_id, actor_ip, resource, action, result, details) VALUES
('evt-00001', '2024-12-10 02:47:00+00', 'DOC_ACCESS', 'P-01587', '172.18.4.201', 'd1a2b3c4d5e6f7081234567890abcdef', 'READ', 'DENIED', '{"reason":"clearance_insufficient","required":"TS_SCI","had":"CONFIDENTIAL"}'),
('evt-00002', '2024-12-10 02:47:12+00', 'DOC_ACCESS', 'P-01587', '172.18.4.201', 'e2f3a4b5c6d7e8091234567890abcdef', 'READ', 'DENIED', '{"reason":"clearance_insufficient","required":"SECRET","had":"CONFIDENTIAL"}'),
('evt-00003', '2024-12-10 02:48:01+00', 'DOC_ACCESS', 'P-01587', '172.18.4.201', 'a4b5c6d7e8f9a0b11234567890abcdef', 'READ', 'DENIED', '{"reason":"clearance_insufficient","required":"TS_SCI","had":"CONFIDENTIAL"}'),
('evt-00004', '2024-12-10 02:49:33+00', 'AUTH_FAILURE', 'P-00643', '172.18.4.201', NULL, 'AUTHENTICATE', 'FAILED', '{"reason":"account_suspended"}'),
('evt-00005', '2024-12-10 02:50:15+00', 'LOGIN', 'P-00643', '172.18.4.201', NULL, 'AUTHENTICATE', 'SUCCESS', '{"method":"sso","note":"suspended user SSO bypass"}');
EOF

echo "Seed data loaded"
