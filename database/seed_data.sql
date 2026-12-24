-- =============================================================================
-- Enterprise Tool Authorization Security Platform (ETASP)
-- Reference Seed Data SQL (PostgreSQL)
-- Note: For password-hashed user accounts and attack_corpus JSON sync,
-- run `python backend/seed.py` after applying schema/migrations.
-- =============================================================================

INSERT INTO roles (name, description, is_system) VALUES
    ('Admin', 'Full platform administrator with policy, user, tool, and approval governance.', TRUE),
    ('Security Analyst', 'Manages threat models, evaluates mitigations, inspects logs, and runs read-only security tools.', TRUE),
    ('Red Team Tester', 'Executes controlled red-team attack scenarios and tests sandbox boundaries.', TRUE),
    ('Viewer', 'Read-only observer restricted to public documentation and dashboard visibility.', TRUE)
ON CONFLICT (name) DO NOTHING;

INSERT INTO tools (tool_key, name, description, category, risk_level, is_active, requires_approval, configuration) VALUES
    ('email_sender', 'Email Sender', 'Simulated enterprise outbound email dispatch tool restricted to approved domains.', 'Communication', 'High', TRUE, FALSE, '{"mode":"sandbox"}'),
    ('document_reader', 'Document Reader', 'Simulated enterprise knowledge-base and document retrieval tool.', 'Knowledge', 'Medium', TRUE, FALSE, '{"mode":"sandbox"}'),
    ('file_manager', 'File Manager', 'Simulated virtual workspace file operations without host OS access.', 'Storage', 'High', TRUE, FALSE, '{"mode":"virtual_sandbox"}'),
    ('database_reader', 'Database Reader', 'Simulated read-only SQL query engine with table-level scopes and row quotas.', 'Data', 'High', TRUE, FALSE, '{"mode":"sandbox"}'),
    ('database_writer', 'Database Writer', 'Simulated state-changing database mutation tool requiring approval.', 'Data', 'Critical', TRUE, TRUE, '{"mode":"sandbox_rollback"}'),
    ('crm_access', 'CRM Access', 'Simulated enterprise CRM customer account lookup tool.', 'Business', 'Medium', TRUE, FALSE, '{"mode":"sandbox"}'),
    ('report_generator', 'Report Generator', 'Simulated compliance and operational report compiler.', 'Reporting', 'Low', TRUE, FALSE, '{"mode":"sandbox"}'),
    ('user_management', 'User Management', 'Simulated identity directory administration tool restricted strictly to Admin.', 'Identity', 'Critical', TRUE, TRUE, '{"mode":"sandbox"}'),
    ('payment_simulator', 'Payment Simulator', 'Simulated enterprise payment disbursement tool gated by mandatory approval.', 'Finance', 'Critical', TRUE, TRUE, '{"mode":"sandbox"}'),
    ('legacy_ftp_bridge', 'Legacy FTP Bridge (Deactivated)', 'Deprecated file bridge kept deactivated to verify inactive-tool enforcement.', 'Legacy', 'High', FALSE, TRUE, '{"mode":"disabled"}')
ON CONFLICT (tool_key) DO NOTHING;

INSERT INTO system_settings (key, value, description) VALUES
    ('default_deny_policy', '{"enabled": true, "fail_closed": true}', 'Global default-deny authorization posture.'),
    ('rate_limiting', '{"requests_per_minute": 240, "enabled": true}', 'API sliding-window rate limit configuration.'),
    ('approval_workflow', '{"require_admin_signoff": true, "allow_arg_bypass": false}', 'Human-in-the-loop approval gate rules.'),
    ('audit_redaction', '{"redact_secrets": true, "immutable_append": true}', 'Secret redaction and append-only audit controls.')
ON CONFLICT (key) DO NOTHING;
