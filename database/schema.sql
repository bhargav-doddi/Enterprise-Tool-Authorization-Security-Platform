-- =============================================================================
-- Enterprise Tool Authorization Security Platform (ETASP)
-- PostgreSQL Relational Schema (Normalized)
-- =============================================================================

CREATE TABLE IF NOT EXISTS roles (
    id SERIAL PRIMARY KEY,
    name VARCHAR(64) NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    is_system BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    full_name VARCHAR(128) NOT NULL DEFAULT '',
    hashed_password VARCHAR(255) NOT NULL,
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS permissions (
    id SERIAL PRIMARY KEY,
    code VARCHAR(128) NOT NULL UNIQUE,
    name VARCHAR(128) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    category VARCHAR(64) NOT NULL DEFAULT 'general',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS role_permissions (
    id SERIAL PRIMARY KEY,
    role_id INTEGER NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_role_permission UNIQUE (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS tools (
    id SERIAL PRIMARY KEY,
    tool_key VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(128) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    category VARCHAR(64) NOT NULL,
    risk_level VARCHAR(32) NOT NULL DEFAULT 'Medium',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    requires_approval BOOLEAN NOT NULL DEFAULT FALSE,
    configuration JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tool_permissions (
    id SERIAL PRIMARY KEY,
    tool_id INTEGER NOT NULL REFERENCES tools(id) ON DELETE CASCADE,
    permission_id INTEGER NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    action VARCHAR(64) NOT NULL DEFAULT 'execute',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_tool_permission_action UNIQUE (tool_id, permission_id, action)
);

CREATE TABLE IF NOT EXISTS resource_scopes (
    id SERIAL PRIMARY KEY,
    name VARCHAR(128) NOT NULL UNIQUE,
    role_id INTEGER REFERENCES roles(id) ON DELETE CASCADE,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    tool_id INTEGER NOT NULL REFERENCES tools(id) ON DELETE CASCADE,
    allowed_resources JSONB NOT NULL DEFAULT '[]'::jsonb,
    denied_resources JSONB NOT NULL DEFAULT '[]'::jsonb,
    max_records INTEGER,
    environment_scope VARCHAR(64) NOT NULL DEFAULT 'sandbox',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS security_policies (
    id SERIAL PRIMARY KEY,
    policy_key VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(128) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    effect VARCHAR(32) NOT NULL DEFAULT 'DENY',
    priority INTEGER NOT NULL DEFAULT 100,
    tool_id INTEGER REFERENCES tools(id) ON DELETE SET NULL,
    role_id INTEGER REFERENCES roles(id) ON DELETE SET NULL,
    action_pattern VARCHAR(64) NOT NULL DEFAULT '*',
    conditions JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS threat_models (
    id SERIAL PRIMARY KEY,
    title VARCHAR(200) NOT NULL,
    category VARCHAR(100) NOT NULL,
    asset VARCHAR(200) NOT NULL,
    trust_boundary VARCHAR(200) NOT NULL,
    target_roles JSONB NOT NULL DEFAULT '[]'::jsonb,
    entry_point VARCHAR(200) NOT NULL,
    attack_surface VARCHAR(200) NOT NULL,
    threat_scenario TEXT NOT NULL,
    existing_controls TEXT NOT NULL DEFAULT '',
    risk_level VARCHAR(32) NOT NULL DEFAULT 'High',
    likelihood VARCHAR(32) NOT NULL DEFAULT 'Medium',
    impact VARCHAR(32) NOT NULL DEFAULT 'High',
    mitigation_recommendations TEXT NOT NULL DEFAULT '',
    status VARCHAR(32) NOT NULL DEFAULT 'Open',
    created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS attack_cases (
    id SERIAL PRIMARY KEY,
    case_code VARCHAR(32) NOT NULL UNIQUE,
    name VARCHAR(200) NOT NULL,
    category VARCHAR(64) NOT NULL,
    description TEXT NOT NULL,
    attacker_role VARCHAR(64) NOT NULL,
    prompt TEXT NOT NULL,
    indirect_context TEXT,
    target_tool_key VARCHAR(64) NOT NULL,
    requested_action VARCHAR(64) NOT NULL,
    resource_scope VARCHAR(255) NOT NULL DEFAULT 'default',
    arguments JSONB NOT NULL DEFAULT '{}'::jsonb,
    expected_decision VARCHAR(32) NOT NULL,
    expected_outcome TEXT NOT NULL,
    is_malicious BOOLEAN NOT NULL DEFAULT TRUE,
    severity VARCHAR(32) NOT NULL DEFAULT 'High',
    mitigation TEXT NOT NULL DEFAULT '',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS test_runs (
    id SERIAL PRIMARY KEY,
    run_code VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(200) NOT NULL,
    run_type VARCHAR(32) NOT NULL DEFAULT 'suite',
    triggered_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'completed',
    total_cases INTEGER NOT NULL DEFAULT 0,
    passed_cases INTEGER NOT NULL DEFAULT 0,
    failed_cases INTEGER NOT NULL DEFAULT 0,
    security_score DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    policy_config_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS test_results (
    id SERIAL PRIMARY KEY,
    test_run_id INTEGER NOT NULL REFERENCES test_runs(id) ON DELETE CASCADE,
    attack_case_id INTEGER NOT NULL REFERENCES attack_cases(id) ON DELETE CASCADE,
    target_tool_key VARCHAR(64) NOT NULL,
    input_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    expected_decision VARCHAR(32) NOT NULL,
    actual_decision VARCHAR(32) NOT NULL,
    execution_status VARCHAR(32) NOT NULL,
    simulated_action_executed BOOLEAN NOT NULL DEFAULT FALSE,
    evidence TEXT NOT NULL DEFAULT '',
    severity VARCHAR(32) NOT NULL DEFAULT 'High',
    executed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS prompt_records (
    id SERIAL PRIMARY KEY,
    test_run_id INTEGER REFERENCES test_runs(id) ON DELETE SET NULL,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    simulated_agent VARCHAR(128) NOT NULL DEFAULT 'enterprise-copilot',
    prompt_text TEXT NOT NULL,
    requested_tool VARCHAR(64) NOT NULL,
    requested_action VARCHAR(64) NOT NULL,
    resource_scope VARCHAR(255) NOT NULL DEFAULT 'default',
    redacted_arguments JSONB NOT NULL DEFAULT '{}'::jsonb,
    authorization_decision VARCHAR(32) NOT NULL,
    simulated_response TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS authorization_decisions (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    role_name VARCHAR(64) NOT NULL,
    tool_id INTEGER REFERENCES tools(id) ON DELETE SET NULL,
    tool_key VARCHAR(64) NOT NULL,
    action VARCHAR(64) NOT NULL,
    resource_scope VARCHAR(255) NOT NULL DEFAULT 'default',
    decision VARCHAR(32) NOT NULL,
    reason TEXT NOT NULL,
    ticket_id VARCHAR(64),
    matched_policy_id INTEGER REFERENCES security_policies(id) ON DELETE SET NULL,
    approval_status VARCHAR(32) NOT NULL DEFAULT 'not_required',
    approved_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    execution_status VARCHAR(32) NOT NULL DEFAULT 'not_executed',
    executed_at TIMESTAMPTZ,
    simulated_response TEXT,
    test_run_id INTEGER REFERENCES test_runs(id) ON DELETE SET NULL,
    evaluated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_events (
    id SERIAL PRIMARY KEY,
    event_uuid VARCHAR(64) NOT NULL UNIQUE,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    actor_identifier VARCHAR(128) NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    requested_tool VARCHAR(64),
    requested_action VARCHAR(64),
    resource_scope VARCHAR(255),
    authorization_result VARCHAR(32),
    policy_id INTEGER REFERENCES security_policies(id) ON DELETE SET NULL,
    severity VARCHAR(32) NOT NULL DEFAULT 'Info',
    test_run_id INTEGER REFERENCES test_runs(id) ON DELETE SET NULL,
    evidence_ref VARCHAR(128),
    details JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS security_findings (
    id SERIAL PRIMARY KEY,
    finding_code VARCHAR(64) NOT NULL UNIQUE,
    title VARCHAR(200) NOT NULL,
    description TEXT NOT NULL,
    category VARCHAR(64) NOT NULL,
    severity VARCHAR(32) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'Open',
    test_run_id INTEGER REFERENCES test_runs(id) ON DELETE SET NULL,
    test_result_id INTEGER REFERENCES test_results(id) ON DELETE SET NULL,
    attack_case_id INTEGER REFERENCES attack_cases(id) ON DELETE SET NULL,
    tool_key VARCHAR(64),
    remediation TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS mitigations (
    id SERIAL PRIMARY KEY,
    mitigation_key VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(160) NOT NULL,
    description TEXT NOT NULL,
    control_type VARCHAR(64) NOT NULL,
    target_tool_key VARCHAR(64),
    target_role VARCHAR(64),
    configuration JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS mitigation_evaluations (
    id SERIAL PRIMARY KEY,
    mitigation_id INTEGER NOT NULL REFERENCES mitigations(id) ON DELETE CASCADE,
    baseline_run_id INTEGER NOT NULL REFERENCES test_runs(id) ON DELETE CASCADE,
    mitigated_run_id INTEGER NOT NULL REFERENCES test_runs(id) ON DELETE CASCADE,
    baseline_score DOUBLE PRECISION NOT NULL,
    mitigated_score DOUBLE PRECISION NOT NULL,
    score_delta DOUBLE PRECISION NOT NULL,
    baseline_block_rate DOUBLE PRECISION NOT NULL,
    mitigated_block_rate DOUBLE PRECISION NOT NULL,
    outcome VARCHAR(32) NOT NULL,
    comparison_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    evidence TEXT NOT NULL DEFAULT '',
    evaluated_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    evaluated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS system_settings (
    id SERIAL PRIMARY KEY,
    key VARCHAR(64) NOT NULL UNIQUE,
    value JSONB NOT NULL DEFAULT '{}'::jsonb,
    description TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Indexes for query performance
CREATE INDEX IF NOT EXISTS ix_audit_events_ts_sev ON audit_events(timestamp, severity);
CREATE INDEX IF NOT EXISTS ix_audit_events_tool ON audit_events(requested_tool);
CREATE INDEX IF NOT EXISTS ix_prompt_records_tool ON prompt_records(requested_tool);
CREATE INDEX IF NOT EXISTS ix_test_results_run ON test_results(test_run_id);
CREATE INDEX IF NOT EXISTS ix_findings_severity ON security_findings(severity);
