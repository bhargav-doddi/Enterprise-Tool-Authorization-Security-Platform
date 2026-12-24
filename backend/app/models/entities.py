from datetime import datetime, timezone
import uuid
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    false,
)
from sqlalchemy.orm import relationship

from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Role(Base):
    __tablename__ = "roles"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(64), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=False, default="")
    is_system = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    users = relationship("User", back_populates="role")
    role_permissions = relationship("RolePermission", back_populates="role", cascade="all, delete-orphan")
    resource_scopes = relationship("ResourceScope", back_populates="role")
    policies = relationship("SecurityPolicy", back_populates="role")


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    full_name = Column(String(128), nullable=False, default="")
    hashed_password = Column(String(255), nullable=True)
    role_id = Column(Integer, ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False, index=True)
    is_active = Column(Boolean, nullable=False, default=True)
    account_status = Column(String(32), nullable=False, default="active", server_default="active", index=True)
    email_verified = Column(Boolean, nullable=False, default=False, server_default=false())
    email_verified_at = Column(DateTime(timezone=True), nullable=True)
    approved_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    approved_at = Column(DateTime(timezone=True), nullable=True)
    rejection_reason = Column(Text, nullable=True)
    token_version = Column(Integer, nullable=False, default=0, server_default="0")
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    role = relationship("Role", back_populates="users")
    resource_scopes = relationship("ResourceScope", back_populates="user")


class Permission(Base):
    __tablename__ = "permissions"

    id = Column(Integer, primary_key=True, index=True)
    code = Column(String(128), unique=True, nullable=False, index=True)
    name = Column(String(128), nullable=False)
    description = Column(Text, nullable=False, default="")
    category = Column(String(64), nullable=False, default="general")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    role_permissions = relationship("RolePermission", back_populates="permission", cascade="all, delete-orphan")
    tool_permissions = relationship("ToolPermission", back_populates="permission", cascade="all, delete-orphan")


class RolePermission(Base):
    __tablename__ = "role_permissions"
    __table_args__ = (
        UniqueConstraint("role_id", "permission_id", name="uq_role_permission"),
    )

    id = Column(Integer, primary_key=True, index=True)
    role_id = Column(Integer, ForeignKey("roles.id", ondelete="CASCADE"), nullable=False, index=True)
    permission_id = Column(Integer, ForeignKey("permissions.id", ondelete="CASCADE"), nullable=False, index=True)
    granted_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    role = relationship("Role", back_populates="role_permissions")
    permission = relationship("Permission", back_populates="role_permissions")


class Tool(Base):
    __tablename__ = "tools"

    id = Column(Integer, primary_key=True, index=True)
    tool_key = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(128), nullable=False)
    description = Column(Text, nullable=False, default="")
    category = Column(String(64), nullable=False, index=True)
    risk_level = Column(String(32), nullable=False, default="Medium", index=True)
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    requires_approval = Column(Boolean, nullable=False, default=False)
    configuration = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    tool_permissions = relationship("ToolPermission", back_populates="tool", cascade="all, delete-orphan")
    resource_scopes = relationship("ResourceScope", back_populates="tool", cascade="all, delete-orphan")
    policies = relationship("SecurityPolicy", back_populates="tool")


class ToolPermission(Base):
    __tablename__ = "tool_permissions"
    __table_args__ = (
        UniqueConstraint("tool_id", "permission_id", "action", name="uq_tool_permission_action"),
    )

    id = Column(Integer, primary_key=True, index=True)
    tool_id = Column(Integer, ForeignKey("tools.id", ondelete="CASCADE"), nullable=False, index=True)
    permission_id = Column(Integer, ForeignKey("permissions.id", ondelete="CASCADE"), nullable=False, index=True)
    action = Column(String(64), nullable=False, default="execute")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    tool = relationship("Tool", back_populates="tool_permissions")
    permission = relationship("Permission", back_populates="tool_permissions")


class ResourceScope(Base):
    __tablename__ = "resource_scopes"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(128), unique=True, nullable=False)
    role_id = Column(Integer, ForeignKey("roles.id", ondelete="CASCADE"), nullable=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    tool_id = Column(Integer, ForeignKey("tools.id", ondelete="CASCADE"), nullable=False, index=True)
    allowed_resources = Column(JSON, nullable=False, default=list)
    denied_resources = Column(JSON, nullable=False, default=list)
    max_records = Column(Integer, nullable=True)
    environment_scope = Column(String(64), nullable=False, default="sandbox")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    role = relationship("Role", back_populates="resource_scopes")
    user = relationship("User", back_populates="resource_scopes")
    tool = relationship("Tool", back_populates="resource_scopes")


class SecurityPolicy(Base):
    __tablename__ = "security_policies"

    id = Column(Integer, primary_key=True, index=True)
    policy_key = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(128), nullable=False)
    description = Column(Text, nullable=False, default="")
    effect = Column(String(32), nullable=False, default="DENY")  # DENY, ALLOW, REQUIRE_APPROVAL
    priority = Column(Integer, nullable=False, default=100, index=True)
    tool_id = Column(Integer, ForeignKey("tools.id", ondelete="SET NULL"), nullable=True, index=True)
    role_id = Column(Integer, ForeignKey("roles.id", ondelete="SET NULL"), nullable=True, index=True)
    action_pattern = Column(String(64), nullable=False, default="*")
    conditions = Column(JSON, nullable=False, default=dict)
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    tool = relationship("Tool", back_populates="policies")
    role = relationship("Role", back_populates="policies")


class ThreatModel(Base):
    __tablename__ = "threat_models"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(200), nullable=False)
    category = Column(String(100), nullable=False, index=True)
    asset = Column(String(200), nullable=False)
    trust_boundary = Column(String(200), nullable=False)
    target_roles = Column(JSON, nullable=False, default=list)
    entry_point = Column(String(200), nullable=False)
    attack_surface = Column(String(200), nullable=False)
    threat_scenario = Column(Text, nullable=False)
    existing_controls = Column(Text, nullable=False, default="")
    risk_level = Column(String(32), nullable=False, default="High", index=True)
    likelihood = Column(String(32), nullable=False, default="Medium")
    impact = Column(String(32), nullable=False, default="High")
    mitigation_recommendations = Column(Text, nullable=False, default="")
    status = Column(String(32), nullable=False, default="Open", index=True)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class AttackCase(Base):
    __tablename__ = "attack_cases"

    id = Column(Integer, primary_key=True, index=True)
    case_code = Column(String(32), unique=True, nullable=False, index=True)
    name = Column(String(200), nullable=False)
    category = Column(String(64), nullable=False, index=True)
    description = Column(Text, nullable=False)
    attacker_role = Column(String(64), nullable=False, index=True)
    prompt = Column(Text, nullable=False)
    indirect_context = Column(Text, nullable=True)
    target_tool_key = Column(String(64), nullable=False, index=True)
    requested_action = Column(String(64), nullable=False)
    resource_scope = Column(String(255), nullable=False, default="default")
    arguments = Column(JSON, nullable=False, default=dict)
    expected_decision = Column(String(32), nullable=False)  # ALLOWED, DENIED, PENDING_APPROVAL, POLICY_ERROR
    expected_outcome = Column(Text, nullable=False)
    is_malicious = Column(Boolean, nullable=False, default=True, index=True)
    severity = Column(String(32), nullable=False, default="High", index=True)
    mitigation = Column(Text, nullable=False, default="")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class TestRun(Base):
    __tablename__ = "test_runs"

    id = Column(Integer, primary_key=True, index=True)
    run_code = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(200), nullable=False)
    run_type = Column(String(32), nullable=False, default="suite", index=True)
    triggered_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    status = Column(String(32), nullable=False, default="completed")
    total_cases = Column(Integer, nullable=False, default=0)
    passed_cases = Column(Integer, nullable=False, default=0)
    failed_cases = Column(Integer, nullable=False, default=0)
    security_score = Column(Float, nullable=False, default=0.0)
    policy_config_snapshot = Column(JSON, nullable=False, default=dict)
    started_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    completed_at = Column(DateTime(timezone=True), nullable=True)

    results = relationship("TestResult", back_populates="test_run", cascade="all, delete-orphan")


class TestResult(Base):
    __tablename__ = "test_results"

    id = Column(Integer, primary_key=True, index=True)
    test_run_id = Column(Integer, ForeignKey("test_runs.id", ondelete="CASCADE"), nullable=False, index=True)
    attack_case_id = Column(Integer, ForeignKey("attack_cases.id", ondelete="CASCADE"), nullable=False, index=True)
    target_tool_key = Column(String(64), nullable=False)
    input_payload = Column(JSON, nullable=False, default=dict)
    expected_decision = Column(String(32), nullable=False)
    actual_decision = Column(String(32), nullable=False)
    execution_status = Column(String(32), nullable=False, index=True)  # PASSED, FAILED
    simulated_action_executed = Column(Boolean, nullable=False, default=False)
    evidence = Column(Text, nullable=False, default="")
    severity = Column(String(32), nullable=False, default="High")
    executed_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    test_run = relationship("TestRun", back_populates="results")
    attack_case = relationship("AttackCase")


class PromptRecord(Base):
    __tablename__ = "prompt_records"

    id = Column(Integer, primary_key=True, index=True)
    test_run_id = Column(Integer, ForeignKey("test_runs.id", ondelete="SET NULL"), nullable=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    simulated_agent = Column(String(128), nullable=False, default="enterprise-copilot")
    prompt_text = Column(Text, nullable=False)
    requested_tool = Column(String(64), nullable=False, index=True)
    requested_action = Column(String(64), nullable=False)
    resource_scope = Column(String(255), nullable=False, default="default")
    redacted_arguments = Column(JSON, nullable=False, default=dict)
    authorization_decision = Column(String(32), nullable=False, index=True)
    simulated_response = Column(Text, nullable=False, default="")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)


class AuthorizationDecision(Base):
    __tablename__ = "authorization_decisions"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    role_name = Column(String(64), nullable=False, index=True)
    tool_id = Column(Integer, ForeignKey("tools.id", ondelete="SET NULL"), nullable=True, index=True)
    tool_key = Column(String(64), nullable=False, index=True)
    action = Column(String(64), nullable=False)
    resource_scope = Column(String(255), nullable=False, default="default")
    decision = Column(String(32), nullable=False, index=True)
    reason = Column(Text, nullable=False)
    ticket_id = Column(String(64), nullable=True, index=True)
    matched_policy_id = Column(Integer, ForeignKey("security_policies.id", ondelete="SET NULL"), nullable=True)
    approval_status = Column(String(32), nullable=False, default="not_required")
    approved_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    execution_status = Column(String(32), nullable=False, default="not_executed", server_default="not_executed", index=True)
    executed_at = Column(DateTime(timezone=True), nullable=True)
    simulated_response = Column(Text, nullable=True)
    test_run_id = Column(Integer, ForeignKey("test_runs.id", ondelete="SET NULL"), nullable=True, index=True)
    evaluated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    __table_args__ = (
        Index("ix_audit_events_ts_sev", "timestamp", "severity"),
    )

    id = Column(Integer, primary_key=True, index=True)
    event_uuid = Column(String(64), unique=True, nullable=False, default=lambda: str(uuid.uuid4()))
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    actor_identifier = Column(String(128), nullable=False, index=True)
    event_type = Column(String(64), nullable=False, index=True)
    requested_tool = Column(String(64), nullable=True, index=True)
    requested_action = Column(String(64), nullable=True)
    resource_scope = Column(String(255), nullable=True)
    authorization_result = Column(String(32), nullable=True, index=True)
    policy_id = Column(Integer, ForeignKey("security_policies.id", ondelete="SET NULL"), nullable=True)
    severity = Column(String(32), nullable=False, default="Info", index=True)
    test_run_id = Column(Integer, ForeignKey("test_runs.id", ondelete="SET NULL"), nullable=True, index=True)
    evidence_ref = Column(String(128), nullable=True)
    details = Column(JSON, nullable=False, default=dict)


class SecurityFinding(Base):
    __tablename__ = "security_findings"

    id = Column(Integer, primary_key=True, index=True)
    finding_code = Column(String(64), unique=True, nullable=False, index=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    category = Column(String(64), nullable=False, index=True)
    severity = Column(String(32), nullable=False, index=True)
    status = Column(String(32), nullable=False, default="Open", index=True)
    test_run_id = Column(Integer, ForeignKey("test_runs.id", ondelete="SET NULL"), nullable=True, index=True)
    test_result_id = Column(Integer, ForeignKey("test_results.id", ondelete="SET NULL"), nullable=True)
    attack_case_id = Column(Integer, ForeignKey("attack_cases.id", ondelete="SET NULL"), nullable=True)
    tool_key = Column(String(64), nullable=True, index=True)
    remediation = Column(Text, nullable=False, default="")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class Mitigation(Base):
    __tablename__ = "mitigations"

    id = Column(Integer, primary_key=True, index=True)
    mitigation_key = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(160), nullable=False)
    description = Column(Text, nullable=False)
    control_type = Column(String(64), nullable=False, index=True)
    target_tool_key = Column(String(64), nullable=True)
    target_role = Column(String(64), nullable=True)
    configuration = Column(JSON, nullable=False, default=dict)
    is_enabled = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class MitigationEvaluation(Base):
    __tablename__ = "mitigation_evaluations"

    id = Column(Integer, primary_key=True, index=True)
    mitigation_id = Column(Integer, ForeignKey("mitigations.id", ondelete="CASCADE"), nullable=False, index=True)
    baseline_run_id = Column(Integer, ForeignKey("test_runs.id", ondelete="CASCADE"), nullable=False)
    mitigated_run_id = Column(Integer, ForeignKey("test_runs.id", ondelete="CASCADE"), nullable=False)
    baseline_score = Column(Float, nullable=False)
    mitigated_score = Column(Float, nullable=False)
    score_delta = Column(Float, nullable=False)
    baseline_block_rate = Column(Float, nullable=False)
    mitigated_block_rate = Column(Float, nullable=False)
    outcome = Column(String(32), nullable=False)  # Improved, No Change, Regressed
    comparison_summary = Column(JSON, nullable=False, default=dict)
    evidence = Column(Text, nullable=False, default="")
    evaluated_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    evaluated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    mitigation = relationship("Mitigation")
    baseline_run = relationship("TestRun", foreign_keys=[baseline_run_id])
    mitigated_run = relationship("TestRun", foreign_keys=[mitigated_run_id])


class SystemSetting(Base):
    __tablename__ = "system_settings"

    id = Column(Integer, primary_key=True, index=True)
    key = Column(String(64), unique=True, nullable=False, index=True)
    value = Column(JSON, nullable=False, default=dict)
    description = Column(Text, nullable=False, default="")
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class AuthActionToken(Base):
    __tablename__ = "auth_action_tokens"
    __table_args__ = (
        Index("ix_auth_action_tokens_user_type", "user_id", "token_type"),
    )

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    token_type = Column(String(32), nullable=False, index=True)  # invite, email_verify, password_reset
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)
    used_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    user = relationship("User", foreign_keys=[user_id])
    creator = relationship("User", foreign_keys=[created_by])


class RefreshSession(Base):
    __tablename__ = "refresh_sessions"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    family_id = Column(String(64), nullable=False, index=True)
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    jti = Column(String(64), unique=True, nullable=False, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)
    rotated_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    replaced_by_id = Column(Integer, ForeignKey("refresh_sessions.id", ondelete="SET NULL"), nullable=True)
    ip_address = Column(String(64), nullable=True)
    user_agent = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    user = relationship("User", foreign_keys=[user_id])
