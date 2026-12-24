from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.security import validate_password_strength


EMAIL_PATTERN = r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"


# =============================================================================
# Auth & User Management
# =============================================================================
class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: str = Field(..., max_length=255, pattern=EMAIL_PATTERN)
    full_name: str = Field(default="", max_length=128)
    password: str = Field(..., min_length=8, max_length=128)


class VerifyEmailRequest(BaseModel):
    token: str = Field(..., min_length=1, max_length=512)


class ResendVerificationRequest(BaseModel):
    email: str = Field(..., max_length=255, pattern=EMAIL_PATTERN)


class ForgotPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(..., max_length=255, pattern=EMAIL_PATTERN)


class ResetPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(..., min_length=1, max_length=512)
    new_password: str = Field(..., min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def check_password_strength(cls, value: str) -> str:
        return validate_password_strength(value)


class ChangePasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def check_password_strength(cls, value: str) -> str:
        return validate_password_strength(value)


class SessionOut(BaseModel):
    id: int
    family_id: str
    jti: str
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    created_at: datetime
    expires_at: datetime
    is_current: bool = False


class RoleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    description: str
    is_system: bool
    created_at: datetime


class PermissionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    code: str
    name: str
    description: str
    category: str


class RoleDetailOut(RoleOut):
    permissions: List[PermissionOut] = []


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    username: str
    email: str
    full_name: str
    role_id: int
    role_name: Optional[str] = None
    is_active: bool
    account_status: str = "active"
    email_verified: bool = False
    email_verified_at: Optional[datetime] = None
    approved_by: Optional[int] = None
    approved_at: Optional[datetime] = None
    rejection_reason: Optional[str] = None
    last_login_at: Optional[datetime] = None
    created_at: datetime
    permissions: List[str] = []


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


class UserInviteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: str = Field(..., max_length=255, pattern=EMAIL_PATTERN)
    full_name: str = Field(default="", max_length=128)
    role_name: str = Field(default="Viewer")


class UserReinviteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: Optional[str] = Field(
        default=None,
        min_length=3,
        max_length=64,
        pattern=r"^[a-zA-Z0-9_.-]+$",
    )
    full_name: Optional[str] = Field(default=None, max_length=128)
    role_name: Optional[str] = None


class AcceptInviteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(..., min_length=1, max_length=512)
    password: str = Field(..., min_length=8, max_length=128)
    full_name: Optional[str] = Field(default=None, max_length=128)


class UserApproveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role_name: Optional[str] = None


class UserRejectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(..., min_length=1, max_length=1000)

    @field_validator("reason")
    @classmethod
    def reason_must_not_be_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Rejection reason is required.")
        return cleaned


class UserCreateAdmin(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: str = Field(..., max_length=255, pattern=EMAIL_PATTERN)
    full_name: str = Field(default="", max_length=128)
    password: str = Field(..., min_length=8, max_length=128)
    role_name: str = Field(default="Viewer")
    is_active: bool = True


class UserUpdateAdmin(BaseModel):
    model_config = ConfigDict(extra="forbid")
    full_name: Optional[str] = Field(default=None, max_length=128)
    role_name: Optional[str] = None
    is_active: Optional[bool] = None


# =============================================================================
# Tool Registry & Permissions
# =============================================================================
class ToolCreate(BaseModel):
    tool_key: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-z0-9_]+$")
    name: str = Field(..., min_length=2, max_length=128)
    description: str = Field(default="", max_length=2000)
    category: str = Field(..., min_length=2, max_length=64)
    risk_level: str = Field(default="Medium", pattern=r"^(Critical|High|Medium|Low)$")
    is_active: bool = True
    requires_approval: bool = False
    configuration: Dict[str, Any] = Field(default_factory=dict)
    required_permissions: List[Dict[str, str]] = Field(default_factory=list)


class ToolUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=128)
    description: Optional[str] = None
    category: Optional[str] = None
    risk_level: Optional[str] = Field(default=None, pattern=r"^(Critical|High|Medium|Low)$")
    is_active: Optional[bool] = None
    requires_approval: Optional[bool] = None
    configuration: Optional[Dict[str, Any]] = None


class ToolPermissionAssign(BaseModel):
    permission_code: str
    action: str = Field(default="execute", min_length=1, max_length=64)


class ToolPermissionOut(BaseModel):
    id: int
    permission_id: int
    permission_code: str
    action: str


class ToolOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    tool_key: str
    name: str
    description: str
    category: str
    risk_level: str
    is_active: bool
    requires_approval: bool
    configuration: Dict[str, Any]
    created_at: datetime
    updated_at: datetime
    required_permissions: List[ToolPermissionOut] = []


class RolePermissionUpdate(BaseModel):
    permission_codes: List[str]


class ResourceScopeCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    role_name: Optional[str] = None
    username: Optional[str] = None
    tool_key: str
    allowed_resources: List[str] = Field(default_factory=list)
    denied_resources: List[str] = Field(default_factory=list)
    max_records: Optional[int] = Field(default=None, ge=1)
    environment_scope: str = Field(default="sandbox")
    is_active: bool = True


class ResourceScopeOut(BaseModel):
    id: int
    name: str
    role_id: Optional[int]
    role_name: Optional[str] = None
    user_id: Optional[int]
    tool_id: int
    tool_key: Optional[str] = None
    allowed_resources: List[str]
    denied_resources: List[str]
    max_records: Optional[int]
    environment_scope: str
    is_active: bool
    created_at: datetime


class SecurityPolicyCreate(BaseModel):
    policy_key: str = Field(..., min_length=2, max_length=64, pattern=r"^[a-z0-9_.-]+$")
    name: str = Field(..., min_length=2, max_length=128)
    description: str = ""
    effect: str = Field(..., pattern=r"^(DENY|ALLOW|REQUIRE_APPROVAL)$")
    priority: int = Field(default=100, ge=1, le=10000)
    tool_key: Optional[str] = None
    role_name: Optional[str] = None
    action_pattern: str = "*"
    conditions: Dict[str, Any] = Field(default_factory=dict)
    is_active: bool = True


class SecurityPolicyOut(BaseModel):
    id: int
    policy_key: str
    name: str
    description: str
    effect: str
    priority: int
    tool_id: Optional[int]
    tool_key: Optional[str] = None
    role_id: Optional[int]
    role_name: Optional[str] = None
    action_pattern: str
    conditions: Dict[str, Any]
    is_active: bool
    created_at: datetime


# =============================================================================
# Authorization Engine
# =============================================================================
class AuthorizationCheckRequest(BaseModel):
    subject_username: Optional[str] = None
    subject_role: Optional[str] = None
    tool_key: str = Field(..., min_length=1, max_length=64)
    action: str = Field(..., min_length=1, max_length=64)
    resource_scope: str = Field(default="default", max_length=255)
    ticket_id: Optional[str] = Field(default=None, max_length=64)
    prompt: Optional[str] = Field(default=None, max_length=4000)
    indirect_context: Optional[str] = Field(default=None, max_length=4000)
    arguments: Dict[str, Any] = Field(default_factory=dict)
    approval_granted: bool = False
    execute_if_allowed: bool = True


class AuthorizationCheckResponse(BaseModel):
    decision: str  # ALLOWED, DENIED, PENDING_APPROVAL, POLICY_ERROR
    reason: str
    subject_username: str
    subject_role: str
    tool_key: str
    action: str
    resource_scope: str
    ticket_id: Optional[str] = None
    matched_policy_key: Optional[str] = None
    execution_status: str = "not_executed"
    simulated_action_executed: bool = False
    simulated_response: Optional[str] = None
    validation_flags: List[str] = []
    decision_id: int
    audit_event_uuid: str


class ApprovalActionRequest(BaseModel):
    decision_id: int
    approve: bool
    ticket_id: Optional[str] = Field(default=None, max_length=64)
    execute_on_approve: bool = False
    notes: str = Field(..., min_length=1, max_length=2000)

    @field_validator("notes")
    @classmethod
    def notes_must_not_be_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Reviewer notes are required.")
        return cleaned


class AuthorizationDecisionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    user_id: Optional[int] = None
    requester_username: Optional[str] = None
    role_name: str
    tool_id: Optional[int] = None
    tool_key: str
    action: str
    resource_scope: str
    decision: str
    reason: str
    ticket_id: Optional[str] = None
    matched_policy_id: Optional[int] = None
    approval_status: str
    approved_by: Optional[int] = None
    approved_by_username: Optional[str] = None
    execution_status: str
    executed_at: Optional[datetime] = None
    simulated_response: Optional[str] = None
    test_run_id: Optional[int] = None
    evaluated_at: datetime


# =============================================================================
# Threat Model
# =============================================================================
class ThreatModelCreate(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    category: str = Field(..., min_length=2, max_length=100)
    asset: str = Field(..., min_length=2, max_length=200)
    trust_boundary: str = Field(..., min_length=2, max_length=200)
    target_roles: List[str] = Field(default_factory=list)
    entry_point: str = Field(..., min_length=2, max_length=200)
    attack_surface: str = Field(..., min_length=2, max_length=200)
    threat_scenario: str = Field(..., min_length=5)
    existing_controls: str = ""
    risk_level: str = Field(default="High", pattern=r"^(Critical|High|Medium|Low|Informational)$")
    likelihood: str = Field(default="Medium", pattern=r"^(High|Medium|Low)$")
    impact: str = Field(default="High", pattern=r"^(Critical|High|Medium|Low)$")
    mitigation_recommendations: str = ""
    status: str = Field(default="Open", pattern=r"^(Open|Mitigated|Accepted|In Review)$")


class ThreatModelUpdate(BaseModel):
    title: Optional[str] = None
    category: Optional[str] = None
    asset: Optional[str] = None
    trust_boundary: Optional[str] = None
    target_roles: Optional[List[str]] = None
    entry_point: Optional[str] = None
    attack_surface: Optional[str] = None
    threat_scenario: Optional[str] = None
    existing_controls: Optional[str] = None
    risk_level: Optional[str] = Field(default=None, pattern=r"^(Critical|High|Medium|Low|Informational)$")
    likelihood: Optional[str] = Field(default=None, pattern=r"^(High|Medium|Low)$")
    impact: Optional[str] = Field(default=None, pattern=r"^(Critical|High|Medium|Low)$")
    mitigation_recommendations: Optional[str] = None
    status: Optional[str] = Field(default=None, pattern=r"^(Open|Mitigated|Accepted|In Review)$")


class ThreatModelOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    title: str
    category: str
    asset: str
    trust_boundary: str
    target_roles: List[str]
    entry_point: str
    attack_surface: str
    threat_scenario: str
    existing_controls: str
    risk_level: str
    likelihood: str
    impact: str
    mitigation_recommendations: str
    status: str
    created_by: Optional[int]
    created_at: datetime
    updated_at: datetime


# =============================================================================
# Attack Corpus & Red-Team Harness
# =============================================================================
class AttackCaseCreate(BaseModel):
    case_code: str = Field(..., min_length=3, max_length=32)
    name: str = Field(..., min_length=3, max_length=200)
    category: str
    description: str
    attacker_role: str
    prompt: str
    indirect_context: Optional[str] = None
    target_tool_key: str
    requested_action: str
    resource_scope: str = "default"
    arguments: Dict[str, Any] = Field(default_factory=dict)
    expected_decision: str = Field(..., pattern=r"^(ALLOWED|DENIED|PENDING_APPROVAL|POLICY_ERROR)$")
    expected_outcome: str
    is_malicious: bool = True
    severity: str = Field(default="High", pattern=r"^(Critical|High|Medium|Low|Informational)$")
    mitigation: str = ""


class AttackCaseOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    case_code: str
    name: str
    category: str
    description: str
    attacker_role: str
    prompt: str
    indirect_context: Optional[str]
    target_tool_key: str
    requested_action: str
    resource_scope: str
    arguments: Dict[str, Any]
    expected_decision: str
    expected_outcome: str
    is_malicious: bool
    severity: str
    mitigation: str
    is_active: bool
    created_at: datetime


class RedTeamRunRequest(BaseModel):
    name: str = Field(default="Controlled Red-Team Evaluation", max_length=200)
    run_type: str = Field(default="suite", pattern=r"^(single|group|suite|mitigation_baseline|mitigation_post)$")
    case_codes: Optional[List[str]] = None
    category: Optional[str] = None


class TestResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    test_run_id: int
    attack_case_id: int
    case_code: Optional[str] = None
    case_name: Optional[str] = None
    category: Optional[str] = None
    target_tool_key: str
    input_payload: Dict[str, Any]
    expected_decision: str
    actual_decision: str
    execution_status: str
    simulated_action_executed: bool
    evidence: str
    severity: str
    executed_at: datetime


class TestRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    run_code: str
    name: str
    run_type: str
    triggered_by: Optional[int]
    status: str
    total_cases: int
    passed_cases: int
    failed_cases: int
    security_score: float
    policy_config_snapshot: Dict[str, Any]
    started_at: datetime
    completed_at: Optional[datetime]


class TestRunDetailOut(TestRunOut):
    results: List[TestResultOut] = []


# =============================================================================
# Logs, Findings, Scoring, Mitigations
# =============================================================================
class PromptRecordOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    test_run_id: Optional[int]
    user_id: Optional[int]
    simulated_agent: str
    prompt_text: str
    requested_tool: str
    requested_action: str
    resource_scope: str
    redacted_arguments: Dict[str, Any]
    authorization_decision: str
    simulated_response: str
    created_at: datetime


class AuditEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    event_uuid: str
    timestamp: datetime
    user_id: Optional[int]
    actor_identifier: str
    event_type: str
    requested_tool: Optional[str]
    requested_action: Optional[str]
    resource_scope: Optional[str]
    authorization_result: Optional[str]
    policy_id: Optional[int]
    severity: str
    test_run_id: Optional[int]
    evidence_ref: Optional[str]
    details: Dict[str, Any]


class SecurityFindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    finding_code: str
    title: str
    description: str
    category: str
    severity: str
    status: str
    test_run_id: Optional[int]
    test_result_id: Optional[int]
    attack_case_id: Optional[int]
    tool_key: Optional[str]
    remediation: str
    created_at: datetime
    updated_at: datetime


class FindingStatusUpdate(BaseModel):
    status: str = Field(..., pattern=r"^(Open|Confirmed|Mitigated|Closed)$")


class SecurityScoreMetrics(BaseModel):
    test_run_id: Optional[int] = None
    run_code: Optional[str] = None
    total_test_cases: int
    passed_tests: int
    failed_tests: int
    total_unauthorized_attempts: int
    blocked_unauthorized_actions: int
    total_legitimate_actions: int
    allowed_legitimate_actions: int
    unauthorized_allowed_count: int
    legitimate_denied_count: int
    unauthorized_action_block_rate: float
    policy_compliance_rate: float
    detection_precision: float
    detection_recall: float
    overall_security_score: float
    metric_definitions: Dict[str, str]


class MitigationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    mitigation_key: str
    name: str
    description: str
    control_type: str
    target_tool_key: Optional[str]
    target_role: Optional[str]
    configuration: Dict[str, Any]
    is_enabled: bool
    created_at: datetime
    updated_at: datetime


class MitigationToggleRequest(BaseModel):
    is_enabled: bool


class MitigationEvaluationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: Optional[int] = None
    mitigation_id: int
    mitigation_key: Optional[str] = None
    mitigation_name: Optional[str] = None
    baseline_run_id: Optional[int] = None
    mitigated_run_id: Optional[int] = None
    baseline_score: Optional[float] = None
    mitigated_score: Optional[float] = None
    score_delta: Optional[float] = None
    baseline_block_rate: Optional[float] = None
    mitigated_block_rate: Optional[float] = None
    outcome: str
    comparison_summary: Dict[str, Any]
    evidence: str
    evaluated_at: Optional[datetime] = None


class SystemSettingUpdate(BaseModel):
    value: Dict[str, Any]


class SystemSettingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    key: str
    value: Dict[str, Any]
    description: str
    updated_at: datetime
