"""trustrail exception hierarchy."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from trustrail.models.agency import ToolAuthorizationResult
    from trustrail.models.browser_isolation import BrowserIsolationResult
    from trustrail.models.citation_integrity import CitationIntegrityResult
    from trustrail.models.code_execution import (
        CodeExecutionDecision,
        CodeExecutionOutcome,
    )
    from trustrail.models.context import ContextAssemblyResult
    from trustrail.models.credentials import (
        CredentialBoundaryDecision,
        CredentialBrokerDecision,
    )
    from trustrail.models.data_labels import DataLabelDecision
    from trustrail.models.data_lifecycle import (
        DataDeletionPlanResult,
        DataDeletionResult,
        DataLifecycleDecision,
    )
    from trustrail.models.delegated_identity import DelegatedAccessResult
    from trustrail.models.failure_containment import FailureContainmentResult
    from trustrail.models.goal import GoalIntegrityResult
    from trustrail.models.grounding import GroundingResult
    from trustrail.models.high_impact_approval import HighImpactApprovalResult
    from trustrail.models.inter_agent import InterAgentMessageVerificationResult
    from trustrail.models.mcp import MCPToolDefinitionResult
    from trustrail.models.mcp_isolation import MCPIsolationResult
    from trustrail.models.mcp_messages import MCPMessageVerificationResult
    from trustrail.models.mcp_oauth import (
        MCPOAuthAuditEvent,
        MCPOAuthAuthorizationResult,
        MCPOAuthCode,
    )
    from trustrail.models.mcp_onboarding import MCPServerOnboardingResult
    from trustrail.models.mcp_primitives import MCPPrimitiveResult
    from trustrail.models.mcp_transport import MCPTransportResult
    from trustrail.models.memory import MemoryDecision
    from trustrail.models.output_handling import OutputHandlingResult
    from trustrail.models.poisoning import DataPoisoningResult
    from trustrail.models.privileged_access import PrivilegedAccessDecision
    from trustrail.models.resource import DecompressionResult, ResourceBudgetResult
    from trustrail.models.rogue_agent import RogueAgentResult
    from trustrail.models.sensitive_data_flow import SensitiveDataFlowDecision
    from trustrail.models.structured_output import StructuredOutputDecision
    from trustrail.models.supply_chain import ArtifactVerificationResult
    from trustrail.models.system_prompt import (
        SystemPromptLeakageResult,
        SystemPromptValidationResult,
    )
    from trustrail.models.tenant_isolation import TenantIsolationDecision
    from trustrail.models.tool_manifest import ToolManifestDecision
    from trustrail.models.training_data import (
        BiasEvidenceReport,
        TrainingDataGovernanceResult,
    )
    from trustrail.models.vector import VectorVerificationResult
    from trustrail.models.workflow_integrity import WorkflowIntegrityDecision
    from trustrail.models.workload_isolation import WorkloadAdmissionDecision

from trustrail.models.enums import GuardStage, Severity


class AegisRailError(Exception):
    """Base class for all trustrail exceptions."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__(message)
        self.details: dict[str, Any] = kwargs


class ConfigurationError(AegisRailError):
    """Raised when the guard configuration is invalid."""

    pass


class MCPSamplingError(AegisRailError):
    """Raised when MCP sampling admission, inference, or release is denied."""

    def __init__(self, code: str) -> None:
        super().__init__(f"MCP sampling denied: {code}")
        self.code = code


class BrowserIsolationError(AegisRailError):
    """Raised when a browser observation, action, or download is denied."""

    def __init__(self, result: BrowserIsolationResult) -> None:
        super().__init__("Browser or computer-use isolation policy denied the operation")
        self.result = result


class ContextAssemblyError(AegisRailError):
    """Raised when trusted context cannot be assembled or verified safely."""

    def __init__(self, result: ContextAssemblyResult) -> None:
        super().__init__("Trusted context assembly or verification failed")
        self.result = result


class GuardrailBlockedError(AegisRailError):
    """Raised by Guard.protect() when content is blocked.

    Contains the GuardResult for introspection.
    """

    def __init__(
        self,
        message: str = "Content blocked by guardrail",
        stage: GuardStage | None = None,
        findings: list[Any] | None = None,
        score: int = 0,
        **kwargs: Any,
    ) -> None:
        super().__init__(message, **kwargs)
        self.stage = stage
        self.findings = findings or []
        self.score = score


class ArtifactVerificationError(AegisRailError):
    """Raised when an AI supply-chain artifact fails verification."""

    def __init__(self, result: ArtifactVerificationResult) -> None:
        super().__init__("AI artifact verification failed")
        self.result = result


class DataPoisoningError(AegisRailError):
    """Raised when an ingested data or model asset must be quarantined."""

    def __init__(self, result: DataPoisoningResult) -> None:
        super().__init__("Data asset failed poisoning controls and was quarantined")
        self.result = result


class TrainingDataGovernanceError(AegisRailError):
    """Raised when a dataset fails feature, label, or quality controls."""

    def __init__(self, result: TrainingDataGovernanceResult) -> None:
        super().__init__("Training dataset failed governance controls")
        self.result = result


class BiasEvaluationError(AegisRailError):
    """Raised when aggregate group metrics fail the approved bias policy."""

    def __init__(self, result: BiasEvidenceReport) -> None:
        super().__init__("Bias evaluation did not meet approval thresholds")
        self.result = result


class DataLifecycleError(AegisRailError):
    """Raised when a lifecycle, use, or deletion operation is denied."""

    def __init__(
        self,
        result: DataLifecycleDecision | DataDeletionPlanResult | DataDeletionResult,
    ) -> None:
        super().__init__("Data lifecycle operation was not authorized or completed")
        self.result = result


class DataLabelError(AegisRailError):
    """Raised when classification propagation or a labeled boundary is denied."""

    def __init__(self, result: DataLabelDecision) -> None:
        super().__init__("Data classification label did not authorize the operation")
        self.result = result


class SensitiveDataFlowError(AegisRailError):
    """Raised when sensitive-data propagation or sink authorization is denied."""

    def __init__(self, result: SensitiveDataFlowDecision) -> None:
        super().__init__("Sensitive-data flow did not authorize the operation")
        self.result = result


class CredentialBrokerError(AegisRailError):
    """Raised without credential content when brokering or leak checks fail."""

    def __init__(
        self,
        decision: CredentialBrokerDecision | CredentialBoundaryDecision,
    ) -> None:
        super().__init__("Credential operation blocked")
        self.decision = decision


class WorkflowIntegrityError(AegisRailError):
    """Raised when persisted workflow continuity cannot be verified."""

    def __init__(self, decision: WorkflowIntegrityDecision) -> None:
        super().__init__("Persisted workflow state failed integrity verification")
        self.decision = decision


class TenantIsolationError(AegisRailError):
    """Raised before a cross-tenant state operation or batch can proceed."""

    def __init__(self, result: TenantIsolationDecision) -> None:
        super().__init__("Tenant isolation policy denied the operation")
        self.result = result


class GroundingVerificationError(AegisRailError):
    """Raised when claims lack support or mandatory review is incomplete."""

    def __init__(self, result: GroundingResult) -> None:
        super().__init__("Generated claims failed grounding verification")
        self.result = result


class CitationIntegrityError(AegisRailError):
    """Raised when response attribution cannot cross the release boundary."""

    def __init__(self, result: CitationIntegrityResult) -> None:
        super().__init__("Response citation integrity verification failed")
        self.result = result


class GoalIntegrityError(AegisRailError):
    """Raised when a plan step or goal mutation is not authorized."""

    def __init__(self, result: GoalIntegrityResult) -> None:
        super().__init__("Agent goal-integrity check did not authorize the proposal")
        self.result = result


class DelegatedIdentityError(AegisRailError):
    """Raised when an agent identity or delegated privilege is not authorized."""

    def __init__(self, result: DelegatedAccessResult) -> None:
        super().__init__("Delegated agent identity was not authorized")
        self.result = result


class PrivilegedAccessError(AegisRailError):
    """Raised before privileged AI credentials or actions can proceed."""

    def __init__(self, result: PrivilegedAccessDecision) -> None:
        super().__init__("Privileged AI operation was not authorized")
        self.result = result


class InterAgentMessageError(AegisRailError):
    """Raised when an inter-agent message is not authenticated and authorized."""

    def __init__(self, result: InterAgentMessageVerificationResult) -> None:
        super().__init__("Inter-agent message was not verified")
        self.result = result


class CodeExecutionError(AegisRailError):
    """Raised when dynamic execution is denied or its result is quarantined."""

    def __init__(
        self,
        *,
        decision: CodeExecutionDecision | None = None,
        outcome: CodeExecutionOutcome | None = None,
    ) -> None:
        super().__init__("Agent-generated execution was not verified")
        self.decision = decision
        self.outcome = outcome


class WorkloadIsolationError(AegisRailError):
    """Raised when model loading or workload cleanup is not authorized."""

    def __init__(self, decision: WorkloadAdmissionDecision) -> None:
        super().__init__("AI workload isolation policy denied the operation")
        self.decision = decision


class FailureContainmentError(AegisRailError):
    """Raised when dependency dispatch is denied by containment policy."""

    def __init__(self, result: FailureContainmentResult) -> None:
        super().__init__("Dependency attempt was denied by failure containment")
        self.result = result


class RogueAgentError(AegisRailError):
    """Raised when runtime invariants deny or contain agent activity."""

    def __init__(self, result: RogueAgentResult) -> None:
        super().__init__("Agent runtime event violated signed invariants")
        self.result = result


class MemoryTaintError(AegisRailError):
    """Raised when a persistent-memory operation fails taint controls."""

    def __init__(self, result: MemoryDecision) -> None:
        super().__init__("Persistent memory operation was not authorized")
        self.result = result


class OutputHandlingError(AegisRailError):
    """Raised when model output is unsafe for its destination."""

    def __init__(self, result: OutputHandlingResult) -> None:
        super().__init__("Model output is unsafe for the requested destination")
        self.result = result


class StructuredOutputError(AegisRailError):
    """Raised without retaining invalid or partially parsed model output."""

    def __init__(self, decision: StructuredOutputDecision) -> None:
        super().__init__("Structured model output was not authorized for use")
        self.decision = decision


class ToolAuthorizationError(AegisRailError):
    """Raised when a tool invocation is blocked or still needs approval."""

    def __init__(self, result: ToolAuthorizationResult) -> None:
        super().__init__("Tool invocation was not authorized")
        self.result = result


class ToolManifestError(AegisRailError):
    """Raised when a tool manifest boundary denies dispatch or output release."""

    def __init__(self, decision: ToolManifestDecision) -> None:
        super().__init__("Tool capability manifest enforcement failed")
        self.decision = decision


class MCPToolDefinitionError(AegisRailError):
    """Raised when MCP tool metadata is unsafe, changed, or not approved."""

    def __init__(self, result: MCPToolDefinitionResult) -> None:
        super().__init__("MCP tool definition was not verified")
        self.result = result


class MCPPrimitiveError(AegisRailError):
    """Raised when an MCP context primitive or its live content is not verified."""

    def __init__(self, result: MCPPrimitiveResult) -> None:
        super().__init__("MCP primitive was not verified")
        self.result = result


class MCPIsolationError(AegisRailError):
    """Raised when an MCP definition or cross-server call violates isolation policy."""

    def __init__(self, result: MCPIsolationResult) -> None:
        super().__init__("MCP server isolation policy denied the operation")
        self.result = result


class MCPServerOnboardingError(AegisRailError):
    """Raised when an MCP server installation or connection is not authorized."""

    def __init__(self, result: MCPServerOnboardingResult) -> None:
        super().__init__("MCP server onboarding was not authorized")
        self.result = result


class MCPTransportError(AegisRailError):
    """Raised when MCP transport admission or negotiation fails."""

    def __init__(self, result: MCPTransportResult) -> None:
        super().__init__("MCP transport was not authorized")
        self.result = result


class MCPMessageVerificationError(AegisRailError):
    """Raised when a signed MCP request or response is not verified."""

    def __init__(self, result: MCPMessageVerificationResult) -> None:
        super().__init__("MCP message was not verified")
        self.result = result


class MCPOAuthAuthorizationError(AegisRailError):
    """Raised when an OAuth-protected MCP request is not authorized."""

    def __init__(self, result: MCPOAuthAuthorizationResult) -> None:
        super().__init__("MCP OAuth request was not authorized")
        self.result = result


class MCPOAuthDownstreamCredentialError(AegisRailError):
    """Raised when safe downstream credential issuance fails."""

    def __init__(
        self,
        *,
        code: MCPOAuthCode,
        audit_event: MCPOAuthAuditEvent,
        message: str,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.audit_event = audit_event


class SystemPromptValidationError(AegisRailError):
    """Raised when sensitive or security-critical data enters a system prompt."""

    def __init__(self, result: SystemPromptValidationResult) -> None:
        super().__init__("System prompt failed validation")
        self.result = result


class SystemPromptLeakageError(AegisRailError):
    """Raised when generated output reproduces protected prompt material."""

    def __init__(self, result: SystemPromptLeakageResult) -> None:
        super().__init__("Generated output may disclose a system prompt")
        self.result = result


class VectorVerificationError(AegisRailError):
    """Raised when retrieved vector content fails authorization or integrity checks."""

    def __init__(self, result: VectorVerificationResult) -> None:
        super().__init__("Vector retrieval failed security verification")
        self.result = result


class ProviderError(AegisRailError):
    """Raised when an external provider (moderation, injection, etc.) fails."""

    def __init__(
        self,
        message: str,
        provider_name: str = "",
        original_error: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(message, **kwargs)
        self.provider_name = provider_name
        self.original_error = original_error


class ApprovalRequiredError(AegisRailError):
    """Raised when content requires human approval before proceeding."""

    def __init__(
        self,
        message: str = "Human approval required",
        stage: GuardStage | None = None,
        severity: Severity = Severity.HIGH,
        request_id: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(message, **kwargs)
        self.stage = stage
        self.severity = severity
        self.request_id = request_id


class HighImpactApprovalError(AegisRailError):
    """Raised when a high-impact plan lacks exact trusted approval."""

    def __init__(self, result: HighImpactApprovalResult) -> None:
        super().__init__("High-impact plan was not authorized")
        self.result = result


class AsyncGuardRequiredError(AegisRailError):
    """Raised when synchronous evaluation would skip configured async checks."""

    pass


class RateLimitError(AegisRailError):
    """Raised when a rate limit is exceeded."""

    def __init__(
        self,
        message: str = "Rate limit exceeded",
        retry_after_seconds: float | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(message, **kwargs)
        self.retry_after_seconds = retry_after_seconds


class StateBackendError(AegisRailError):
    """Raised when durable guard state cannot be read or updated safely."""

    def __init__(self, message: str, operation: str = "", **kwargs: Any) -> None:
        super().__init__(message, **kwargs)
        self.operation = operation


class ResourceLimitError(AegisRailError):
    """Raised when a resource limit (token count, length) is exceeded."""

    pass


class ResourceBudgetError(ResourceLimitError):
    """Raised when a typed resource reservation or decompression is denied."""

    def __init__(self, result: ResourceBudgetResult | DecompressionResult) -> None:
        super().__init__("Resource consumption budget exhausted")
        self.result = result
