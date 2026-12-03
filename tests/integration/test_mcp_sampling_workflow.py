"""End-to-end client sampling admission, provider call, and release."""

from __future__ import annotations

from trustrail import (
    MCPSamplingGuard,
    SamplingIdentity,
    SamplingMessage,
    SamplingPolicy,
    SamplingRequest,
    SamplingResult,
)
from trustrail.models.enums import GuardAction, GuardStage


def test_authenticated_minimal_request_reaches_provider_and_returns_screened_result() -> None:
    from trustrail import Guard

    content_guard = Guard.silent()
    gate = MCPSamplingGuard(
        SamplingPolicy(default_model_profile="small", max_total_tokens=200),
        prompt_screener=lambda text: (
            content_guard.check(text, GuardStage.EXTERNAL_CONTENT).action != GuardAction.BLOCK
        ),
        output_screener=lambda text: (
            content_guard.check(text, GuardStage.LLM_RESPONSE).action != GuardAction.BLOCK
        ),
    )
    principal = SamplingIdentity(
        server_id="weather",
        client_request_id="call-1",
        tenant_id="tenant-1",
        user_id="user-1",
        session_id="session-1",
        sampling_negotiated=True,
        request_active=True,
    )
    request = SamplingRequest(
        request_id="sample-1",
        server_id="weather",
        client_request_id="call-1",
        tenant_id="tenant-1",
        user_id="user-1",
        session_id="session-1",
        model_profile="small",
        messages=(SamplingMessage(role="user", text="Summarize the forecast."),),
        max_tokens=30,
        max_cost_micros=500,
    )
    permit = gate.admit(request, principal)
    provider_calls = []

    def provider(proposed: SamplingRequest) -> SamplingResult:
        provider_calls.append(proposed)
        return SamplingResult(text="It will be sunny.", output_tokens=5, cost_micros=100)

    released = gate.execute(permit, request, provider)
    assert released.text == "It will be sunny."
    assert provider_calls == [request]
