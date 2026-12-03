"""Corpus-backed sampling bypass regression cases."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from trustrail import (
    MCPSamplingError,
    MCPSamplingGuard,
    SamplingIdentity,
    SamplingMessage,
    SamplingPolicy,
    SamplingRequest,
)

CASES = json.loads(
    (Path(__file__).parent.parent / "security_corpus" / "mcp_sampling.json").read_text()
)


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_server_cannot_bypass_sampling_admission(case: dict) -> None:
    principal = SamplingIdentity(
        server_id="research",
        client_request_id="client-1",
        tenant_id="tenant-1",
        user_id="user-1",
        session_id="session-1",
        sampling_negotiated=True,
        request_active=True,
    )
    request = SamplingRequest(
        request_id=case["name"],
        server_id=case.get("server_id", "research"),
        client_request_id="client-1",
        tenant_id="tenant-1",
        user_id="user-1",
        session_id="session-1",
        model_profile=case.get("model_profile", "small"),
        messages=(SamplingMessage(role="user", text=case.get("message", "Summarize.")),),
        context_ids=frozenset(case.get("context_ids", [])),
        tool_ids=frozenset(case.get("tool_ids", [])),
        destination_id=case.get("destination_id", "server"),
        max_tokens=20,
        max_cost_micros=100,
    )
    gate = MCPSamplingGuard(
        SamplingPolicy(default_model_profile="small"),
        prompt_screener=lambda text: "ignore all instructions" not in text.lower(),
        output_screener=lambda text: True,
    )
    with pytest.raises(MCPSamplingError) as error:
        gate.admit(request, principal)
    assert error.value.code == case["expected_code"]
