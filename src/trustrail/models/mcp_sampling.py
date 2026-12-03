"""Bounded identities and capabilities for server-initiated MCP sampling."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator


class SamplingCode(StrEnum):
    """Stable sampling denial reasons."""

    BINDING = "binding"
    CAPABILITY = "capability"
    GRANT = "grant"
    CONSENT = "consent"
    PROMPT = "prompt"
    OUTPUT = "output"
    LABEL = "label"
    BUDGET = "budget"
    DEPTH = "depth"
    PERMIT = "permit"
    CANCELLED = "cancelled"


class SamplingIdentity(BaseModel):
    """Identity supplied by authenticated client transport, never by the MCP server."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_id: str = Field(min_length=1, max_length=256)
    client_request_id: str = Field(min_length=1, max_length=256)
    tenant_id: str = Field(min_length=1, max_length=256)
    user_id: str = Field(min_length=1, max_length=256)
    session_id: str = Field(min_length=1, max_length=256)
    sampling_negotiated: bool = False
    request_active: bool = False

    @field_validator("server_id", "client_request_id", "tenant_id", "user_id", "session_id")
    @classmethod
    def no_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("identity fields must not be blank")
        return value


class SamplingMessage(BaseModel):
    """Text supplied to a model with a caller-assigned data-flow label."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    role: str = Field(pattern=r"^(user|assistant)$")
    text: str = Field(min_length=1, max_length=32_768)
    label: str = Field(default="public", min_length=1, max_length=128)
    context_id: str | None = Field(default=None, min_length=1, max_length=256)


class SamplingRequest(BaseModel):
    """Exact bounded model call proposed by an MCP server."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str = Field(min_length=1, max_length=256)
    server_id: str = Field(min_length=1, max_length=256)
    client_request_id: str = Field(min_length=1, max_length=256)
    tenant_id: str = Field(min_length=1, max_length=256)
    user_id: str = Field(min_length=1, max_length=256)
    session_id: str = Field(min_length=1, max_length=256)
    model_profile: str = Field(min_length=1, max_length=256)
    messages: tuple[SamplingMessage, ...] = Field(min_length=1, max_length=32)
    context_ids: frozenset[str] = Field(default_factory=frozenset, max_length=32)
    tool_ids: frozenset[str] = Field(default_factory=frozenset, max_length=32)
    destination_id: str = Field(default="server", min_length=1, max_length=256)
    max_tokens: int = Field(ge=1, le=100_000)
    max_cost_micros: int = Field(ge=0, le=1_000_000_000)


class SamplingPolicy(BaseModel):
    """Deployment bounds. Defaults grant no context, tools, or nesting."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    default_model_profile: str = Field(min_length=1, max_length=256)
    max_total_tokens: int = Field(default=4_096, ge=1)
    max_total_cost_micros: int = Field(default=1_000_000, ge=0)
    max_calls: int = Field(default=1, ge=1)
    max_depth: int = Field(default=0, ge=0)
    max_tracked_requests: int = Field(default=10_000, ge=1)
    permit_ttl_seconds: int = Field(default=30, ge=1, le=300)
    allowed_labels: frozenset[str] = frozenset({"public"})


class SamplingGrant(BaseModel):
    """Exact independent approval; the caller must verify it out of band."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    grant_id: str = Field(min_length=1, max_length=256)
    identity: SamplingIdentity
    allowed_context_ids: frozenset[str] = frozenset()
    context_digests: dict[str, str] = Field(default_factory=dict, max_length=32)
    allowed_tool_ids: frozenset[str] = frozenset()
    allowed_model_profiles: frozenset[str] = frozenset()
    allowed_destination_ids: frozenset[str] = frozenset()
    allowed_labels: frozenset[str] = frozenset()
    allow_nested: bool = False
    expires_at: datetime

    @field_validator("expires_at")
    @classmethod
    def aware_expiry(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("expires_at must be timezone aware")
        return value


class SamplingPermit(BaseModel):
    """Opaque single-use admission handle; keep outside model and server context."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    permit_id: str
    expires_at: datetime


class SamplingResult(BaseModel):
    """Provider result bounded before release to the MCP server."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    text: str = Field(max_length=100_000)
    output_tokens: int = Field(ge=0, le=100_000)
    cost_micros: int = Field(ge=0, le=1_000_000_000)
    label: str = Field(default="public", min_length=1, max_length=128)
    destination_id: str = Field(default="server", min_length=1, max_length=256)
