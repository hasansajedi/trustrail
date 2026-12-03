"""Admission and release guard for server-initiated MCP sampling."""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import NoReturn, Protocol
from uuid import uuid4

from trustrail.exceptions import MCPSamplingError
from trustrail.models.mcp_sampling import (
    SamplingCode,
    SamplingGrant,
    SamplingIdentity,
    SamplingPermit,
    SamplingPolicy,
    SamplingRequest,
    SamplingResult,
)


class SamplingScreener(Protocol):
    """Independent content screen; only an explicit True permits content."""

    def __call__(self, text: str) -> bool: ...


class SamplingConsentVerifier(Protocol):
    """Verify user approval from a trusted consent authority."""

    def __call__(self, grant: SamplingGrant, identity: SamplingIdentity) -> bool: ...


class SamplingLabelVerifier(Protocol):
    """Validate a label assigned by an authoritative data classification service."""

    def __call__(self, text: str, label: str, identity: SamplingIdentity) -> bool: ...


@dataclass
class _Budget:
    tokens: int = 0
    cost_micros: int = 0
    calls: int = 0
    cancelled: bool = False


@dataclass
class _Admission:
    request: SamplingRequest
    identity: SamplingIdentity
    grant: SamplingGrant | None
    expires_at: datetime
    parent_id: str | None
    depth: int
    budget: _Budget
    executing: bool = False
    completed: bool = False
    cancel_callback: Callable[[], None] | None = None


class MCPSamplingGuard:
    """Mediates every server sampling call and every result release.

    The application must supply authenticated identity and enforce provider
    access through ``execute``. State is process-local; use one guard per
    session or add a shared atomic state layer for multi-worker deployments.
    """

    def __init__(
        self,
        policy: SamplingPolicy,
        *,
        prompt_screener: SamplingScreener,
        output_screener: SamplingScreener,
        consent_verifier: SamplingConsentVerifier | None = None,
        label_verifier: SamplingLabelVerifier | None = None,
    ) -> None:
        self._policy = policy.model_copy(deep=True)
        self._prompt_screener = prompt_screener
        self._output_screener = output_screener
        self._consent_verifier = consent_verifier
        self._label_verifier = label_verifier
        self._lock = threading.RLock()
        self._admissions: dict[str, _Admission] = {}
        self._request_ids: set[tuple[str, str, str]] = set()
        self._budgets: dict[tuple[str, str, str, str], _Budget] = {}

    def admit(
        self,
        request: SamplingRequest,
        identity: SamplingIdentity,
        *,
        grant: SamplingGrant | None = None,
        parent: SamplingPermit | None = None,
    ) -> SamplingPermit:
        """Authorize an exact request before any provider or tool invocation."""
        now = datetime.now(tz=UTC)
        if not identity.request_active or not identity.sampling_negotiated:
            self._deny(SamplingCode.CAPABILITY)
        if (
            request.server_id,
            request.client_request_id,
            request.tenant_id,
            request.user_id,
            request.session_id,
        ) != (
            identity.server_id,
            identity.client_request_id,
            identity.tenant_id,
            identity.user_id,
            identity.session_id,
        ):
            self._deny(SamplingCode.BINDING)
        input_token_bound = sum(len(message.text.encode("utf-8")) for message in request.messages)
        declared_context = {
            message.context_id for message in request.messages if message.context_id
        }
        if declared_context != request.context_ids:
            self._deny(SamplingCode.BINDING)
        if sum(message.context_id is not None for message in request.messages) != len(
            declared_context
        ):
            self._deny(SamplingCode.BINDING)
        if any(message.label not in self._policy.allowed_labels for message in request.messages):
            self._deny(SamplingCode.LABEL)
        if len({message.label for message in request.messages if message.label != "public"}) > 1:
            self._deny(SamplingCode.LABEL)

        needs_grant = bool(
            request.context_ids
            or request.tool_ids
            or request.model_profile != self._policy.default_model_profile
            or request.destination_id != "server"
            or parent is not None
            or any(message.label != "public" for message in request.messages)
        )
        if needs_grant:
            if grant is None or grant.identity != identity or grant.expires_at <= now:
                self._deny(SamplingCode.GRANT)
            if (
                not request.context_ids <= grant.allowed_context_ids
                or any(
                    message.context_id is not None
                    and grant.context_digests.get(message.context_id)
                    != hashlib.sha256(message.text.encode("utf-8")).hexdigest()
                    for message in request.messages
                )
                or not request.tool_ids <= grant.allowed_tool_ids
                or (
                    request.model_profile != self._policy.default_model_profile
                    and request.model_profile not in grant.allowed_model_profiles
                )
                or (
                    request.destination_id != "server"
                    and request.destination_id not in grant.allowed_destination_ids
                )
                or any(
                    message.label != "public" and message.label not in grant.allowed_labels
                    for message in request.messages
                )
                or (parent is not None and not grant.allow_nested)
            ):
                self._deny(SamplingCode.GRANT)
            if (
                self._consent_verifier is None
                or self._consent_verifier(grant, identity) is not True
            ):
                self._deny(SamplingCode.CONSENT)
        for message in request.messages:
            if self._prompt_screener(message.text) is not True:
                self._deny(SamplingCode.PROMPT)
            if message.label != "public" and (
                self._label_verifier is None
                or self._label_verifier(message.text, message.label, identity) is not True
            ):
                self._deny(SamplingCode.LABEL)

        with self._lock:
            request_key = (identity.tenant_id, identity.session_id, request.request_id)
            if request_key in self._request_ids:
                self._deny(SamplingCode.PERMIT)
            if len(self._request_ids) >= self._policy.max_tracked_requests:
                self._deny(SamplingCode.BUDGET)
            parent_id: str | None = None
            if parent is None:
                depth = 0
                budget_key = (
                    identity.tenant_id,
                    identity.user_id,
                    identity.session_id,
                    identity.client_request_id,
                )
                budget = self._budgets.setdefault(budget_key, _Budget())
                if budget.cancelled:
                    self._deny(SamplingCode.CANCELLED)
            else:
                parent_id = parent.permit_id
                ancestor = self._get_live(parent, now)
                if ancestor.identity != identity or not ancestor.executing:
                    self._deny(SamplingCode.BINDING)
                depth = ancestor.depth + 1
                budget = ancestor.budget
                if budget.cancelled:
                    self._deny(SamplingCode.CANCELLED)
                if depth > self._policy.max_depth:
                    self._deny(SamplingCode.DEPTH)
                # A child may use only the same or narrower approved capabilities.
                if (
                    not request.context_ids <= ancestor.request.context_ids
                    or not request.tool_ids <= ancestor.request.tool_ids
                    or request.model_profile != ancestor.request.model_profile
                    or request.destination_id != ancestor.request.destination_id
                    or not {message.label for message in request.messages}
                    <= {message.label for message in ancestor.request.messages}
                    or any(
                        child.context_id is not None
                        and not any(
                            parent_message.context_id == child.context_id
                            and parent_message.text == child.text
                            for parent_message in ancestor.request.messages
                        )
                        for child in request.messages
                    )
                ):
                    self._deny(SamplingCode.GRANT)
            if (
                budget.calls >= self._policy.max_calls
                or budget.tokens + input_token_bound + request.max_tokens
                > self._policy.max_total_tokens
                or budget.cost_micros + request.max_cost_micros > self._policy.max_total_cost_micros
            ):
                self._deny(SamplingCode.BUDGET)
            budget.calls += 1
            budget.tokens += input_token_bound + request.max_tokens
            budget.cost_micros += request.max_cost_micros
            permit = SamplingPermit(
                permit_id=uuid4().hex,
                expires_at=now + timedelta(seconds=self._policy.permit_ttl_seconds),
            )
            self._admissions[permit.permit_id] = _Admission(
                request=request.model_copy(deep=True),
                identity=identity.model_copy(deep=True),
                grant=grant.model_copy(deep=True) if grant else None,
                expires_at=permit.expires_at,
                parent_id=parent_id,
                depth=depth,
                budget=budget,
            )
            self._request_ids.add(request_key)
            return permit

    def execute(
        self,
        permit: SamplingPermit,
        request: SamplingRequest,
        provider: Callable[[SamplingRequest], SamplingResult],
        *,
        cancel_callback: Callable[[], None] | None = None,
    ) -> SamplingResult:
        """Consume a permit once, invoke provider, and screen result before release."""
        with self._lock:
            admission = self._get_live(permit, datetime.now(tz=UTC))
            if admission.executing or admission.completed or admission.request != request:
                self._deny(SamplingCode.PERMIT)
            admission.executing = True
            admission.cancel_callback = cancel_callback
        try:
            result = provider(admission.request.model_copy(deep=True))
        except BaseException:
            with self._lock:
                admission.completed = True
                admission.executing = False
            raise
        try:
            with self._lock:
                self._get_live(permit, datetime.now(tz=UTC))
                if any(
                    child.parent_id == permit.permit_id and child.executing
                    for child in self._admissions.values()
                ):
                    self._deny(SamplingCode.PERMIT)
                if not isinstance(result, SamplingResult):
                    self._deny(SamplingCode.OUTPUT)
                if (
                    result.output_tokens > request.max_tokens
                    or result.cost_micros > request.max_cost_micros
                ):
                    self._deny(SamplingCode.BUDGET)
                if result.destination_id != request.destination_id:
                    self._deny(SamplingCode.BINDING)
                if result.label not in self._policy.allowed_labels:
                    self._deny(SamplingCode.LABEL)
                nonpublic_labels = {
                    message.label for message in request.messages if message.label != "public"
                }
                if nonpublic_labels and result.label not in nonpublic_labels:
                    self._deny(SamplingCode.LABEL)
                if result.label != "public" and (
                    admission.grant is None
                    or admission.grant.expires_at <= datetime.now(tz=UTC)
                    or result.label not in admission.grant.allowed_labels
                    or self._label_verifier is None
                    or self._label_verifier(result.text, result.label, admission.identity)
                    is not True
                ):
                    self._deny(SamplingCode.LABEL)
            if self._output_screener(result.text) is not True:
                self._deny(SamplingCode.OUTPUT)
            with self._lock:
                self._get_live(permit, datetime.now(tz=UTC))
                return result
        finally:
            with self._lock:
                admission.completed = True
                admission.executing = False

    def authorize_tool(self, permit: SamplingPermit, tool_id: str) -> None:
        """Check every nested tool invocation against the active exact grant."""
        with self._lock:
            admission = self._get_live(permit, datetime.now(tz=UTC))
            if not admission.executing or tool_id not in admission.request.tool_ids:
                self._deny(SamplingCode.GRANT)

    def cancel(self, permit: SamplingPermit) -> None:
        """Cancel the entire sampling tree, including active parallel children."""
        with self._lock:
            admission = self._admissions.get(permit.permit_id)
            if admission is None or admission.expires_at != permit.expires_at:
                self._deny(SamplingCode.PERMIT)
            admission.budget.cancelled = True
            callbacks = [
                item.cancel_callback
                for item in self._admissions.values()
                if item.budget is admission.budget
                and item.executing
                and item.cancel_callback is not None
            ]
        failure: Exception | None = None
        for callback in callbacks:
            try:
                callback()
            except Exception as error:
                # The tree remains cancelled even if provider cancellation fails.
                failure = error
                continue
        if failure is not None:
            raise MCPSamplingError(SamplingCode.CANCELLED.value) from failure

    def _get_live(self, permit: SamplingPermit, now: datetime) -> _Admission:
        admission = self._admissions.get(permit.permit_id)
        if admission is None or admission.expires_at != permit.expires_at:
            self._deny(SamplingCode.PERMIT)
        if admission.budget.cancelled:
            self._deny(SamplingCode.CANCELLED)
        if admission.expires_at <= now:
            self._deny(SamplingCode.PERMIT)
        if admission.grant is not None and admission.grant.expires_at <= now:
            self._deny(SamplingCode.GRANT)
        if admission.parent_id is not None:
            parent_id: str | None = admission.parent_id
            while parent_id is not None:
                parent = self._admissions[parent_id]
                if (
                    not parent.executing
                    or parent.completed
                    or parent.expires_at <= now
                    or (parent.grant is not None and parent.grant.expires_at <= now)
                ):
                    self._deny(SamplingCode.PERMIT)
                parent_id = parent.parent_id
        return admission

    @staticmethod
    def _deny(code: SamplingCode) -> NoReturn:
        raise MCPSamplingError(code.value)
