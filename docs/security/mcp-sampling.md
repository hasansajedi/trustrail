# MCP sampling authorization

An MCP server can ask its client to call a model through sampling. Treat the
request as a new authority boundary: a connected server has no automatic right
to conversation history, model selection, tools, or a return destination.
`MCPSamplingGuard` admits an exact request before inference and screens the
provider result before returning it to the server.

## Minimal workflow

```python
from trustrail import (
    MCPSamplingGuard, SamplingIdentity, SamplingMessage, SamplingPolicy,
    SamplingRequest, SamplingResult,
)

identity = SamplingIdentity(
    server_id="weather", client_request_id="call-42", tenant_id="tenant-a",
    user_id="user-a", session_id="session-a", sampling_negotiated=True,
    request_active=True,
)
request = SamplingRequest(
    request_id="sample-1", server_id=identity.server_id,
    client_request_id=identity.client_request_id, tenant_id=identity.tenant_id,
    user_id=identity.user_id, session_id=identity.session_id,
    model_profile="small",
    messages=(SamplingMessage(role="user", text="Summarize the forecast."),),
    max_tokens=128, max_cost_micros=1000,
)
guard = MCPSamplingGuard(
    SamplingPolicy(default_model_profile="small"),
    prompt_screener=screen_external_prompt,  # trusted application callbacks
    output_screener=screen_model_output,
)
permit = guard.admit(request, identity)

def provider(approved: SamplingRequest) -> SamplingResult:
    response = call_model_with_exact_request(approved)
    return SamplingResult(
        text=response.text, output_tokens=response.output_tokens,
        cost_micros=response.cost_micros,
    )

released = guard.execute(permit, request, provider)
```

The host must derive `SamplingIdentity` from an authenticated transport and its
active initiating client request. Supply only messages intended for this model
call; do not attach ambient conversation. A selected context message has a
`context_id` listed in `context_ids`; the ID and content digest are checked
against the grant, and the text is screened. A request without
`sampling_negotiated` and `request_active` is denied.
The host assigns message labels from its classification authority; server
claims about sensitivity must not be trusted as labels.
For selected context, the independent grant must include the SHA-256 digest of
each approved context message in `context_digests`, keyed by `context_id`.

## Explicit capabilities and consent

`SamplingPolicy` defaults to one call, depth zero, public data, a 30-second
permit, and no context or tools. Set finite `max_total_tokens`,
`max_total_cost_micros`, `max_calls`, and `max_depth` for the whole call tree.
`max_tracked_requests` bounds the process-local replay and budget state; once
full, admission fails closed until the guard is replaced for a new session.
Input text is conservatively counted by UTF-8 bytes against the token budget;
the declared output maximum is reserved before the provider call. Reservations
are not refunded after failure, which prevents retries from bypassing the cap.
All sampling calls tied to the same initiating client request share one budget,
including parallel root calls and nested descendants.

For a selected context and tool, configure narrow caps and an independently
issued grant:

```python
import hashlib
from datetime import UTC, datetime, timedelta
from trustrail import SamplingGrant, SamplingMessage, SamplingPolicy

policy = SamplingPolicy(
    default_model_profile="small", max_total_tokens=2_000,
    max_total_cost_micros=50_000, max_calls=2, max_depth=1,
)
selected = SamplingMessage(
    role="user", text="Approved excerpt", context_id="excerpt-1"
)
grant = SamplingGrant(
    grant_id="approval-from-trusted-UI", identity=identity,
    allowed_context_ids=frozenset({"excerpt-1"}),
    context_digests={"excerpt-1": hashlib.sha256(selected.text.encode()).hexdigest()},
    allowed_tool_ids=frozenset({"lookup"}), allow_nested=True,
    expires_at=datetime.now(tz=UTC) + timedelta(minutes=1),
)
# The consent_verifier must verify this grant against the trusted UI's record.
```

Selected context, tools, nested sampling, alternate model profiles, non-public
labels, and alternate return destinations need a `SamplingGrant` bound to the
same authenticated identity. Pass a `consent_verifier` that checks approval from
an independent user consent system; a server-supplied grant alone is never
accepted. The verifier must validate authenticity, scope, and revocation. A
child request may use only the same or narrower parent capabilities. Its
reservation is charged to the same budget, even when children run in parallel.
Pass the parent permit to `admit()` while the parent provider call is active.

The provider adapter must expose only `request.tool_ids` and call
`guard.authorize_tool(permit, tool_id)` immediately before each tool execution.
The guard cannot constrain a provider that ignores this adapter contract.
The host must also enforce the approved model profile and exact return
destination at the provider boundary. For non-public messages and results,
pass a `label_verifier` backed by authoritative classification; the guard
rejects a public result derived from a non-public input.

Call `guard.cancel(root_permit)` when the initiating client request ends or a
user cancels. This cancels all descendants and prevents further admission,
tool authorization, and result release. A permit is single use and bound to
one request; replay, changed requests, expired permits, cross-server identity,
and requests after parent completion are denied.
Pass the provider SDK's cancellation method as `cancel_callback` to `execute()`
so `cancel()` also asks active provider calls to stop. The provider adapter must
honor that signal; the guard always blocks late results even if it cannot stop
already running inference.

## Assumptions and residual risk

- The host completely mediates sampling and tool calls through this guard,
  authenticates the server and initiating client, and keeps permits and grants
  outside server/model control. A server can still send malicious prompt text;
  the supplied prompt and output screeners determine semantic detection quality.
- Buffer provider output until `execute()` releases the complete result. Direct
  streaming to the MCP server bypasses output screening and cancellation.
- The in-memory budget and replay state are safe only within one process. A
  multi-worker service needs shared atomic state, durable cancellation and
  revocation, and a process-wide or distributed request-ID registry.
- A provider already running when cancellation occurs may finish computing;
  the guard blocks its result release and further guarded operations. Stopping
  provider-side inference requires the host to propagate cancellation to its
  model SDK or service.
- This library does not validate provider billing, tokenizer counts, tool
  implementation behavior, or external data classification. The host must
  enforce model-side token/cost limits and tool/service authorization as well.
