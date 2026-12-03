# Changelog

All notable changes to trustrail will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- OWASP AISVS C10 server-initiated MCP sampling admission with authenticated
  request binding, explicit consent grants for context/tools/model/destination,
  shared nested budgets, single-use permits, cancellation, and screened result
  release ([#127](https://github.com/hasansajedi/trustrail/issues/127)).

- OWASP AISVS C10 MCP transport admission with canonical endpoint, Host, and
  Origin allow-lists; TLS and peer-identity requirements; DNS rebinding and
  private-address defenses; explicit trusted-proxy chains; version downgrade
  and capability-negotiation checks; payload, header, redirect, timeout, and
  connection bounds; controlled-local stdio authorization; content-free audit
  evidence; and an adversarial security corpus
  ([#90](https://github.com/hasansajedi/trustrail/issues/90)).
- OWASP AISVS C4 model-loading and workload-admission controls with typed,
  integrity-bound artifact, loader, sandbox, mount, egress, credential, device,
  resource, and teardown manifests; default-deny executable serialization with
  artifact-specific exceptions; tenant/environment/runtime attestations;
  external enforcement hooks; authenticated cleanup verification; and an
  adversarial security corpus
  ([#40](https://github.com/hasansajedi/trustrail/issues/40)).
- OWASP RAG/LLM03/LLM04 ingestion-connector admission with Ed25519-signed
  publisher manifests and independent control evidence; per-sync effective-state
  drift checks for artifacts, parsers, sources, credentials, transforms,
  schedules, egress, content types, scopes, and sandboxing; signed document
  provenance; partial-failure quarantine; transitive downstream impact tracing;
  and an adversarial security corpus
  ([#97](https://github.com/hasansajedi/trustrail/issues/97)).
- OWASP AISVS C2 bounded cross-turn jailbreak campaign detection with
  privacy-safe ordered trajectory features, tenant/user/session isolation,
  expiring CAS state, replay and out-of-order defenses, configurable progressive
  responses, fragment reconstruction, and benign/adversarial security corpora
  ([#100](https://github.com/hasansajedi/trustrail/issues/100)).
- OWASP browser and computer-use isolation with integrity-sealed tenant,
  identity, profile, origin, authentication, action, file, clipboard, and
  download session manifests; explicitly untrusted page/pixel/accessibility
  observations; hidden/overlaid/cross-origin and secret-flow defenses; exact
  single-use approvals for sensitive actions; quarantined expected downloads;
  and an adversarial security corpus
  ([#102](https://github.com/hasansajedi/trustrail/issues/102)).
- OWASP AISVS C2 trusted context assembly with typed origin, role, trust,
  tenant, purpose, provenance, and instruction-permission zones; deterministic
  hierarchy and data-only external context; provider-reserved boundary,
  template, and Unicode-smuggling defenses; signed content-free manifests; and
  exact pre-provider adapter verification with an adversarial security corpus
  ([#101](https://github.com/hasansajedi/trustrail/issues/101)).
- OWASP MCP03/MCP10 integrity controls for canonical resources, templates,
  prompts, arguments, annotations, icons, MIME types, subscription identities,
  and completion contracts; signed discovery and approval snapshots;
  reapproval-safe diffs; live provenance, authorization, identity, schema,
  size, media-type, template, update, and injection validation; and an
  adversarial security corpus
  ([#92](https://github.com/hasansajedi/trustrail/issues/92)).
- OWASP MCP10 sensitive-data flow controls with Ed25519-signed origin, tenant,
  user, purpose, sensitivity, sink, transformation, and transitive lineage
  labels; conservative propagation across model, retrieval, memory, tool, agent,
  stream, and MCP boundaries; laundering-resistant sink enforcement;
  independently signed declassification; content-free evidence; and an
  adversarial security corpus
  ([#94](https://github.com/hasansajedi/trustrail/issues/94)).
- OWASP AISVS C7 citation-integrity controls with stable source, chunk, claim,
  retrieval, and transformation evidence; Ed25519 attributions bound to the
  exact response and source snapshot; provider-neutral support and contradiction
  thresholds; impact-aware stale/inaccessible/unsupported evidence handling;
  redacted diagnostics; and an adversarial regression corpus
  ([#96](https://github.com/hasansajedi/trustrail/issues/96)).
- OWASP AISVS C7 strict structured-output contracts with closed objects,
  bounded arrays, discriminated unions, coercion-free parsing, ambiguous JSON
  and Unicode rejection, exact schema/object/context bindings for downstream
  use, bounded full-response repair, content-free audit evidence, and an
  adversarial security corpus
  ([#99](https://github.com/hasansajedi/trustrail/issues/99)).

### Fixed

- Dependency-audit CI now upgrades its bootstrap `pip` and `setuptools` before
  scanning to remediate vulnerable runner-bundled package-management tooling.

## [0.1.4] - 2026-10-10

### Added

- OWASP AISVS C10 MCP OAuth resource-server controls with pinned Ed25519 access
  tokens; exact issuer, audience, resource, time, client, subject, user, tenant,
  server, request, scope, and resource binding; filtered tool discovery;
  argument-level call authorization; atomic replay prevention; non-passthrough
  downstream credential brokering; and content-free audit evidence
  ([#88](https://github.com/hasansajedi/trustrail/issues/88)).
- A source-backed feature catalog, hosted runnable-examples index, and complete
  examples for MCP OAuth authorization, credential brokering, tenant-isolated
  state, and exact high-impact approvals.

## [0.1.3] - 2026-10-04

### Added

- OWASP AISVS C9.3.3 and C9.3.4 controls for canonical Ed25519-signed runtime
  tool capability manifests; executor-bound discovery and approval; fresh
  signed enforcement evidence for effects, scopes, filesystem, egress,
  credentials, resources, and data classifications; single-use dispatch
  leases; and post-execution output contract enforcement
  ([#87](https://github.com/hasansajedi/trustrail/issues/87)).
- OWASP AISVS C9.4.2 and C9.4.4 controls for canonical Ed25519-signed agent
  checkpoints and append-only execution chains that bind identity, goals, plans,
  budgets, policy revisions, authorization, pending work, prior state, and chain
  heads; detect insertion, deletion, reordering, rollback, cross-session replay,
  and partial restoration; and enforce freshness, live authorization,
  revocation, key rotation, atomic resume claims, and content-free evidence
  ([#86](https://github.com/hasansajedi/trustrail/issues/86)).
- OWASP AISVS C9.5.4 and MCP01 controls with opaque credential references,
  exact tenant/tool/resource/operation and authorized-execution binding,
  short-lived single-use capabilities, vault-backed resolution, rotation and
  revocation, content-free audit/errors, and recursive canary checks across
  prompts, outputs, tools, approvals, memory, telemetry, serialization,
  connector errors, and streams
  ([#85](https://github.com/hasansajedi/trustrail/issues/85)).
- GenAI data-lifecycle controls with integrity-bound classification, purpose,
  residency, retention, training-consent, legal-hold, subject, storage, and
  derivation labels; fail-closed use authorization; cascading tombstone-first
  deletion plans; connector receipts and deletion verification; and content-free
  audit evidence.
- OWASP AISVS C5.2.7 controls for Ed25519-signed, content-bound classification
  labels; conservative joins across transformations; complete provider,
  retrieval, persistence, logging, tool, and output boundary enforcement; and
  content-safe lineage evidence ([#82](https://github.com/hasansajedi/trustrail/issues/82)).
- OWASP AISVS C5.3 multi-tenant isolation controls with signed tenant contexts,
  domain-separated keys and integrity-bound ownership for every AI state type,
  collision and cross-tenant cache/batch/adapter/restore detection, plus explicitly
  scoped process and hardware deployment attestations
  ([#83](https://github.com/hasansajedi/trustrail/issues/83)).
- OWASP AISVS C5.1.1 and C5.2.6 controls for explicitly classified privileged AI
  operations, fresh request-bound step-up and independent approval, narrow
  single-use JIT grants, live identity/role/risk/session/policy/backend
  reauthorization, and automatic revocation on security-context changes
  ([#84](https://github.com/hasansajedi/trustrail/issues/84)).
- OWASP MCP multi-server isolation controls with independent server, namespace,
  credential, principal, and tool trust domains; explicit labeled data-flow
  edges; cross-origin instruction and shadowing detection; gateway redaction,
  approval, resource, and content-free audit hooks.
- OWASP MCP message-level integrity controls with mutually verifiable Ed25519
  request and response envelopes, authenticated identity, session, and tool
  bindings, freshness checks, bounded atomic replay protection,
  unsigned-downgrade rejection, and content-free audit events.
- OWASP MCP tool-definition integrity controls with complete canonical schema
  pinning, authenticated discovery and approval snapshots, pre-execution rug-pull
  detection, nested metadata scanning, shadowing/confusable-name rejection, and
  content-free definition diffs that require renewed consent.
- First-class async rules and external moderation, prompt-injection, sensitive-data,
  and grounding providers with deterministic execution order, bounded concurrency,
  per-check deadlines, cancellation, and explicit fail-open/fail-closed behavior.
- OWASP ASI01 agent goal-integrity controls with immutable manifests, bound plan
  steps and delegation, exact mutation approval, cumulative drift detection, and
  content-free audit evidence.
- OWASP ASI02 semantic tool controls with trusted preconditions, intent-bound
  arguments and destinations, sequence and data-flow policy, verified execution
  postconditions, chain quarantine, and compensation hooks.
- OWASP ASI03 delegated identity controls with immutable human/service/agent
  lineage, short-lived scope/audience/purpose-bound capabilities, ancestor
  revocation, privilege narrowing, and request-bound step-up and JIT grants.
- OWASP ASI05 dynamic-execution controls with explicit runtime and isolation
  policy, dangerous import and shell rejection, authenticated sandbox admission,
  bounded single-use leases, and verified output, resource, exit, and cleanup
  evidence.
- OWASP ASI06 persistent-memory taint controls with integrity-bound provenance,
  identity, tenant, purpose, transformations, and dependencies; privileged-write
  approval, split-entry and laundering detection, atomic retrieval checks,
  lineage-wide remediation, exact revalidation, and safe rebuild hooks.
- OWASP ASI08 cascading-failure controls with typed dependency and failure-domain
  policy, tenant-isolated circuit breakers, integrity-pinned fallbacks, atomic
  retry and side-effect admission, authenticated outcomes, and deterministic
  degraded-mode, cancellation, compensation, and recovery events.
- OWASP ASI10 rogue-agent controls with signed runtime invariants, correlated
  behavior and stop-compliance detection, deterministic suspension, credential
  revocation, pending-action cancellation and state quarantine, plus isolated,
  authenticated single-use recovery ([#81](https://github.com/hasansajedi/trustrail/issues/81)).

### Fixed

- FastAPI middleware now enforces `check_response_body` atomically and scans the
  complete normalized JSON value, preventing unsafe fields from being hidden by
  a safe sibling field.
- Distributions now include the PEP 561 `py.typed` marker, so downstream strict
  type checkers use Trustrail's inline annotations instead of treating the
  public API as untyped.
- Documentation now exposes the content-safety guide in site navigation and
  pins documentation dependencies to releases without their known advisories.
- High-impact approval policy digests now sort set-valued policy fields before
  hashing, preventing Python hash randomization from invalidating otherwise
  matching approval grants.

## [0.1.2] - 2026-08-31

### Added

- OWASP-aligned safeguards for prompt injection, sensitive information disclosure,
  AI supply-chain risks, data and model poisoning, unsafe output handling,
  excessive agency, system prompt leakage, vector and embedding workflows,
  misinformation and overreliance, and unbounded resource consumption.
- End-to-end developer examples covering core guards, configuration, RAG,
  streaming, agents, framework integrations, observability, testing, and
  production deployment patterns.
- Production Redis state backend with pooled async connections, versioned and
  namespaced storage, collision-safe keys, atomic TTL counters, explicit fail
  modes, and clean shutdown.

### Changed

- Guard configuration now enforces configured policy and rule controls.
- LangChain and LlamaIndex integrations now await asynchronous checks and honor
  the configured fail mode.
- The OpenAI adapter now preserves multimodal content, tool calls, tool-call IDs,
  and other structured message fields.

### Fixed

- Enforced cumulative size limits and fail-mode semantics across streaming scans.
- Preserved document provenance when caller context is merged into RAG scans.
- Applied guard transformations to fully bound positional, keyword, default, and
  variadic decorator arguments.
- Made message protection fail closed without silently removing conversation
  entries.
- Made rate-limit increments and initial TTL assignment atomic across supported
  state backends.

## [0.1.1] - 2026-08-22

### Added

- Initial release of trustrail
- Core guard engine with sync and async support
- Prompt injection detection (direct, indirect, jailbreak)
- Sensitive data detection (PII, secrets, API keys)
- Output safety validation (XSS, path traversal, shell injection)
- URL/SSRF protection
- RAG security rules
- Tool call validation
- Resource limit enforcement
- Agent session tracking
- Streaming support with cross-chunk detection
- Audit event system (LoggingAuditSink, NullAuditSink, MemoryAuditSink)
- OpenTelemetry integration (optional)
- FastAPI middleware integration
- OpenAI message/response adapter
- LangChain callback handler stub
- LlamaIndex observer stub
- CLI with check, validate-config, and explain commands
- Testing utilities (FakePromptInjectionProvider, FakeModerationProvider, etc.)
- Guard profiles: default, balanced, strict
- Decorator API: @guard.input(), @guard.output(), @guard.tool()
- Fail-open/fail-closed per guard configuration

[Unreleased]: https://github.com/hasansajedi/trustrail/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/hasansajedi/trustrail/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/hasansajedi/trustrail/releases/tag/v0.1.1
