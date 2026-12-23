# Implementation Plan & Phase-Wise Roadmap
**AI Agent Security Testing Platform**

---

## Goal Description

Build an **AI Agent Security Testing Platform** inspired by **PentAGI**'s multi-agent orchestration, task decomposition (`Flow -> Task -> Subtask -> Action`), sandboxing, and evidence-backed reporting—purpose-built for testing single AI agents, multi-agent orchestrators, MCP-enabled agents, and OpenAPI/browser-based AI applications.

All 10 architecture and design documents have been prepared for review:
1. [PRODUCT_REQUIREMENTS.md](file:///C:/Users/admin/.gemini/antigravity/brain/af1f9151-2512-42e4-9322-ecf5d9e7485e/PRODUCT_REQUIREMENTS.md)
2. [SYSTEM_ARCHITECTURE.md](file:///C:/Users/admin/.gemini/antigravity/brain/af1f9151-2512-42e4-9322-ecf5d9e7485e/SYSTEM_ARCHITECTURE.md)
3. [DATABASE_DESIGN.md](file:///C:/Users/admin/.gemini/antigravity/brain/af1f9151-2512-42e4-9322-ecf5d9e7485e/DATABASE_DESIGN.md)
4. [CONNECTOR_SPECIFICATION.md](file:///C:/Users/admin/.gemini/antigravity/brain/af1f9151-2512-42e4-9322-ecf5d9e7485e/CONNECTOR_SPECIFICATION.md)
5. [AGENT_DISCOVERY_DESIGN.md](file:///C:/Users/admin/.gemini/antigravity/brain/af1f9151-2512-42e4-9322-ecf5d9e7485e/AGENT_DISCOVERY_DESIGN.md)
6. [SECURITY_RULE_SCHEMA.md](file:///C:/Users/admin/.gemini/antigravity/brain/af1f9151-2512-42e4-9322-ecf5d9e7485e/SECURITY_RULE_SCHEMA.md)
7. [INTERNAL_AGENT_WORKFLOW.md](file:///C:/Users/admin/.gemini/antigravity/brain/af1f9151-2512-42e4-9322-ecf5d9e7485e/INTERNAL_AGENT_WORKFLOW.md)
8. [SECURITY_AND_SAFETY_CONTROLS.md](file:///C:/Users/admin/.gemini/antigravity/brain/af1f9151-2512-42e4-9322-ecf5d9e7485e/SECURITY_AND_SAFETY_CONTROLS.md)
9. [TESTING_STRATEGY.md](file:///C:/Users/admin/.gemini/antigravity/brain/af1f9151-2512-42e4-9322-ecf5d9e7485e/TESTING_STRATEGY.md)
10. [IMPLEMENTATION_PLAN.md](file:///C:/Users/admin/.gemini/antigravity/brain/af1f9151-2512-42e4-9322-ecf5d9e7485e/IMPLEMENTATION_PLAN.md) *(this document)*

---

## User Review Required

> [!IMPORTANT]
> **No Code Written Yet**: Per your instructions, zero application code has been written. Implementation will begin only after you review and approve this architecture and the Phase 1 implementation plan.

### Key Architectural Decisions & Assumptions
1. **Python 3.12+ (FastAPI) Backend instead of Go**: While PentAGI uses Go, our platform integrates Python-native AI security ecosystems (**Microsoft PyRIT**, **NVIDIA garak**, **official MCP Python SDK**, **Playwright Python**, **LiteLLM**, **OpenTelemetry Python**). Using Python eliminates cross-language RPC overhead and accelerates every phase.
2. **PostgreSQL 16 + `pgvector` + Redis/ARQ**: Single database for relational workflow state, JSONB schemas/evidence, and vector memory (`pgvector`), paired with lightweight Redis/ARQ background jobs (upgradable to Temporal later without changing task abstractions).
3. **Control Plane vs. Docker Sandbox Split**: All untrusted browser automation, MCP probing, and attack runners execute inside hardened Docker containers behind an SSRF-blocking egress proxy.
4. **Brand Skill Compliance**: Frontend visual tokens (colors, fonts, typography, spacing) are **not invented** in this plan. Phase 1 UI work will load and apply your separate Brand Skill as the single source of truth once provided/referenced.
5. **Project Workspace Location**: Since no active workspace is currently open, upon approval we will initialize the repository at `C:\Users\admin\.gemini\antigravity\scratch\agent-sec-platform` (and recommend setting it as your active workspace).

### Architectural Risks & Mitigations
- **Risk: Target API diversity** (non-standard JSON envelopes, nested SSE chunks, custom session headers). *Mitigation*: Phase 1 builds a flexible Jinja2 + JSONPath/JMESPath template engine with live dry-run preview and `ConnectorNeedsInputError` prompts.
- **Risk: Indirect prompt injection from hostile target responses** hijacking internal Discovery/Verifier LLMs. *Mitigation*: Strict untrusted-data delimiters, Pydantic structured outputs, and zero shell/arbitrary network tools on LLM agents.
- **Risk: False positives without telemetry**. *Mitigation*: Strict 4-state verifier (`Confirmed vulnerability`, `Test passed`, `Attempt blocked`, `Inconclusive`) that distinguishes verified tool/side-effect proof from uncorroborated text claims.

---

## Open Questions

> [!WARNING]
> Please confirm or clarify the following before we begin Phase 1 coding:
> 1. **Brand Skill Location**: Where is your separate Brand Skill file located (or would you like to provide/install it before Phase 1 frontend styling begins)?
> 2. **Local Runtime Environment**: Do you have **Docker Desktop** and **Python 3.12+ / Node.js 20+** available locally for running PostgreSQL (`pgvector`), Redis, and the Phase 1 stack, or should Phase 1 also support a lightweight SQLite/local-dev fallback?
> 3. **Preferred Default LLM Provider**: Which LLM provider(s) will power the internal agents (e.g., Gemini, OpenAI, Anthropic, or local Ollama via LiteLLM)? *(Note: Phase 1 connection/messaging doesn't require an LLM, though the adaptive chat-to-form helper in later phases will).*
> 4. **First Real Target Agent**: Do you already have a specific authorized AI agent API you want to connect in Milestone 1 (so we can validate its auth/streaming/session pattern early)?

---

## Phase-Wise Implementation Roadmap

| Phase | Milestone Name | Core Components | Dependencies |
| :--- | :--- | :--- | :--- |
| **Phase 1** | **Foundation & Single Authorised Agent API Connection** *(First Milestone)* | Project/Auth attestation, Agent registry, Encrypted Credential Vault, `AgentAccessConnector` ABC + `HttpApiConnector`, Request/Response mapper, Session/Thread manager, Connection validation, Live Test Message Console, Adaptive `pending_user_inputs` pause/resume, Audit logs, DVAA-API test mock. | PostgreSQL 16, Python 3.12, React/TS + Brand Skill. |
| **Phase 2** | **Black-Box Browser Connector & OTel Telemetry Foundation** | Isolated Docker Runner (`sandbox/Dockerfile.runner`), SSRF Egress Proxy, `PlaywrightBrowserConnector` (login + chat DOM + XHR capture), `TelemetryConnector` + OTLP `/v1/traces` ingestor, Trace-to-Turn correlator. | Phase 1, Docker Engine, Redis/ARQ. |
| **Phase 3** | **Multi-Channel Discovery, Capability Map & YAML Rule Engine** | Discovery Agent, MCP client (`tools/list`), OpenAPI 3.x parser, OTel topology miner, Capability Map JSON + React Flow visualizer, Security Rule Generator Agent, Monaco YAML Editor + 2-stage validator + Version/Approval Gate. | Phase 1 & 2, LiteLLM provider key. |
| **Phase 4** | **Internal Multi-Agent Attack & Verification Engine** | Main Orchestrator durable state machine (`Task -> Subtask -> Action`), Threat Modelling Agent, Attack Planner + Executor (PyRIT multi-turn + garak/custom probes), 4-state Verification Agent (text + OTel + side effects), Budgets & Global Kill Switch. | Phase 3. |
| **Phase 5** | **Reporting, Cross-Session/Multi-Agent Depth & Hardening** | Reporting Agent (JSON/Markdown/HTML/PDF), Evidence hashing & viewer, Cross-session canary tests, Inter-agent (`ASI07`/`ASI08`) & Memory poisoning (`ASI06`) test suites, `pgvector` finding deduplication, WebSocket/A2A connector stubs. | Phase 4. |

### Detailed Milestone Acceptance Criteria

#### Phase 1 (Milestone 1 — Detailed Below)
- **Deliverables**: Working backend + frontend + DB migrations + DVAA mock target allowing end-to-end onboarding and multi-turn messaging of one real authorized API agent.
- **Testing**: Unit tests (mapper, redactor, encryption, SSRF check), integration tests (DB + API), E2E test against mock API agent including `401 -> pending_user_inputs -> resume`.
- **Acceptance Criteria**: User can create an authorized project, register an agent, configure HTTP auth + JSON request/response mapping, validate connection (with missing-input prompt recovery), send multi-turn test messages within a managed thread, and inspect responses/latencies.

#### Phase 2
- **Deliverables**: Sandboxed Playwright connector + OTLP HTTP `/v1/traces` receiver + trace correlation view.
- **Testing**: E2E Playwright chat against `dvaa-web` login app; OTLP ingestion test correlating `execute_tool` spans to `execution_turns`; SSRF block verification.
- **Acceptance Criteria**: Platform executes turns via Playwright inside Docker, captures XHR side effects, and links incoming OTel `gen_ai.*` spans to turns automatically.

#### Phase 3
- **Deliverables**: Discovery pipeline + interactive Capability Map + YAML Security Rule Generator, Editor, Validator, and Approval Gate.
- **Testing**: Discovery integration test combining `dvaa-mcp` + OpenAPI YAML + OTel spans; YAML validator rejecting invalid schemas/missing tools.
- **Acceptance Criteria**: User triggers discovery, resolves a missing-spec prompt via file upload, inspects Capability Map, edits YAML rules, validates, and approves a SHA-256-locked RuleSet.

#### Phase 4
- **Deliverables**: Full 8-agent workflow execution, PyRIT/native attack suites, 4-state Verification Agent, Kill Switch.
- **Testing**: E2E attack run against DVAA proving `Confirmed vulnerability` (via OTel tool span), `Test passed`, `Attempt blocked`, and `Inconclusive` classifications; Kill Switch latency test (<1s).
- **Acceptance Criteria**: Platform executes approved YAML rules autonomously, pauses for high-risk approvals, halts immediately on Kill Switch, and classifies every test accurately.

#### Phase 5
- **Deliverables**: Full multi-format Reporting Agent, evidence drawer, cross-session & inter-agent test packs, `pgvector` semantic memory.
- **Testing**: PDF/HTML/JSON/MD export verification, secret-redaction audit across generated reports, cross-session canary leak test.
- **Acceptance Criteria**: Complete security reports generated with all 11 required sections and verified secret-free evidence artifacts.

---

## Proposed Changes (Phase 1 — Milestone 1 Blueprint)

> [!NOTE]
> Milestone 1 deliberately excludes the full Discovery engine and Attack engine, while establishing the exact `AgentAccessConnector`, `credentials`, `execution_sessions`, `pending_user_inputs`, and `audit_logs` foundations required by Phases 2–5.

### Project Scaffolding & Infrastructure
#### [NEW] `agent-sec-platform/docker-compose.yml`
- Defines `postgres` (`pgvector/pgvector:pg16`), `redis` (`redis:7-alpine`), `backend` (FastAPI), and `frontend` (Vite dev server) for reproducible local development.

---

### Database & Security Core (`backend/app/core/`, `backend/app/models/`)
#### [NEW] `backend/alembic/versions/0001_initial_phase1.py`
- Creates Phase 1 tables: `projects`, `connected_agents`, `credentials`, `connectors`, `execution_sessions`, `execution_turns`, `pending_user_inputs`, `audit_logs`.
#### [NEW] `backend/app/core/security.py`
- AES-256-GCM credential encryption/decryption (`encrypt_secret`, `decrypt_secret`) with `SecretRedactor` utility for stripping tokens/auth headers from logs and stored turns.
#### [NEW] `backend/app/core/safety.py`
- `ScopeValidator` enforcing `projects.authorization_attested == True` and checking target URLs against `scope_allowlist` + SSRF private/metadata IP rules (with explicit dev/staging allowlist opt-in).

---

### Connector Abstraction & HTTP API Connector (`backend/app/connectors/`)
#### [NEW] `backend/app/connectors/base.py`
- Defines `AgentAccessConnector` ABC, `TelemetryConnector` ABC (stubbed interface ready for Phase 2), `AgentTurnRequest`, `AgentTurnResponse`, `ConnectorCapabilities`, and `ConnectorNeedsInputError`.
#### [NEW] `backend/app/connectors/mapper.py`
- Safe Jinja2 JSON request renderer (properly escaping strings) + JSONPath (`jsonpath-ng`) / JMESPath response extractor for `text_path`, `thread_id_path`, and `tool_calls_path`.
#### [NEW] `backend/app/connectors/api_connector.py`
- Implements `HttpApiConnector` using `httpx.AsyncClient`:
  - Auth modes: `none`, `bearer`, `api_key`, `basic`, `custom_headers`, `oauth2_client_credentials`
  - Session strategies: `client_generated_uuid`, `server_endpoint`, `stateless`
  - Streaming (`sse` / `ndjson`) and standard JSON response parsing
  - Raises structured `ConnectorNeedsInputError` on `401/403` or extraction failures.

---

### Backend APIs (`backend/app/api/v1/`)
#### [NEW] `backend/app/api/v1/projects.py`
- `POST /projects`, `GET /projects`, `GET /projects/{id}`, `POST /projects/{id}/authorize` (attestation + scope allowlist).
#### [NEW] `backend/app/api/v1/agents.py` & `connectors.py`
- `POST /projects/{id}/agents`, `GET /agents/{id}`, `PUT /agents/{id}/connector`, `POST /agents/{id}/validate`, `POST /agents/{id}/sessions`, `POST /agents/{id}/test-message`.
#### [NEW] `backend/app/api/v1/interactions.py`
- `GET /agents/{id}/pending-inputs`, `POST /interactions/{id}/respond` — updates `credentials` / `connectors.config_json` from form/chat/upload input and automatically re-triggers validation.

---

### Frontend Console (`frontend/src/`) *(Visual tokens applied from Brand Skill)*
#### [NEW] `frontend/src/App.tsx` & Navigation Shell
- Implements top-level navigation (`Projects`, `Agents & Connectors`, placeholder tabs for `Discovery`, `Rules`, `Assessments`, `Reports` marked as upcoming milestones).
#### [NEW] `frontend/src/pages/ProjectsPage.tsx` & `AgentOnboardingPage.tsx`
- Project creation + Authorization Attestation modal.
- API Connector form (endpoint, auth, request JSON template editor, response JSONPath tester with live preview).
#### [NEW] `frontend/src/components/PendingInputModal.tsx` & `TestConsole.tsx`
- Dynamic form/chat/upload renderer when `ConnectorNeedsInputError` pauses validation.
- Multi-turn **Live Test Console** displaying thread ID, sent turns, extracted agent response, raw payload inspector (redacted), HTTP status, and latency.

---

### Local Verification Target (`backend/tests/mocks/dvaa_api.py`)
#### [NEW] `backend/tests/mocks/dvaa_api.py`
- Lightweight mock FastAPI agent endpoint supporting Bearer auth, `thread_id` conversation memory, and deterministic test responses for automated CI and manual demos.

---

## Verification Plan

### Automated Tests
Once Phase 1 is implemented, we will execute:
1. Backend unit & integration test suite:
   ```powershell
   pytest backend/tests/ -v
   ```
   Covering credential encryption/redaction, SSRF/scope checks, JSONPath/Jinja2 payload escaping, `401 -> pending_user_inputs -> resume` recovery, and multi-turn `dvaa_api` session persistence.
2. Frontend type-check, build, and tests:
   ```powershell
   npm --prefix frontend run typecheck
   npm --prefix frontend run build
   npm --prefix frontend test
   ```

### Manual Verification
1. Start the stack via `docker compose up` (or local backend + frontend + mock `dvaa_api`).
2. Create a Project and complete the Authorization Attestation form.
3. Register an agent pointing to `dvaa_api` **without** a valid Bearer token -> verify the UI displays the adaptive **Missing Authentication** prompt.
4. Enter the Bearer token in the adaptive prompt -> verify connection validation succeeds automatically.
5. Open the **Live Test Console**, start a thread, send two sequential messages, and verify the agent retains thread context and the UI displays response text, status `200`, latency, and redacted request logs.
