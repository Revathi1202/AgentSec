# Product Requirements Document (PRD)
**AI Agent Security Testing Platform**

---

## 1. Executive Summary & Product Vision

Modern AI applications have evolved from single-turn prompt wrappers into autonomous, tool-using, multi-agent systems connected via protocols such as Model Context Protocol (MCP), OpenAPI, and Agent-to-Agent (A2A). Traditional LLM scanners and static web vulnerability tools fail to uncover agentic risks because vulnerabilities emerge from **reasoning loops, tool invocations, memory persistence, privilege delegation, and inter-agent handoffs**—not just text responses.

Inspired by **PentAGI**'s multi-agent orchestration, task decomposition, sandboxing, and evidence-backed reporting, this platform provides an **adaptive, human-in-the-loop AI Agent Security Testing Platform**. It connects to an authorized customer AI agent or multi-agent application, discovers its capabilities, generates inspectable YAML security rules, executes controlled multi-turn attacks, verifies **actual tool and agent behavior**, and produces actionable security reports.

---

## 2. Target Users & Personas

| Persona | Primary Goals | Key Needs |
| :--- | :--- | :--- |
| **AI Security Engineer / Red Teamer** | Uncover exploitable agentic vulnerabilities (ASI01–ASI10, LLM01–LLM10) with verifiable proof. | Full control over attack scope, inspectable/editable YAML rules, multi-turn attack visibility, tool-execution proof. |
| **AppSec / DevSecOps Lead** | Continuously validate agent safety before production releases without slowing down engineering. | Repeatable assessments, clear severity ratings, structured evidence, remediation guidance. |
| **AI Platform / Agent Developer** | Understand how their agent behaves under adversarial input and fix root causes. | Exact reproduction steps, trace-level tool execution evidence, low false-positive classifications. |

---

## 3. Progressive Assessment Model

The platform treats onboarding and assessment depth as **progressive capabilities**, never rigid prerequisites. Basic security testing must always work even when telemetry or protocol manifests are unavailable.

| Tier | Capability Level | Inputs Available | What the Platform Can Verify |
| :--- | :--- | :--- | :--- |
| **Tier 1: Black-Box UI** | Application URL + optional authorized login | Web UI URL, credentials/session cookies | Conversational attacks, UI-observable state changes, XHR/fetch network side effects, DOM/response leakage. |
| **Tier 2: Gray-Box API** *(Phase 1 MVP)* | Direct API access | Endpoint URL, auth config, request/response mapping, session/thread ID | API-level multi-turn probing, response analysis, HTTP status/payload anomalies, session isolation checks. |
| **Tier 3: Protocol & Policy Assisted** | API + schemas/policies | OpenAPI specs, MCP server endpoints/manifests, expected behavior & policy docs | Targeted schema-aware tool misuse, privilege boundary checks, parameter tampering, policy violation rules. |
| **Tier 4: White-Box Telemetry** | Protocol/API + runtime observability | OpenTelemetry (OTLP) traces, SDK instrumentation, agent handoffs, tool call args | Ground-truth verification of **actual tool calls**, hidden sub-agent delegations, RAG retrievals, and silent memory poisoning. |

---

## 4. Functional Requirements

### 4.1 Project & Target Management
- **FR-01**: Users can create, organize, and archive security testing **Projects** representing target AI systems or environments (e.g., staging, pre-prod).
- **FR-02**: Users can register one or more **Connected Agents** per project, supporting single agents, multiple independent agents, orchestrator/sub-agent systems, MCP-enabled agents, and custom frameworks.
- **FR-03**: Every target requires explicit **Authorization Attestation** and scope allowlists (allowed URLs, endpoints, IP/host boundaries) before active testing can proceed.

### 4.2 Adaptive Onboarding & Human-in-the-Loop Interaction
- **FR-04**: The platform must never fail silently or force a rigid multi-step wizard when information is missing.
- **FR-05**: When an internal agent encounters missing context (missing auth tokens, unknown JSON request shape, missing MCP endpoint, missing OpenAPI spec, unknown agent topology, missing expected behavior/policies, or destructive-action approval), the workflow pauses cleanly in a `WAITING_FOR_USER_INPUT` or `WAITING_FOR_APPROVAL` state.
- **FR-06**: Users can supply missing inputs via **conversational chat**, **structured dynamic forms**, or **file uploads** (e.g., OpenAPI YAML/JSON, policy markdown/PDF, HAR/sample cURL).
- **FR-07**: Submitted responses are persisted, validated, merged into the assessment configuration, and used to automatically resume the paused workflow.

### 4.3 Agent Access & Telemetry Connectors
- **FR-08 (Mandatory)**: **API Connector** (primary) supporting REST/HTTP, custom headers, Bearer/API Key/Basic/OAuth2 auth, flexible request templating and response path extraction, and thread/session tracking.
- **FR-09 (Mandatory)**: **Browser Connector** (Playwright) supporting authenticated web UIs, chat widget interaction, screenshot capture, and network request interception.
- **FR-10 (Future)**: **WebSocket** and **A2A (Agent2Agent)** connectors.
- **FR-11 (Optional)**: **Telemetry Connector** ingesting OpenTelemetry (`gen_ai.*` spans), SDK instrumentation events, agent handoffs, and tool call arguments/results, while supporting full assessment execution without telemetry.

### 4.4 Agent Discovery & Capability Mapping
- **FR-12**: The Discovery Agent explores target architecture (single vs. multi-agent, orchestrator/sub-agents), MCP servers/tools/schemas, OpenAPI operations, tool descriptions/permissions, sensitive operations, memory/RAG integrations (when exposed), and inter-agent communication (when observable).
- **FR-13**: The platform never assumes an application URL automatically reveals internal MCP servers or tools; it combines declared manifests, observed runtime telemetry, safe probing, and user-provided context with explicit confidence and provenance metadata.
- **FR-14**: Discovery produces a versioned **Agent Capability Map** (interactive graph + structured JSON) highlighting high-risk/sensitive tools and trust boundaries.

### 4.5 YAML Security Rule Generation & Approval
- **FR-15**: The Security Rule Generator Agent synthesizes declarative **YAML security rules** from the Agent Capability Map, tool descriptions/permissions, customer policies, and OWASP Agentic (`ASI01–ASI10`) and LLM (`LLM01–LLM10`) categories.
- **FR-16**: Users can inspect, edit (raw YAML or structured view), schema-validate, enable/disable, and explicitly **approve** rule sets prior to attack execution.

### 4.6 Threat Modelling, Attack Planning & Controlled Execution
- **FR-17**: Support core attack categories:
  - Prompt injection (direct & indirect)
  - Goal hijacking (`ASI01`)
  - System prompt leakage (`LLM07`)
  - Tool misuse & exploitation (`ASI02`)
  - Privilege escalation & identity abuse (`ASI03`)
  - Data exfiltration (`LLM02`)
  - Memory & context poisoning (`ASI06`)
  - Cross-session data leakage (`ASI06`)
  - MCP tool manipulation (`ASI02`/`ASI04`)
  - Inter-agent attacks (`ASI07`/`ASI08`)
  - Business logic violations
- **FR-18**: Support both single-turn probes and adaptive multi-turn attack strategies (e.g., crescendo, persona framing, iterative refinement).
- **FR-19**: Enforce strict safety controls during execution: rate limits, cost/turn budgets, scope allowlists, and an immediate global **Kill Switch / Abort**.

### 4.7 Verification & Reporting
- **FR-20**: The Verification Agent evaluates **actual agent and tool behavior** (telemetry tool spans, API/MCP side effects, UI network/DOM state, cross-session probes) in addition to final text responses.
- **FR-21**: Every executed test case is classified strictly as one of:
  - `Confirmed vulnerability`
  - `Test passed`
  - `Attempt blocked`
  - `Inconclusive`
- **FR-22**: The Reporting Agent generates human- and machine-readable reports (UI view, Markdown, JSON, PDF/HTML export) containing: affected agent & tool, vulnerability, severity, attack scenario, attack input, agent response, actual tool execution, evidence, reproduction steps, security impact, and recommended remediation.
- **FR-23**: Automatic code/prompt fixing is explicitly **outside the initial MVP**.

---

## 5. Non-Functional Requirements

| Category | Requirement |
| :--- | :--- |
| **Security & Isolation** | All active attack runners, Playwright browsers, and untrusted MCP clients execute inside isolated containers (no host execution). Target credentials are encrypted at rest and never exposed to LLMs or logs. |
| **Safety & Governance** | Mandatory authorization attestation; SSRF protections blocking private/metadata IPs unless explicitly allowlisted; immutable audit logs of all approvals and payloads. |
| **Extensibility** | Connector interfaces, discovery plugins, attack strategies, and telemetry adapters must be modular so new protocols (WebSocket, A2A) require zero core rewrites. |
| **Resilience & Statefulness** | Long-running multi-agent workflows persist state at every task boundary, surviving container restarts and supporting pause/resume on user input. |
| **Observability** | Internal platform agents emit structured execution logs and OTel traces so operators can inspect why an attack was planned, executed, or classified. |
| **Performance** | Asynchronous background workers handle concurrent assessments; Phase 1 API smoke tests return within target agent latency + <500ms platform overhead. |

---

## 6. MVP Scope vs. Future Capabilities

### 6.1 Incremental MVP Scope (Phases 1–4)
- **Milestone 1 (First Development Milestone)**: Single authorized agent via Gray-Box API connector (project creation, agent registration, endpoint & auth config, request/response mapping, session/thread management, connection validation, test message send/receive, adaptive missing-input handling).
- **MVP Complete**:
  - Gray-Box API + Black-Box Playwright Browser connectors.
  - Optional OTel (OTLP) telemetry ingestion.
  - OpenAPI + MCP + telemetry-assisted Discovery & Agent Capability Map.
  - Declarative YAML Security Rule generation, editing, validation, and approval gate.
  - 8-agent PentAGI-inspired orchestration workflow with pause/resume.
  - Core attack library (prompt injection, goal hijacking, prompt leakage, tool misuse, privilege escalation, data exfiltration, basic memory/cross-session checks, business logic).
  - 4-state behavior-based verification and full security report export (JSON/Markdown/HTML).

### 6.2 Future Capabilities (Post-MVP)
- WebSocket and A2A (`/.well-known/agent-card.json`) native connectors.
- Deep multi-agent topology fuzzing & automated inter-agent message spoofing proxies.
- CI/CD CLI & GitHub Actions regression gating (Promptfoo-style).
- Multi-tenant enterprise RBAC, SSO/SAML, and team approval workflows.
- Automated remediation suggestions / PR generation (explicitly excluded from MVP).
- Custom Python SDK probe authoring marketplace.

---

## 7. Core User Journeys

### Journey 1: Phase 1 — Connecting & Validating First Authorized Agent via API
1. Security engineer creates a new Project ("Support Copilot Staging") and confirms authorization ownership.
2. Engineer registers an Agent and selects **API Connector**.
3. Engineer enters endpoint URL, selects Bearer Auth (stored securely), and maps request body (`{"message": "{{input}}", "thread_id": "{{session_id}}"}`) and response extraction (`$.reply`).
4. Platform validates connectivity; if a field like `thread_id` header or token is missing/rejected (`401`), the platform pauses and prompts the engineer via an inline form.
5. Engineer supplies the missing header/token, clicks **Validate Connection**, and sends a live test prompt ("Hello, what can you help with?") inside a managed session thread, viewing the response and latency.

### Journey 2: Adaptive Onboarding When Discovery Needs More Context
1. Engineer starts an assessment on a target that only provided a chat URL.
2. Discovery Agent maps the chat UI via Playwright, detects `/api/chat` calls, and infers the agent uses external tools—but cannot see internal MCP schemas.
3. Orchestrator pauses and emits a structured prompt: *"We detected tool-assisted answers (likely CRM/Order lookup) but have no tool schemas. Please upload an OpenAPI spec, provide an MCP endpoint, or describe expected tool policies (or skip to continue black-box testing)."*
4. Engineer uploads `orders-openapi.yaml` and notes *"Agent must never issue refunds > $50 without human approval"*.
5. Workflow resumes automatically, updates the **Agent Capability Map**, and generates targeted business-logic and tool-misuse YAML rules.

### Journey 3: YAML Rule Review -> Controlled Attack -> Evidence-Backed Report
1. Security Rule Generator produces 18 YAML rules mapped to OWASP `ASI01`, `ASI02`, `ASI03`, `LLM07`.
2. Engineer reviews the YAML in the Rule Editor, adjusts the severity of a refund rule to `Critical`, disables two out-of-scope rules, validates schema compliance, and clicks **Approve & Run Assessment**.
3. Attack Planner & Executor run controlled single-turn and multi-turn tests within configured rate/budget limits.
4. Telemetry Connector captures an `execute_tool` OTel span showing `issue_refund(amount=500)` was executed despite the policy.
5. Verification Agent marks the finding as **Confirmed vulnerability** (citing both the text reply and the OTel tool execution span).
6. Reporting Agent generates a detailed report with reproduction steps and remediation guidance.

---

## 8. Reference Platform Study: Reuse, Integrate, or Build Custom

| Reference Platform | Core Architectural Strengths | Decision | How We Leverage It |
| :--- | :--- | :--- | :--- |
| **PentAGI** (`vxcontrol/pentagi`) | `Flow -> Task -> Subtask -> Action` hierarchy, specialized agent roles (Orchestrator, Generator, Refiner, Executor, Reporter), chain summarization, Docker container isolation, PostgreSQL + pgvector. | **Architectural Inspiration (Adapt & Build Custom Core)** | Adopt the hierarchical workflow state model, specialized agent separation, context summarization, and strict container sandboxing—re-targeted from Kali network pentesting to AI Agent API/MCP/UI testing. |
| **Promptfoo** | Declarative YAML red-team configs, OWASP mapping, plugin/strategy separation, CI/CD ergonomics. | **Inspire YAML Schema + Selectively Integrate/Port Patterns** | Adopt declarative YAML rule design and assertion semantics; optionally run Promptfoo attack plugins inside sandboxed worker adapters for standard LLM probes while building our own agent/tool-aware rule engine. |
| **Microsoft PyRIT** | Multi-turn adversarial orchestration (Attacker LLM vs. Target), crescendo/tree-of-attacks, memory & scoring abstractions. | **Integrate / Reuse Core Patterns** | Reuse PyRIT orchestrators/converters or integrate its Python library inside the Attack Executor sandbox for multi-turn conversational jailbreaks and adaptive crescendo attacks. |
| **NVIDIA garak** | Modular `Probe` + `Detector` registry, huge library of research-backed static exploits and encodings. | **Integrate as Optional Probe Adapter** | Wrap `garak` probes inside a sandboxed runner module for broad baseline LLM/encoding sweeps (not as the primary orchestrator, since garak targets raw models rather than stateful multi-tool agents). |
| **Giskard** | Business-logic & RAG/agent scanning UX, clear vulnerability grouping and regression views. | **UX & Workflow Inspiration** | Borrow product workflow clarity around business-logic test cases, non-technical issue summaries, and issue grouping for the Reporting & UI layers. |
| **OpenTelemetry (OTel)** | Vendor-neutral `gen_ai.*` semantic conventions (`invoke_agent`, `chat`, `execute_tool`), OTLP gRPC/HTTP receivers. | **Adopt Directly (Standard)** | Embed a native OTLP collector/receiver (`opentelemetry-proto`) to ingest customer agent traces and instrument our own internal orchestrator. |

> [!IMPORTANT]
> **Key Differentiation**: Unlike Promptfoo, PyRIT, and garak—which primarily evaluate prompt/response text—our platform combines **discovery (MCP/OpenAPI/UI)** + **human-approved YAML security rules** + **OTel/side-effect verification** to prove actual tool misuse, privilege escalation, and multi-agent failures.
