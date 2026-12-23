# System Architecture & Technical Design
**AI Agent Security Testing Platform**

---

## 1. Architectural Principles

1. **Control Plane vs. Execution Plane Isolation**: The core API, database, and orchestrator never execute untrusted target interactions, Playwright browsers, or external MCP connections directly on the host—isolated sandbox workers handle all external target I/O.
2. **Protocol-Independent Core**: Discovery, planning, execution, and verification operate on normalized abstractions (`AgentTurnRequest`, `AgentTurnResponse`, `CapabilityNode`, `TelemetrySpan`), keeping attack logic independent of HTTP, Playwright, WebSocket, or A2A.
3. **Resumable State Machine**: Every assessment runs as a durable, checkpointed state machine (`PentAGI`-inspired `Assessment -> Task -> Subtask -> Action`) supporting mid-flight pauses for missing user inputs or approvals.
4. **Progressive Fidelity**: Every capability works in Gray-Box/Black-Box mode without telemetry, and automatically upgrades verification fidelity when OpenAPI, MCP, or OpenTelemetry data is available.
5. **Reuse Mature Open-Source Foundations**: Standardize on PostgreSQL/pgvector, OpenTelemetry OTLP, Playwright, official MCP SDK, `openapi-core`, PyRIT, and Docker rather than reinventing infrastructure.

---

## 2. High-Level System Architecture

```mermaid
flowchart TB
    User["Security Engineer / Developer"]

    subgraph Frontend["Frontend Web Console (React + TypeScript)"]
        UI["Navigation, Project Setup, Capability Graph, YAML Editor, Live Run Monitor, Reports"]
    end

    subgraph ControlPlane["Control Plane (FastAPI / Python Backend)"]
        API["REST + SSE/WebSocket API Gateway"]
        Orch["Main Orchestrator Engine (Workflow State Machine)"]
        Agents["Internal Agent Suite (8 Specialized Agents)"]
        RuleSvc["YAML Rule Parser, Validator & Versioning Service"]
        InputMgr["Adaptive User-Input & Approval Manager"]
        Vault["Credential & Secret Encryption Service"]
    end

    subgraph DataLayer["Data & Observability Storage"]
        PG[("PostgreSQL + pgvector")]
        ObjStore["Object/Artifact Storage (Screenshots, Reports, Specs)"]
        OTLP["OTel Telemetry Ingestor (OTLP HTTP/gRPC)"]
    end

    subgraph ExecutionPlane["Sandboxed Execution Plane (Docker Worker Containers)"]
        Queue["Task Queue Worker (Temporal / ARQ / Celery)"]
        ConnRun["Connector Runtime (HTTP API, Playwright Browser)"]
        DiscRun["Discovery Probers (MCP Client, OpenAPI Parser)"]
        AtkRun["Attack Runners (PyRIT / Garak Adapters / Custom Multi-Turn)"]
    end

    subgraph TargetBoundary["Customer Target Environment (Authorized Scope Only)"]
        TargetAPI["Target Agent API / Web UI"]
        TargetMCP["Target MCP Servers & Tools"]
        TargetOTel["Target OTel Exporter / SDK"]
    end

    User --> UI
    UI <-->|HTTPS / SSE| API
    API --> Orch
    API --> RuleSvc
    API --> InputMgr
    Orch <--> Agents
    Orch --> Queue
    Orch <--> PG
    Agents --> Vault
    RuleSvc --> PG
    InputMgr --> PG

    Queue --> ConnRun
    Queue --> DiscRun
    Queue --> AtkRun
    ConnRun --> ObjStore

    ConnRun -->|Authorized Requests| TargetAPI
    DiscRun -->|Authorized MCP/Spec Fetch| TargetMCP
    TargetOTel -->|OTLP Spans| OTLP
    OTLP --> PG
    OTLP -->|Real-Time Events| Orch
```

---

## 3. End-to-End Assessment Workflow

```mermaid
flowchart LR
    A["1. Project & Agent Registration"] --> B["2. Connector Validation & Auth Check"]
    B --> C{"Missing Info?"}
    C -- Yes --> D["Pause Workflow: Ask User (Chat / Form / Upload)"]
    D --> B
    C -- No --> E["3. Discovery (API / MCP / OpenAPI / UI / OTel)"]
    E --> F["4. Generate Agent Capability Map"]
    F --> G["5. Generate YAML Security Rules"]
    G --> H["6. User Inspects, Edits & Approves YAML"]
    H --> I["7. Threat Modelling & Attack Planning"]
    I --> J{"High-Risk Test Approval?"}
    J -- Yes --> K["Pause for Explicit Gate Approval"]
    K --> L["8. Controlled Attack Execution"]
    J -- No --> L
    L --> M["9. Multi-Signal Verification (Response + Traces + Side Effects)"]
    M --> N["10. Security Report Generation"]
```

---

## 4. Technical Stack Evaluation & Recommendations

We strongly recommend **Python 3.12+** for the backend and orchestration layer because the entire AI security & agent ecosystem (Microsoft PyRIT, NVIDIA garak, official MCP Python SDK, OpenTelemetry Python SDK, Playwright Python, LiteLLM) is Python-native. Attempting to build the backend in Go (like PentAGI) or Node.js would require awkward RPC bridges to run PyRIT, garak, and Python-based LLM/agent tooling.

| Layer | Recommended Technology | Rationale & Alternatives Considered |
| :--- | :--- | :--- |
| **Frontend** | **React 19 + TypeScript + Vite** (with TanStack Router/Query, Monaco Editor for YAML, React Flow for Capability Map) | Matches PentAGI's modern React/TS stack; React Flow is ideal for interactive Agent Capability Maps; Monaco gives native YAML schema validation & diffing. *(Styling/tokens deferred strictly to the user's Brand Skill).* |
| **Backend API** | **FastAPI (Python 3.12+)** + Pydantic v2 | Async-native, automatic OpenAPI docs, native SSE/WebSocket streaming for live agent logs, seamless integration with Pydantic YAML schemas and AI libraries. |
| **Agent Orchestration** | **Custom Durable State Machine + LangGraph (or PydanticAI)** backed by PostgreSQL | Gives exact PentAGI-style `Task -> Subtask -> Action` control, deterministic pause/resume (`WAITING_FOR_USER_INPUT`), and budget enforcement without opaque framework magic. |
| **LLM Integration** | **LiteLLM** (with structured outputs via Pydantic) | Unified interface across OpenAI, Anthropic, Google Gemini, AWS Bedrock, Azure, Ollama, and vLLM—matching PentAGI's LLM-agnostic design with built-in cost/token tracking. |
| **MCP Discovery** | **Official `mcp` Python SDK** (`modelcontextprotocol/python-sdk`) | Native JSON-RPC client for `tools/list`, `resources/list`, `prompts/list` over Streamable HTTP and SSE transports. |
| **OpenAPI Parsing** | **`openapi-pydantic` + `prance` / `datamodel-code-generator`** | Resolves `$ref` pointers cleanly, validates OpenAPI 3.0/3.1 specs, and extracts operations, auth schemes, and parameter schemas deterministically. |
| **Browser Automation** | **Playwright (Python)** inside isolated Docker container | Industry standard for Black-Box UI login flows, dynamic chat widgets, DOM inspection, screenshots, and XHR/fetch network interception. |
| **Telemetry** | **OpenTelemetry (`opentelemetry-proto` + custom FastAPI/gRPC OTLP collector)** | Directly ingests `gen_ai.*` semantic conventions (`invoke_agent`, `chat`, `execute_tool`) without requiring an external Jaeger/Tempo deployment for MVP. |
| **Database** | **PostgreSQL 16 + `pgvector`** (SQLAlchemy 2.0 async + Alembic) | Relational integrity for workflows/rules/findings + JSONB for flexible schemas/evidence + `pgvector` for PentAGI-style semantic attack/finding memory in one database. |
| **Background Jobs** | **ARQ (Redis-backed async Python workers)** *(upgradable to Temporal in Phase 4+)* | Lightweight, async-native Python task queue for Phase 1–3; avoids Temporal operational overhead early while keeping task interfaces clean for later upgrade. |
| **Sandboxing** | **Docker Engine + isolated worker network (`--cap-drop=ALL`, read-only rootfs, non-root, egress allowlist)** | Mirrors PentAGI's sandbox philosophy; isolates Playwright, untrusted MCP calls, and attack scripts from the control plane and host filesystem. |
| **Reporting** | **Jinja2 HTML/Markdown templates + WeasyPrint (PDF) + JSON** | Deterministic, versioned report generation with rich evidence tables, syntax-highlighted payloads, and reproducible exports. |

---

## 5. Frontend Architecture & Navigation (Visual Design Deferred to Brand Skill)

> [!NOTE]
> Per project rules, all colors, typography, spacing, and visual tokens will come exclusively from the user's **Brand Skill** during frontend implementation. Below is strictly the **information architecture and navigation design**.

### Primary Navigation Structure
1. **Projects (`/projects`)**: List/create projects, target environment tags, authorization status.
2. **Project Workspace (`/projects/:id`)**:
   - **Overview**: Connected agents, progressive assessment tier badge (Black-Box / Gray-Box / Protocol / White-Box), quick actions.
   - **Agents & Connectors (`/agents`)**: Register agents, configure API/Browser connectors, test connection, live Chat Sandbox (Phase 1 test console), OTel endpoint setup.
   - **Discovery & Capability Map (`/discovery`)**: Interactive node graph (Agents, MCP Servers, Tools, Memory/RAG), discovered tool table, sensitivity tags.
   - **Security Rules (`/rules`)**: YAML rule editor (Monaco), schema validation panel, OWASP coverage matrix, diff viewer, Approval Gate button.
   - **Assessments & Execution (`/assessments`)**: Live PentAGI-style task tree (`Task -> Subtask -> Action`), real-time SSE logs, **Pending User Input / Approval inbox**, Kill Switch button.
   - **Findings & Reports (`/reports`)**: Filterable findings (`Confirmed`, `Passed`, `Blocked`, `Inconclusive`), tool-execution trace viewer, evidence drawer, report export.
3. **Settings & Audit (`/settings`)**: LLM provider keys, global safety budgets, immutable audit log viewer.

---

## 6. Security Boundaries & Trust Zones

1. **Zone 1 — Control Plane (Trusted Internal)**: FastAPI, Orchestrator, PostgreSQL, Credential Vault. Holds encrypted target tokens and internal LLM keys. No direct execution of untrusted code or browser rendering.
2. **Zone 2 — Execution Sandbox (Semi-Trusted Ephemeral)**: Ephemeral Docker containers per execution session. Receives **short-lived, scoped credentials** injected per-turn by the Connector Proxy (or sanitized headers) rather than raw vault master keys. Enforces SSRF egress filtering (blocks `169.254.169.254`, `127.0.0.0/8`, RFC1918 unless explicitly allowlisted).
3. **Zone 3 — Target Perimeter (External Customer System)**: Only reachable via explicit scope allowlist URLs/ports defined in the project's signed Authorization Attestation.
4. **LLM Context Boundary**: Internal LLMs (Planner, Rule Generator, Verifier) **never** receive raw customer secrets, bearer tokens, or cookies. Secrets are replaced with `{{SECRET_REF}}` placeholders before any prompt construction.

---

## 7. Backend Module & Folder Structure

```text
agent-sec-platform/
├── backend/
│   ├── app/
│   │   ├── main.py                      # FastAPI entrypoint, lifecycle, CORS, OTLP mount
│   │   ├── config.py                    # Pydantic settings & env config
│   │   ├── api/                         # Versioned REST & SSE endpoints
│   │   │   ├── v1/
│   │   │   │   ├── projects.py
│   │   │   │   ├── agents.py            # Agent registration & test-message console
│   │   │   │   ├── connectors.py        # Connection validation & mapping test
│   │   │   │   ├── discovery.py
│   │   │   │   ├── rules.py             # YAML CRUD, validate, approve
│   │   │   │   ├── assessments.py       # Start, pause, resume, abort, SSE stream
│   │   │   │   ├── interactions.py      # Pending user inputs / forms / uploads
│   │   │   │   ├── telemetry.py         # OTLP HTTP ingest + trace query
│   │   │   │   └── reports.py
│   │   ├── core/
│   │   │   ├── security.py              # Vault/envelope encryption, secret redaction
│   │   │   ├── safety.py                # SSRF validator, scope allowlist, budgets
│   │   │   └── audit.py                 # Append-only audit logger
│   │   ├── connectors/                  # Common connector interfaces & adapters
│   │   │   ├── base.py                  # AgentAccessConnector & TelemetryConnector ABCs
│   │   │   ├── api_connector.py         # Phase 1 HTTP/REST connector + JSONPath mapper
│   │   │   ├── browser_connector.py     # Playwright connector (Phase 2)
│   │   │   └── otel_connector.py        # OTLP GenAI span parser (Phase 2/3)
│   │   ├── discovery/                   # Discovery engines & Capability Map builder
│   │   ├── rules/                       # YAML schema, validator, versioning
│   │   ├── orchestrator/                # Workflow state machine & PentAGI task engine
│   │   │   ├── state_machine.py
│   │   │   ├── context_summarizer.py
│   │   │   └── agents/                  # 8 internal specialized agents
│   │   ├── attacks/                     # Attack adapters (PyRIT, Garak, native probes)
│   │   ├── verification/                # Multi-signal oracle & classifier
│   │   ├── reporting/                   # Report generator (JSON/MD/HTML/PDF)
│   │   ├── models/                      # SQLAlchemy ORM models
│   │   ├── schemas/                     # Pydantic API & domain schemas
│   │   └── workers/                     # ARQ background worker entrypoint
│   ├── alembic/                         # DB migrations
│   └── tests/
├── sandbox/
│   ├── Dockerfile.runner                # Minimal hardened Python/Playwright runner image
│   └── egress_proxy/                    # Scope-enforcing HTTP proxy
├── frontend/                            # React + TypeScript + Vite console
├── docs/                                # Living architecture & operational docs
└── docker-compose.yml                   # Local dev stack (API, Worker, Postgres, Redis)
```

---

## 8. Key Backend API Surface (Summary)

| Domain | Endpoints | Purpose |
| :--- | :--- | :--- |
| **Projects** | `POST /api/v1/projects`, `GET /api/v1/projects/{id}`, `POST /api/v1/projects/{id}/authorize` | Project lifecycle & scope/authorization attestation. |
| **Agents & Connectors** | `POST /api/v1/projects/{id}/agents`, `PUT /api/v1/agents/{id}/connector`, `POST /api/v1/agents/{id}/validate`, `POST /api/v1/agents/{id}/test-message` | Phase 1 onboarding, connection testing, and interactive thread messaging. |
| **Interactions (Adaptive)** | `GET /api/v1/assessments/{id}/pending-inputs`, `POST /api/v1/interactions/{id}/respond` | Fetch missing-info prompts / approval gates; submit chat, form JSON, or uploaded files to resume workflow. |
| **Discovery** | `POST /api/v1/agents/{id}/discover`, `GET /api/v1/agents/{id}/capability-map` | Trigger discovery and retrieve capability graph & tool inventory. |
| **YAML Rules** | `POST /api/v1/agents/{id}/rules/generate`, `PUT /api/v1/rulesets/{id}`, `POST /api/v1/rulesets/{id}/validate`, `POST /api/v1/rulesets/{id}/approve` | Generate, edit, validate, version, and approve YAML security rule sets. |
| **Assessments** | `POST /api/v1/assessments`, `GET /api/v1/assessments/{id}/stream` (SSE), `POST /api/v1/assessments/{id}/abort` | Start assessment, stream live execution tree/events, emergency kill switch. |
| **Telemetry** | `POST /v1/traces` (OTLP HTTP), `GET /api/v1/assessments/{id}/traces` | Ingest target OTel spans and inspect correlated traces. |
| **Reports** | `GET /api/v1/assessments/{id}/findings`, `GET /api/v1/assessments/{id}/report?format=json\|md\|html\|pdf` | Query classified findings and export reports. |
