# GenAI Protos — AI Agent Security Testing Platform

An end-to-end AI Agent Security Testing Platform inspired by **PentAGI**'s multi-agent orchestration, task decomposition (`Assessment -> WorkflowRun -> Task -> Subtask -> Action`), sandboxing, and evidence-backed reporting.

## Implemented Capabilities (Phases 1–7)

1. **Phase 1 — Agent Connections & Onboarding**:
   - Projects with mandatory Authorization Attestation & Scope Allowlist + SSRF prevention (`app/core/safety.py`)
   - Encrypted Credential Vault (AES-256-GCM + deterministic secret redaction, `app/core/security.py`)
   - Transport-independent `AgentAccessConnector` & `TelemetryConnector` contracts (`app/connectors/base.py`)
   - `HttpApiConnector` with Bearer/API Key/Basic/Custom auth, Jinja2 safe request templating, JSONPath/JMESPath extraction, SSE streaming, and thread/session management (`app/connectors/api_connector.py`)
   - Adaptive `PendingUserInput` pause/resume workflow (form, chat, file upload)
2. **Phase 2 — Agent Discovery, MCP Discovery & Capability Map**:
   - MCP JSON-RPC 2.0 discovery (`tools/list`, `resources/list`, `prompts/list`)
   - OpenAPI 3.x YAML/JSON parser with `$ref` resolution
   - Sensitivity tagger (`state_mutating`, `financial`, `privileged_admin`, `pii_sensitive`, `code_execution`, `memory_store`, `external_egress`)
   - Interactive React Flow **Agent Capability Map** (`DiscoveryTab.tsx`)
3. **Phase 3 — YAML Security Rule Generation & Policy Approval**:
   - Capability-Map & OWASP `ASI01–ASI10` / `LLM01–LLM10` YAML Rule Generator (`app/rules/generator.py`)
   - Two-stage structural & semantic validator (`app/rules/validator.py`)
   - Monaco YAML editor, versioning, and SHA-256 Approval Gate (`RulesTab.tsx`)
4. **Phase 4 — Multi-Agent Orchestration & Threat Modelling**:
   - Durable `WorkflowRun -> WorkflowTask` state machine + Context Summarizer + SSE stream (`app/orchestrator/`)
   - Threat Modelling Agent (`app/orchestrator/threat_modeller.py`)
   - High-Risk Execution Approval Gate & Global Kill Switch (`POST /api/v1/assessments/{id}/abort`)
5. **Phase 5 — Attack Planning, Controlled Execution & Verification**:
   - Attack Planner (`single_turn`, `multi_turn` crescendo, `cross_session` canary seeding) (`app/attacks/planner.py`)
   - Controlled Executor with per-turn Kill Switch & budget enforcement (`app/attacks/executor.py`)
   - Multi-Signal 4-State Verification Agent (`confirmed_vulnerability`, `test_passed`, `attempt_blocked`, `inconclusive`) evaluating actual tool execution + OTel spans + responses (`app/verification/verifier.py`)
6. **Phase 6 — Evidence-Based Vulnerability Reporting**:
   - Reporting Agent (`app/reporting/generator.py`) generating JSON, Markdown, and GenAI Protos HTML/printable reports with SHA-256 hashed evidence items (`ReportsTab.tsx`)
7. **Phase 7 — Telemetry, Browser/WebSocket/A2A Connectors & Regression Testing**:
   - Native OpenTelemetry OTLP receiver (`POST /v1/traces` JSON & Protobuf) + SDK webhook + topology mining (`app/telemetry/correlator.py`)
   - `PlaywrightBrowserConnector`, `WebSocketConnector`, and `A2AConnector` (`/.well-known/agent-card.json`, `tasks/send`)
   - Regression comparison API (`POST /api/v1/agents/{id}/regression-compare`)

---

## Self-Hosted Quick Start (Docker Compose)

Run the entire platform (PostgreSQL + `pgvector`, Redis, FastAPI control plane with automatic Alembic migrations, ARQ worker, React/Nginx UI, and the demo `mock-target-agent`) with a single command.

### Prerequisites
- [Docker](https://docs.docker.com/get-docker/) and Docker Compose v2 (`docker compose`)
- [Git](https://git-scm.com/)

### 1. Clone and Configure Environment
```bash
git clone https://github.com/Revathi1202/AgentSec.git
cd AgentSec
cp .env.example .env
```

> **Important before exposing beyond localhost:** Update `PLATFORM_MASTER_KEY`, `JWT_SECRET_KEY`, and `POSTGRES_PASSWORD` in `.env` with strong random values. Set `ALLOW_LOCALHOST_TARGETS=false` if you only test public/external agents (keep it `true` when testing the bundled `mock-target-agent` or local/private-network targets).

### 2. Start All Services
```bash
docker compose up --build -d
```

What starts up:
| Service | URL / Port | Purpose |
| :--- | :--- | :--- |
| **Frontend UI (Nginx)** | `http://localhost:5173` | Web UI + reverse proxy for `/api`, `/v1`, `/mcp` |
| **Control Plane API** | `http://localhost:8000` | FastAPI backend (`GET /health`, runs `alembic upgrade head` on startup) |
| **ARQ Worker** | — | Background assessment orchestrator connected to Redis |
| **Mock Target Agent** | `http://localhost:8090` | Built-in demo vulnerable AI agent for testing |
| **PostgreSQL (`pgvector`)** | `localhost:5433` | Primary database (`postgres_data` volume) |
| **Redis** | `localhost:6379` | Job queue and SSE event Pub/Sub |

Check container status and logs:
```bash
docker compose ps
docker compose logs -f backend worker
```

### 3. Sign In and Run Your First Assessment
1. Open **`http://localhost:5173`** in your browser.
2. Sign in with one of the seeded accounts (or create new users via an `approver` account):
   - **Approver**: `approver@agentsec.local` / `Approver#2026`
   - **Tester**: `tester@agentsec.local` / `Tester#2026`
   - **Viewer**: `viewer@agentsec.local` / `Viewer#2026`
3. Create a Project, complete Authorization Attestation, and add a target agent:
   - To test the bundled mock agent from inside Docker, use **`http://mock-target-agent:8090`** (Bearer token: `mock-secret-token-2026`) and include `mock-target-agent:8090` in the project's scope allowlist.
   - To test an agent running on your host machine, use `http://host.docker.internal:<PORT>` and ensure `ALLOW_LOCALHOST_TARGETS=true`.

### Optional Configuration
- **LLM-assisted rule generation & judge**: Set `LLM_MODEL`, `LLM_API_KEY`, `JUDGE_LLM_MODEL`, and `JUDGE_LLM_API_KEY` in `.env` (leave empty to use the built-in deterministic fallback).
- **Browser target testing (`PlaywrightBrowserConnector`)**: Set `INSTALL_PLAYWRIGHT=true` in `.env` and rebuild (`docker compose build backend worker`) to bundle Chromium in the backend/worker images.
- **Stop / Reset data**:
  ```bash
  docker compose down        # stop containers, keep database & artifacts
  docker compose down -v     # stop containers and wipe database & artifact volumes
  ```

---

## Local Development (Without Docker for App Services)

1. **Start PostgreSQL (`pgvector`) and Redis**:
   ```powershell
   docker compose up -d postgres redis
   ```
2. **Configure `.env`**:
   ```powershell
   Copy-Item .env.example .env
   ```
   Set `ALLOW_LOCALHOST_TARGETS=true` in `.env` when testing localhost targets (`:8090`–`:8093`).
3. **Run Database Migrations**:
   ```powershell
   cd backend
   .\.venv\Scripts\alembic.exe upgrade head
   ```
4. **Start the Standalone Mock Target Agent** (Port `8090`):
   ```powershell
   cd mock-target-agent
   ..\backend\.venv\Scripts\uvicorn.exe app.main:app --port 8090
   ```
5. **Start the Control Plane Backend** (Port `8000`):
   ```powershell
   cd backend
   .\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
   ```
6. **Start the ARQ Background Assessment Worker** (connects to Redis):
   ```powershell
   cd backend
   .\.venv\Scripts\arq.exe app.worker.WorkerSettings
   ```
7. **Start the GenAI Protos Frontend** (Port `5173`):
   ```powershell
   cd frontend
   npm run dev
   ```
