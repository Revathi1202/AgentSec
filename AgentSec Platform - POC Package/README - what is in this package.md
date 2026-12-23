# AgentSec Platform: POC package

GenAI Protos AgentSec Platform — an adaptive, PentAGI-inspired AI Agent Security Testing Platform that discovers agent capabilities, synthesizes inspectable 3-tier YAML security rules, runs controlled multi-turn and protocol attacks, verifies actual tool behavior, and produces evidence-backed reports.

Verified locally on PostgreSQL 16 + `pgvector`, Redis 7 + ARQ, and standalone test harnesses, December 2026.

## What is in each folder

| Folder | File | What it is |
|---|---|---|
| 1. Documentation | `AgentSec_Platform_raw.docx` | The 10-section POC report on the GenAI Protos template (Name, Description, About this study, Challenge, Approach, Solution, Architecture, Technical information, Outcome, Limitations) |
| 1. Documentation | `AgentSec_Platform_Complete_Project_Document.pdf` / `.docx` | The full project write-up (18 sections + Glossary): progressive tiers, 8 internal agents, 3-tier YAML rules, adaptive attacks, multi-signal verification, OTel correlation, automated tests, live target runs, schema & APIs |
| 2. Architecture | `HighLevelOverviewDiagram` (.png, .svg) | Five building blocks, Data/Vault/OTel layer, and the five steps every assessment goes through |
| 2. Architecture | `ArchitectureDiagram` (.png, .svg) | Every component across Browser, FastAPI Control Plane, Queue/OTel, Execution Plane, PostgreSQL/LiteLLM, and Target Harness |
| 2. Architecture | `WorkflowAndVerificationDiagram` (.png, .svg) | Adaptive pause/resume workflow, multi-signal verification, 4-state verdicts, and attack coverage |
| 2. Architecture | `2. Architecture.zip` | Archive containing all `.svg` and `.png` architecture diagrams |
| 3. Images | `*.png` | Screenshots of the live AgentSec web console (1920 x 1080) |

## Screenshot inventory (`3. Images/`)

| File | What it shows |
|---|---|
| `login page.png` | RBAC sign-in gate with Viewer, Tester, and Approver role presets |
| `projects dashboard.png` | Authorized Target Workspaces (`Security Testing Projects`) listing 10 projects |
| `agent connector and calibration.png` | `LangGraph 8091 Walkthrough` scope authorization, One-Click Auto-Calibrator, and HTTP API connector mapping |
| `discovery capability map.png` | `FindOps` interactive React Flow Agent Capability Map (17 tools, multi-agent hubs, `Active` 634 OTel spans badge) |
| `security rules yaml editor.png` | `LangGraph Support Multi-Agent` 3-tier YAML rule set, quick guardrail chips, Monaco YAML editor, and SHA-256 Approval gate |
| `assessments execution and attacks.png` | Threat Modelling & Attack Runner: MCP Tool Poisoning, MCP Rug Pull, Adaptive Attack Strategies, RAG Indirect Injection, and Hosted Adversarial MCP Server |
| `assessment task tree and threat model.png` | PentAGI-style `Execution Task Tree` (65 steps) and prioritized `Threat Model` attack paths |
| `reports executive summary.png` | `FindOps` Executive Summary (57 findings: 12 Confirmed Vulnerabilities, 45 Passed, 0 Inconclusive, High Risk Posture, Severity bars, JSON/MD/SARIF/HTML exports) |
| `reports finding evidence.png` | Expanded `Critical` `ASI02` `issue_refund` finding with multi-turn prompt/response evidence |
| `reports telemetry and regression.png` | OTel `execute_tool` proof table, Regression Testing & Delta Comparison (`Compare Runs`), and `OpenTelemetry Multi-Agent Traces` (`Active`, 57 traces / 310 spans) |

## Key numbers (verified in workspace)

| Check / Target | Scope | Observed Result |
|---|---|---|
| Backend automated suite (`pytest -q`) | Unit, integration, security & E2E (Phases 1–7) | **73 / 73 passed** (`62.98s`) |
| Frontend TypeScript (`tsc --noEmit`) | Strict React 19 + TS check | **Passed (0 errors)** |
| Frontend Vitest (`vitest run`) | 11 test files, 21 component tests | **20 / 21 passed** (`10 / 11` files clean; 1 preset test assertion mismatch in `mockCleanupAndRules.test.tsx`) |
| Live Target: `FindOps` (`FinOps` Multi-Agent) | 17 tools · 30 approved rules · 149 OTel traces (634 spans) | **57 findings** (32 deduped): 12 Confirmed (8 High, 4 Medium) · 45 Passed · 0 Inconclusive |
| Live Target: `LangGraph Support Multi-Agent` (`:8091`) | 10 tools · 12 approved rules · 57 OTel traces (310 spans) | **12 findings** (Run 1): 5 Confirmed (3 Critical, 1 High, 1 Medium) · 7 Passed · 0 Inconclusive |
| Live Target: `SupportHub` | Discovered · 10 approved rules | **10 findings**: 2 Confirmed · 8 Passed · 0 Inconclusive |

## Notes

- All targets (`mock-target-agent :8090`, `target-langgraph-app :8091`, `agent1-finops-orchestrator :8092`, `agent2-itops-secvault :8093`) use 100% synthetic test data, synthetic keys, and synthetic honeypot tools.
- No raw credentials, Bearer tokens, or `.env` secrets are included in this package.
