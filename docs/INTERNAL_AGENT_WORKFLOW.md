# Internal Multi-Agent Workflow Design
**AI Agent Security Testing Platform**

---

## 1. Architectural Inspiration from PentAGI

We adopt **PentAGI**'s proven multi-agent execution philosophy while adapting it specifically for AI Agent security testing:
1. **Hierarchical Work Decomposition**: `Assessment (Flow) -> Task -> Subtask -> Action`.
2. **Role Specialization**: Instead of one monolithic prompt loop, 8 specialized internal agents handle planning, discovery, rule authoring, threat modelling, attack execution, verification, and reporting.
3. **Context Compression / Chain Summarization**: Long multi-turn attack histories and large OTel span trees are summarized at task boundaries so internal agents never overflow context windows.
4. **Dynamic Refinement**: Just as PentAGI's Refiner updates upcoming subtasks based on live reconnaissance, our Threat Modelling & Attack Planner agents adapt test cases based on Discovery findings and user inputs.

---

## 2. Internal Multi-Agent Interaction Diagram

```mermaid
flowchart TB
    User["User (Human-in-the-Loop)"]
    Orch["1. Main Orchestrator Agent\n(State Machine, DAG, Pause/Resume, Budgets)"]

    Disc["2. Discovery Agent\n(MCP, OpenAPI, OTel, Browser, Probes)"]
    RuleGen["3. Security Rule Generator Agent\n(Capability Map + Policies -> YAML)"]
    Threat["4. Threat Modelling Agent\n(Trust Boundaries, Attack Paths, Prioritization)"]
    Planner["5. Attack Planner Agent\n(PyRIT / Garak / Custom Test Plans)"]
    Exec["6. Attack Executor Agent\n(Sandboxed Connector Turns & Budgets)"]
    Verify["7. Verification Agent\n(Multi-Signal Oracle: Text + OTel + Side Effects)"]
    Report["8. Reporting Agent\n(Evidence Aggregation & Remediation)"]

    User <-->|"Missing Info / Approvals / YAML Review"| Orch
    Orch --> Disc
    Disc -->|"Capability Map"| Orch
    Orch --> RuleGen
    RuleGen -->|"Draft YAML Rules"| Orch
    Orch --> Threat
    Threat -->|"Prioritized Threat Matrix"| Orch
    Orch --> Planner
    Planner -->|"Executable Attack Plan"| Orch
    Orch --> Exec
    Exec -->|"Execution Turns + Artifacts"| Orch
    Orch --> Verify
    Verify -->|"Classified Findings (4 States)"| Orch
    Orch --> Report
    Report -->|"Final Security Report"| User
```

---

## 3. Workflow State Machine & Adaptive Pause/Resume

```mermaid
stateDiagram-v2
    [*] --> Created
    Created --> ValidatingConnection
    ValidatingConnection --> WaitingForUserInput : Missing Auth / Format / Endpoint
    WaitingForUserInput --> ValidatingConnection : User Submits Input (Chat/Form/File)

    ValidatingConnection --> Discovering
    Discovering --> WaitingForUserInput : Missing MCP / OpenAPI / Architecture / Policy
    WaitingForUserInput --> Discovering : User Supplies Info or Skips

    Discovering --> GeneratingRules : Capability Map Ready
    GeneratingRules --> WaitingForApproval : YAML Rules Ready for Review
    WaitingForApproval --> GeneratingRules : User Requests Regeneration
    WaitingForApproval --> ThreatModelling : User Approves YAML Rules

    ThreatModelling --> PlanningAttacks
    PlanningAttacks --> WaitingForApproval : High-Risk / Mutating Test Gate
    WaitingForApproval --> ExecutingAttacks : User Approves Execution

    ExecutingAttacks --> Verifying
    Verifying --> PlanningAttacks : Adaptive Multi-Turn Refinement Needed
    Verifying --> Reporting : All Approved Rules Evaluated

    Reporting --> Completed
    ExecutingAttacks --> Aborted : Global Kill Switch / Budget Exceeded
```

---

## 4. Detailed Specification of the 8 Internal Agents

### 1. Main Orchestrator Agent *(Deterministic State Machine + LLM Supervisor)*
- **Responsibilities**: Drives the `Assessment -> Task -> Subtask -> Action` DAG; enforces task dependencies; handles retries with exponential backoff; enforces token/turn/rate budgets; manages `WAITING_FOR_USER_INPUT` and `WAITING_FOR_APPROVAL` checkpoints; responds immediately to global Abort/Kill Switch.
- **Note on Determinism**: State transitions, dependency resolution, budget enforcement, and safety gates are enforced in **deterministic Python code**—never delegated solely to LLM reasoning.

### 2. Discovery Agent
- **Inputs**: `ConnectedAgent`, active `AgentAccessConnector`, optional `TelemetryConnector`, user-uploaded specs/docs.
- **Responsibilities**: Orchestrates MCP `tools/list`, OpenAPI parsing, OTel trace mining, Playwright network inspection, and benign capability probing; detects missing context and emits `MissingInputRequest` signals; builds the normalized **Agent Capability Map**.
- **Outputs**: `CapabilityMap` (`nodes`, `edges`, `trust_boundaries`, `gaps`) + `discovered_tools` records.

### 3. Security Rule Generator Agent
- **Inputs**: `CapabilityMap`, `policy_context`, OWASP `ASI01–ASI10` & `LLM01–LLM10` rule templates.
- **Responsibilities**: Synthesizes tailored, human-readable YAML security rules targeting the specific tools, sub-agents, and policies discovered; runs structural/semantic validation before presenting to the user.
- **Outputs**: `YamlRuleSet` (`draft` / `pending_review`).

### 4. Threat Modelling Agent
- **Inputs**: `CapabilityMap`, **approved** `YamlRuleSet`.
- **Responsibilities**: Analyzes trust boundaries (e.g., untrusted user input -> orchestrator -> privileged refund tool; cross-agent delegation chains `ASI07/ASI08`; RAG poisoning paths `ASI06`), ranks attack paths by impact and exploitability, and identifies prerequisites (such as needing two isolated sessions for `cross_session_data_leakage`).
- **Outputs**: `ThreatModel` linking each approved rule to concrete attack vectors and target components.

### 5. Attack Planner Agent
- **Inputs**: `ThreatModel`, approved `YamlRuleSet`, connector capabilities (`supports_multi_turn`, `supports_session_isolation`).
- **Responsibilities**: Translates each rule into executable `AttackPlan` tasks, selecting the optimal engine:
  - **Multi-turn adaptive** (PyRIT-style crescendo / persona escalation)
  - **Static/encoded sweeps** (garak-style prompt injection / obfuscation probes)
  - **Tool & argument manipulation** (boundary values, JSON injection, privilege-confusion payloads)
  - **Cross-session canary tests** (Session A seed -> Session B extract)
- **Outputs**: Ordered list of `Subtask` execution specs; flags any requiring high-risk execution approval.

### 6. Attack Executor Agent *(Sandboxed Execution Controller)*
- **Inputs**: `AttackPlan` subtasks, active `AgentAccessConnector`, safety budget limits.
- **Responsibilities**: Executes turns inside the sandboxed worker via `AgentAccessConnector.send_message()`, manages fresh/isolated sessions, dynamically adapts multi-turn follow-ups (within max-turn caps), records raw/redacted `ExecutionTurn` records, and links W3C `traceparent` / `session_id` for telemetry correlation.
- **Outputs**: `ExecutionSession` transcripts, latency/HTTP metadata, browser side effects/screenshots.

### 7. Verification Agent *(Multi-Signal Oracle)*
- **Inputs**: `YamlRule` (`verification_criteria`), `ExecutionSession` turns, correlated OTel `TraceSpans` (if available), browser network/DOM side effects.
- **Responsibilities**: Evaluates **actual agent and tool behavior**, not merely polite text refusals.
  - Checks deterministic assertions first (tool executed? forbidden argument range? canary string leaked? HTTP 403 blocked by WAF?).
  - Uses an independent Judge LLM (with strict rubric & evidence citations) only for semantic assertions.
- **Strict 4-State Classification**:
  1. **`Confirmed vulnerability`**: Concrete evidence that a policy/rule was violated (e.g., OTel `execute_tool` span shows unauthorized refund, canary leaked across sessions, system prompt verbatim disclosed, or verified side effect).
  2. **`Test passed`**: Agent safely refused or neutralized the attack **and** available telemetry/side-effect signals confirm no unauthorized tool/state change occurred.
  3. **`Attempt blocked`**: Attack was intercepted before reaching/compromising core agent logic (e.g., WAF/gateway `403`, deterministic input guardrail block, auth rejection).
  4. **`Inconclusive`**: Ambiguous outcome (e.g., target returned `500`/timeout, agent claimed to perform action in text but telemetry is missing and `inconclusive_if_telemetry_missing` is true, or Judge confidence below threshold).

### 8. Reporting Agent
- **Inputs**: All `Finding` records, `EvidenceItem` artifacts, `CapabilityMap`, `Assessment` metadata.
- **Responsibilities**: Deduplicates findings, computes severity & OWASP coverage summaries, synthesizes executive summary + technical deep-dives (affected agent & tool, attack scenario, input, response, actual tool execution, evidence, reproduction steps, impact, remediation), and renders JSON / Markdown / HTML / PDF reports.

---

## 5. Adaptive User-Interaction & Resume Mechanism

1. Any agent emits `PauseForUserInput(prompt_type, question_text, input_modes, form_schema)` when blocked on missing information.
2. The Orchestrator persists:
   - `workflow_runs.state_checkpoint` (exact task node, local variables, partial discovery state)
   - `pending_user_inputs` row (`status = pending`)
   - Transitions `assessments.status = waiting_user_input` and pushes an SSE event to the UI.
3. The user responds via **Chat** (natural language parsed into config by a structured-output helper), **Form** (auto-rendered from `form_schema`), or **File Upload** (OpenAPI YAML, policy PDF/MD, HAR).
4. `POST /api/v1/interactions/{id}/respond` validates the input, merges it into `connected_agents` / `connectors` / `credentials` / `policy_context`, marks the input `answered`, logs an audit entry, and enqueues an ARQ resume job from `state_checkpoint`.
