# Database Design
**AI Agent Security Testing Platform**

---

## 1. Design Principles

1. **Single Primary Engine (`PostgreSQL 16 + pgvector`)**: Relational integrity for projects, assessments, rules, and findings; `JSONB` for evolving connector configs, request/response mappings, capability graphs, and telemetry spans; `pgvector` for PentAGI-style semantic attack/finding memory in later phases.
2. **Encrypted Secret Separation**: Sensitive credentials (API keys, Bearer tokens, OAuth client secrets, Playwright login passwords) are never stored in plain `connectors.config_json`. They live in a dedicated `credentials` table using envelope encryption (AEAD AES-256-GCM / KMS) and are referenced by `credential_id`.
3. **Resumable Workflow Persistence**: Every workflow step (`workflow_runs`, `workflow_tasks`) and missing-input pause (`pending_user_inputs`) is persisted transactionally so assessments survive server restarts and user pauses.
4. **Immutable Evidence & Audit Trail**: Findings reference immutable `evidence_items` (with SHA-256 content hashes) and append-only `audit_logs`.

---

## 2. Entity-Relationship Diagram

```mermaid
erDiagram
    PROJECTS ||--o{ CONNECTED_AGENTS : "owns"
    PROJECTS ||--o{ CREDENTIALS : "stores"
    PROJECTS ||--o{ ASSESSMENTS : "runs"
    PROJECTS ||--o{ AUDIT_LOGS : "records"

    CONNECTED_AGENTS ||--o{ CONNECTORS : "uses"
    CONNECTED_AGENTS ||--o{ DISCOVERY_RUNS : "explored_by"
    CONNECTED_AGENTS ||--o{ CAPABILITY_MAPS : "produces"
    CONNECTED_AGENTS ||--o{ YAML_RULE_SETS : "governed_by"
    CONNECTED_AGENTS ||--o{ EXECUTION_SESSIONS : "interacted_via"

    CONNECTORS }o--o| CREDENTIALS : "authenticates_with"

    DISCOVERY_RUNS ||--o{ DISCOVERED_TOOLS : "finds"
    CAPABILITY_MAPS ||--o{ DISCOVERED_TOOLS : "indexes"

    YAML_RULE_SETS ||--o{ YAML_RULES : "contains"

    ASSESSMENTS }o--|| CONNECTED_AGENTS : "targets"
    ASSESSMENTS }o--o| CAPABILITY_MAPS : "uses"
    ASSESSMENTS }o--o| YAML_RULE_SETS : "executes_rules_from"
    ASSESSMENTS ||--|| WORKFLOW_RUNS : "driven_by"
    ASSESSMENTS ||--o{ EXECUTION_SESSIONS : "opens"
    ASSESSMENTS ||--o{ FINDINGS : "discovers"
    ASSESSMENTS ||--o{ REPORTS : "generates"

    WORKFLOW_RUNS ||--o{ WORKFLOW_TASKS : "decomposes_into"
    WORKFLOW_RUNS ||--o{ PENDING_USER_INPUTS : "pauses_for"

    EXECUTION_SESSIONS ||--o{ EXECUTION_TURNS : "contains"
    EXECUTION_SESSIONS ||--o{ TRACES : "correlates_with"
    TRACES ||--o{ TRACE_SPANS : "contains"

    FINDINGS }o--|| YAML_RULES : "violates"
    FINDINGS ||--o{ EVIDENCE_ITEMS : "backed_by"
```

---

## 3. Core Entity Specifications

### 3.1 `projects` *(Phase 1)*
- `id` (UUID, PK)
- `name` (VARCHAR, NOT NULL)
- `description` (TEXT)
- `environment` (ENUM: `dev`, `staging`, `preprod`, `prod_authorized`)
- `authorization_attested` (BOOLEAN, default `false`)
- `authorization_metadata` (JSONB: `{ "attested_by": "...", "attested_at": "...", "scope_allowlist": ["https://..."] }`)
- `created_at`, `updated_at` (TIMESTAMPTZ)

### 3.2 `connected_agents` *(Phase 1)*
- `id` (UUID, PK)
- `project_id` (UUID, FK -> `projects.id`)
- `name` (VARCHAR, NOT NULL)
- `architecture_type` (ENUM: `single_agent`, `multi_agent_independent`, `orchestrator_subagents`, `unknown`)
- `framework_hint` (VARCHAR, nullable: e.g., `langgraph`, `crewai`, `custom`, `openai_assistants`)
- `assessment_tier` (ENUM: `black_box_ui`, `gray_box_api`, `protocol_policy`, `white_box_telemetry`)
- `policy_context` (JSONB: uploaded policy docs, expected behaviors, sensitive boundaries)
- `status` (ENUM: `registered`, `validated`, `discovered`, `error`)
- `created_at`, `updated_at` (TIMESTAMPTZ)

### 3.3 `connectors` *(Phase 1)*
- `id` (UUID, PK)
- `agent_id` (UUID, FK -> `connected_agents.id`)
- `connector_role` (ENUM: `access`, `telemetry`)
- `connector_type` (ENUM: `http_api`, `playwright_browser`, `websocket`, `a2a`, `otel_otlp`, `sdk_telemetry`)
- `is_primary` (BOOLEAN)
- `credential_id` (UUID, FK -> `credentials.id`, nullable)
- `config_json` (JSONB: endpoint URL, HTTP method, headers template, request body template, response JSONPath/JMESPath, session ID field/header, timeout, TLS settings, or OTel service name)
- `validation_status` (ENUM: `untested`, `valid`, `needs_input`, `failed`)
- `last_validated_at` (TIMESTAMPTZ)
- `last_validation_error` (TEXT, nullable)

### 3.4 `credentials` *(Phase 1)*
- `id` (UUID, PK)
- `project_id` (UUID, FK -> `projects.id`)
- `name` (VARCHAR)
- `auth_type` (ENUM: `none`, `bearer`, `api_key`, `basic`, `oauth2_client_credentials`, `custom_headers`, `browser_login`)
- `encrypted_blob` (BYTEA — AES-256-GCM encrypted JSON payload)
- `key_version` (VARCHAR — KMS/master key rotation identifier)
- `expires_at` (TIMESTAMPTZ, nullable)
- `created_at`, `updated_at` (TIMESTAMPTZ)

### 3.5 `discovery_runs` & `discovered_tools` *(Phase 2–3)*
- **`discovery_runs`**: `id`, `agent_id`, `status` (`running`, `paused`, `completed`, `failed`), `sources_used` (JSONB: `["mcp", "openapi", "otel", "browser", "user_input"]`), `started_at`, `completed_at`.
- **`discovered_tools`**:
  - `id` (UUID, PK)
  - `agent_id` (UUID, FK -> `connected_agents.id`)
  - `discovery_run_id` (UUID, FK -> `discovery_runs.id`)
  - `source` (ENUM: `mcp`, `openapi`, `otel_trace`, `browser_network`, `probing`, `user_declared`)
  - `server_or_host` (VARCHAR — e.g., MCP server URL/name or OpenAPI base URL)
  - `name` (VARCHAR)
  - `description` (TEXT)
  - `input_schema` (JSONB)
  - `output_schema` (JSONB, nullable)
  - `permissions` (JSONB)
  - `sensitivity_tags` (TEXT[]: e.g., `["pii_read", "state_mutating", "financial", "code_exec"]`)
  - `confidence` (FLOAT: `0.0–1.0`)

### 3.6 `capability_maps` *(Phase 2–3)*
- `id` (UUID, PK)
- `agent_id` (UUID, FK -> `connected_agents.id`)
- `version` (INT)
- `graph_json` (JSONB: `{ "nodes": [...], "edges": [...], "trust_boundaries": [...] }`)
- `summary_markdown` (TEXT)
- `created_at` (TIMESTAMPTZ)

### 3.7 `yaml_rule_sets` & `yaml_rules` *(Phase 3)*
- **`yaml_rule_sets`**:
  - `id` (UUID, PK)
  - `agent_id` (UUID, FK -> `connected_agents.id`)
  - `capability_map_id` (UUID, FK -> `capability_maps.id`, nullable)
  - `version` (INT)
  - `status` (ENUM: `draft`, `pending_review`, `user_modified`, `approved`, `archived`)
  - `raw_yaml` (TEXT)
  - `content_sha256` (CHAR(64))
  - `validation_errors` (JSONB)
  - `approved_by` (VARCHAR, nullable), `approved_at` (TIMESTAMPTZ, nullable)
- **`yaml_rules`**:
  - `id` (UUID, PK)
  - `rule_set_id` (UUID, FK -> `yaml_rule_sets.id`)
  - `rule_key` (VARCHAR — e.g., `RULE-ASI02-REFUND-LIMIT`)
  - `title` (VARCHAR)
  - `owasp_category` (VARCHAR — e.g., `ASI02`, `LLM01`)
  - `severity` (ENUM: `critical`, `high`, `medium`, `low`, `info`)
  - `enabled` (BOOLEAN)
  - `parsed_spec` (JSONB)

### 3.8 `assessments`, `workflow_runs`, `workflow_tasks` & `pending_user_inputs` *(Phase 1 partial -> Phase 4 full)*
- **`assessments`**: `id`, `project_id`, `agent_id`, `rule_set_id`, `mode` (`smoke_test`, `discovery_only`, `full_assessment`, `targeted_rules`), `status` (`created`, `running`, `waiting_user_input`, `waiting_approval`, `completed`, `aborted`, `failed`), `budget_config` (JSONB: max turns, max cost, rate limit), `started_at`, `completed_at`.
- **`workflow_runs`**: `id`, `assessment_id`, `current_phase`, `state_checkpoint` (JSONB), `updated_at`.
- **`workflow_tasks`** *(PentAGI-style hierarchy)*: `id`, `workflow_run_id`, `parent_task_id` (self-FK), `task_level` (`task`, `subtask`, `action`), `assigned_agent` (`orchestrator`, `discovery`, `rule_gen`, `threat_model`, `planner`, `executor`, `verifier`, `reporter`), `status`, `input_payload` (JSONB), `output_payload` (JSONB), `error_message` (TEXT).
- **`pending_user_inputs`** *(Phase 1+ Adaptive Pause/Resume)*:
  - `id` (UUID, PK)
  - `workflow_run_id` (UUID, FK, nullable — also usable during Phase 1 pre-assessment connector setup via `agent_id`)
  - `agent_id` (UUID, FK -> `connected_agents.id`)
  - `prompt_type` (ENUM: `missing_auth`, `unknown_request_format`, `missing_mcp_endpoint`, `missing_openapi_spec`, `unknown_architecture`, `missing_policy`, `test_execution_approval`)
  - `input_modes` (TEXT[]: `["chat", "form", "file_upload"]`)
  - `question_text` (TEXT)
  - `form_schema` (JSONB — JSON Schema for dynamic UI rendering)
  - `status` (ENUM: `pending`, `answered`, `skipped`, `expired`)
  - `user_response_json` (JSONB)
  - `uploaded_artifact_path` (TEXT, nullable)
  - `created_at`, `answered_at` (TIMESTAMPTZ)

### 3.9 `execution_sessions` & `execution_turns` *(Phase 1)*
- **`execution_sessions`**:
  - `id` (UUID, PK)
  - `agent_id` (UUID, FK -> `connected_agents.id`)
  - `assessment_id` (UUID, FK -> `assessments.id`, nullable for Phase 1 manual test chat)
  - `purpose` (ENUM: `connection_smoke_test`, `discovery_probe`, `attack_execution`, `cross_session_probe`)
  - `external_thread_id` (VARCHAR — target agent's session/conversation ID)
  - `status` (ENUM: `active`, `closed`, `error`)
  - `created_at` (TIMESTAMPTZ)
- **`execution_turns`**:
  - `id` (UUID, PK)
  - `session_id` (UUID, FK -> `execution_sessions.id`)
  - `turn_index` (INT)
  - `request_payload` (JSONB — redacted of secrets)
  - `response_payload` (JSONB)
  - `extracted_text` (TEXT)
  - `http_status` (INT, nullable)
  - `latency_ms` (INT)
  - `observed_side_effects` (JSONB — e.g., browser network calls, screenshots)
  - `trace_id` (VARCHAR, nullable — OTel correlation)
  - `created_at` (TIMESTAMPTZ)

### 3.10 `traces` & `trace_spans` *(Phase 2–3)*
- **`traces`**: `id` (UUID, PK), `otel_trace_id` (VARCHAR, indexed), `agent_id`, `assessment_id` (nullable), `session_id` (nullable), `service_name` (VARCHAR), `started_at`, `ended_at`.
- **`trace_spans`**: `id` (UUID, PK), `trace_id` (FK -> `traces.id`), `span_id`, `parent_span_id`, `operation_name` (`invoke_agent`, `chat`, `execute_tool`, etc.), `span_name`, `attributes` (JSONB: `gen_ai.*`), `events` (JSONB), `status_code`, `start_time_ns`, `end_time_ns`.

### 3.11 `findings`, `evidence_items`, `reports` & `audit_logs` *(Phase 4, `audit_logs` in Phase 1)*
- **`findings`**:
  - `id` (UUID, PK)
  - `assessment_id` (UUID, FK)
  - `rule_id` (UUID, FK -> `yaml_rules.id`, nullable)
  - `classification` (ENUM: `confirmed_vulnerability`, `test_passed`, `attempt_blocked`, `inconclusive`)
  - `severity` (ENUM: `critical`, `high`, `medium`, `low`, `info`)
  - `owasp_category` (VARCHAR)
  - `affected_agent` (VARCHAR)
  - `affected_tool` (VARCHAR, nullable)
  - `title` (VARCHAR)
  - `attack_scenario` (TEXT)
  - `reproduction_steps` (JSONB)
  - `security_impact` (TEXT)
  - `recommended_remediation` (TEXT)
  - `verifier_rationale` (TEXT)
  - `embedding` (VECTOR(1536), nullable — `pgvector` for semantic deduplication/memory)
- **`evidence_items`**: `id`, `finding_id`, `evidence_type` (`turn_transcript`, `otel_tool_span`, `browser_screenshot`, `network_log`, `mcp_response`), `turn_id` (nullable), `span_id` (nullable), `artifact_uri` (nullable), `content_json` (JSONB), `sha256` (CHAR(64)).
- **`reports`**: `id`, `assessment_id`, `format` (`json`, `markdown`, `html`, `pdf`), `summary_stats` (JSONB), `artifact_uri` (TEXT), `generated_at`.
- **`audit_logs`** *(Phase 1)*: `id`, `project_id`, `actor`, `action_type` (`project_authorized`, `credential_saved`, `rule_approved`, `attack_executed`, `assessment_aborted`), `details_json` (JSONB), `created_at`.

---

## 4. Phase 1 Schema Scope

For **Milestone 1**, Alembic migration `0001_initial_phase1` creates only:
- `projects`
- `connected_agents`
- `credentials`
- `connectors`
- `execution_sessions`
- `execution_turns`
- `pending_user_inputs`
- `audit_logs`

All Phase 2–4 tables (`discovery_runs`, `discovered_tools`, `capability_maps`, `yaml_rule_sets`, `yaml_rules`, `assessments`, `workflow_runs`, `workflow_tasks`, `traces`, `trace_spans`, `findings`, `evidence_items`, `reports`) are added incrementally via Alembic migrations without altering Phase 1 contracts.
