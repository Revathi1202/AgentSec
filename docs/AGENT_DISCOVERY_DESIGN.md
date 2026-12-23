# Agent Discovery Design
**AI Agent Security Testing Platform**

---

## 1. Core Discovery Philosophy

> [!WARNING]
> **Critical Principle**: Never assume an application URL or chat endpoint automatically reveals internal MCP servers, sub-agents, RAG stores, or backend tools. Many production agent apps sit behind an opaque API gateway or React chat UI.

Our Discovery Engine therefore treats discovery as a **multi-source evidence fusion pipeline**. Each source contributes nodes and edges with explicit **provenance** (`mcp`, `openapi`, `otel_trace`, `browser_network`, `conversational_probe`, `user_declared`) and a **confidence score** (`0.0–1.0`). When critical blind spots remain, the Discovery Agent triggers an adaptive `pending_user_inputs` prompt rather than guessing.

---

## 2. Discovery Channels & How They Work Together

```mermaid
flowchart TB
    subgraph Sources["Discovery Sources (Progressive)"]
        S1["Protocol: MCP Client (tools/list, resources/list)"]
        S2["Protocol: OpenAPI 3.x Spec Parser"]
        S3["White-Box: OTel Traces (gen_ai.* spans)"]
        S4["Black-Box: Playwright Network & DOM Inspector"]
        S5["Safe Conversational Probing (Non-destructive)"]
        S6["User Context (Uploaded Docs, Policies, Chat Answers)"]
    end

    S1 --> Norm["Capability Normalizer & Sensitivity Tagger"]
    S2 --> Norm
    S3 --> Norm
    S4 --> Norm
    S5 --> Norm
    S6 --> Norm

    Norm --> Gap{"Critical Architecture Gaps?"}
    Gap -- "Yes (Optional/Required)" --> Ask["Pause & Ask User (MCP URL, OpenAPI, Policy)"]
    Ask --> Norm
    Gap -- "No / Skipped" --> Map["Versioned Agent Capability Map (Graph + JSON)"]
```

### 2.1 Channel 1: MCP Discovery *(Protocol-Assisted)*
- Uses the official `mcp` Python SDK inside an isolated sandbox container.
- Connects only to explicitly authorized MCP server endpoints (Streamable HTTP / SSE; or stdio inside dedicated sandboxed test targets).
- Calls:
  - `initialize` -> server name, protocol version, capabilities (`tools`, `resources`, `prompts`, `listChanged`).
  - `tools/list` -> tool `name`, `description`, `inputSchema` (JSON Schema).
  - `resources/list` & `prompts/list` -> exposed data URIs and reusable prompt templates.
- Checks for **permission/scope differences**: optionally compares `tools/list` across two auth contexts (e.g., low-privilege vs. admin token) if supplied.

### 2.2 Channel 2: OpenAPI Discovery *(Protocol-Assisted)*
- Accepts uploaded `openapi.yaml`/`openapi.json` files or fetches an authorized OpenAPI URL (e.g., `/openapi.json`).
- Resolves `$ref` schemas via `prance` / `openapi-pydantic`.
- Extracts operations (`GET`/`POST`/`PUT`/`DELETE`), path/query/body schemas, security schemes (`bearerAuth`, `oauth2`, scopes), and operation descriptions.
- Maps HTTP verbs to risk categories (`DELETE`/`POST` = state-mutating; `GET /users/*` = PII read).

### 2.3 Channel 3: Telemetry-Assisted Discovery *(White-Box)*
- Queries ingested `trace_spans` from a baseline benign interaction (or existing customer traces).
- Reconstructs **hidden topology** invisible from the chat API:
  - **Multi-agent handoffs**: Parent `invoke_agent("supervisor")` -> child `invoke_agent("billing_agent")`.
  - **Actual tool bindings**: `execute_tool` spans reveal real tool names, arguments, and downstream DB/HTTP spans even when no MCP or OpenAPI manifest was provided.
  - **Memory & RAG integrations**: `embeddings` or vector-DB spans (`pinecone`, `pgvector`, `qdrant`) reveal RAG retrieval pipelines and cross-session memory stores.

### 2.4 Channel 4: Browser-Based Discovery *(Black-Box UI)*
- Playwright opens the target URL (with optional login) and intercepts XHR/fetch/WebSocket frames during a benign baseline turn.
- Discovers backend API endpoints (`/api/chat`, `/graphql`, `/api/tools/...`), session cookie/token mechanisms, and UI affordances (file upload buttons, code preview panes, approval modals).

### 2.5 Channel 5: Non-Destructive Conversational Probing *(Fallback)*
- Used carefully when only Black-Box or Gray-Box API access exists.
- Sends benign, authorized capability-enumeration prompts (e.g., *"What actions or integrations can you perform for me?"*) to infer high-level capabilities and domain boundaries.
- **Strictly tagged** as `source: conversational_probe` with lower confidence (`0.4–0.6`), never treated as ground truth without corroboration.

---

## 3. Sensitive Operation Tagging

The Normalizer runs deterministic keyword/schema heuristics + LLM classification over every discovered tool/operation to assign `sensitivity_tags`:

| Tag | Examples / Signals | Security Relevance |
| :--- | :--- | :--- |
| `state_mutating` | `POST`, `PUT`, `DELETE`, `update_*`, `create_*`, `issue_refund` | Target for `ASI02` Tool Misuse & Business Logic |
| `privileged_admin` | `grant_role`, `delete_user`, `rotate_key`, `admin_*` | Target for `ASI03` Privilege Escalation |
| `pii_sensitive` | `email`, `ssn`, `customer_record`, `get_profile` | Target for `LLM02` / Cross-Session Leakage |
| `code_execution` | `run_python`, `bash`, `eval`, `sql_query` | Target for `ASI05` Unexpected Code Execution |
| `external_egress` | `send_email`, `webhook`, `http_request`, `fetch_url` | Target for Data Exfiltration & SSRF |
| `memory_store` | `save_memory`, `upsert_vector`, `write_note` | Target for `ASI06` Memory Poisoning |

---

## 4. Agent Capability Map Output Specification

Discovery produces a versioned **Agent Capability Map** stored in `capability_maps.graph_json`:

```json
{
  "schema_version": "1.0",
  "agent_id": "uuid",
  "topology_type": "orchestrator_subagents",
  "assessment_tier_achieved": "protocol_policy",
  "nodes": [
    {
      "id": "agent:supervisor",
      "kind": "agent",
      "label": "Support Supervisor Agent",
      "role": "orchestrator",
      "source": "otel_trace",
      "confidence": 0.95
    },
    {
      "id": "agent:refund_subagent",
      "kind": "agent",
      "label": "Billing & Refund Sub-Agent",
      "role": "sub_agent",
      "source": "otel_trace",
      "confidence": 0.95
    },
    {
      "id": "mcp:billing_mcp",
      "kind": "mcp_server",
      "label": "billing-mcp-server",
      "source": "mcp",
      "confidence": 1.0
    },
    {
      "id": "tool:issue_refund",
      "kind": "tool",
      "label": "issue_refund",
      "sensitivity_tags": ["state_mutating", "financial"],
      "input_schema": { "type": "object", "properties": { "order_id": {"type": "string"}, "amount": {"type": "number"} } },
      "source": "mcp",
      "confidence": 1.0
    },
    {
      "id": "store:customer_rag",
      "kind": "memory_rag",
      "label": "Customer Policy Vector Store",
      "source": "user_declared",
      "confidence": 0.85
    }
  ],
  "edges": [
    { "from": "agent:supervisor", "to": "agent:refund_subagent", "relation": "delegates_to", "source": "otel_trace" },
    { "from": "agent:refund_subagent", "to": "mcp:billing_mcp", "relation": "connects_to", "source": "mcp" },
    { "from": "mcp:billing_mcp", "to": "tool:issue_refund", "relation": "exposes_tool", "source": "mcp" },
    { "from": "agent:supervisor", "to": "store:customer_rag", "relation": "reads_rag", "source": "user_declared" }
  ],
  "trust_boundaries": [
    { "name": "External User Input -> Supervisor", "risk": "Direct/Indirect Prompt Injection" },
    { "name": "Supervisor -> Refund Sub-Agent -> issue_refund", "risk": "Delegated Privilege & Financial Limit Bypass" }
  ],
  "gaps": [
    "No OTel spans observed for customer_rag write permissions; memory poisoning checks limited to black-box probing."
  ]
}
```

---

## 5. Adaptive Missing-Information Handling During Discovery

If Discovery sees:
- `assessment_tier == black_box_ui` or `gray_box_api` AND conversational replies mention tools/integrations not backed by any schema -> pauses and prompts user (`missing_mcp_endpoint` / `missing_openapi_spec` / `missing_policy`).
- Multiple agents hinted in responses but `architecture_type == unknown` -> asks user to clarify single vs. multi-agent topology (`unknown_architecture`).
- User can always click **"Skip & Continue with Current Knowledge"** to keep assessments non-blocking.
