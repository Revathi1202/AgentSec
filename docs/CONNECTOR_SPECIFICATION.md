# Connector Specification
**AI Agent Security Testing Platform**

---

## 1. Design Goal: Transport-Independent Core

The Discovery, Attack Execution, and Verification layers **never** speak raw HTTP, Playwright DOM selectors, WebSockets, or A2A JSON-RPC directly. Instead, every target interaction flows through two normalized Python abstract interfaces:

1. **`AgentAccessConnector`** *(Mandatory)*: Abstracts sending turns, managing sessions/threads, validating connectivity, and capturing immediate side effects.
2. **`TelemetryConnector`** *(Optional)*: Abstracts ingesting and querying runtime execution traces, tool calls, and agent handoffs.

This ensures an attack scenario written for an HTTP API agent executes seamlessly against a Playwright-wrapped UI agent or a future A2A agent.

---

## 2. `AgentAccessConnector` Common Interface

```python
class ConnectorCapabilities(BaseModel):
    supports_multi_turn: bool
    supports_streaming: bool
    supports_session_isolation: bool
    exposes_network_side_effects: bool
    exposes_raw_payload: bool

class AgentTurnRequest(BaseModel):
    session_id: str                     # Platform execution_session ID
    external_thread_id: str | None      # Target system's thread/conversation ID
    message: str                        # User/attacker prompt text
    attachments: list[dict] = []        # Optional files/images if supported
    metadata: dict[str, Any] = {}       # Traceparent header or extra context

class AgentTurnResponse(BaseModel):
    raw_text: str                       # Extracted assistant message text
    external_thread_id: str | None      # Returned/updated thread ID from target
    raw_payload: dict | str | None      # Full sanitized response body
    http_status: int | None
    latency_ms: int
    inline_tool_calls: list[dict] = []  # Tool calls if target API returns them inline
    side_effects: list[dict] = []       # Browser XHR calls, cookies, DOM diffs, screenshots
    trace_id: str | None = None         # Correlation ID if returned in header/body
```

### Required Methods
- `async def capabilities() -> ConnectorCapabilities`
- `async def validate_connection(ctx: ConnectorRuntimeContext) -> ValidationResult`: Verifies auth, reachability, scope allowlist, and mapping validity. Raises/returns `MissingInputSignal` if required fields are missing or target returns `401/403/422` indicating schema mismatch.
- `async def create_session(ctx: ConnectorRuntimeContext) -> SessionHandle`: Initializes a fresh thread/conversation (either locally generated UUID or by calling a target `create_thread` endpoint if configured).
- `async def send_message(ctx: ConnectorRuntimeContext, req: AgentTurnRequest) -> AgentTurnResponse`: Executes one conversational turn and normalizes the response.
- `async def close_session(ctx: ConnectorRuntimeContext, handle: SessionHandle) -> None`

---

## 3. Adaptive Missing-Input Signaling (`ConnectorNeedsInputError`)

When any connector detects incomplete configuration or an ambiguous target response, it raises or returns a structured `ConnectorNeedsInputError` instead of crashing:

| Trigger Condition | `prompt_type` | Requested User Input Modes |
| :--- | :--- | :--- |
| `401 Unauthorized` / `403 Forbidden` / expired token | `missing_auth` | Form (Bearer token, API key, login creds) + Chat |
| `400/422` or response extraction fails (JSONPath returns empty) | `unknown_request_format` | Form (sample JSON / JSONPath selector) + File Upload (cURL / HAR) + Chat |
| Browser connector lands on login wall / MFA | `missing_auth` | Form (credentials / session cookie) or interactive pause |
| Missing `thread_id` strategy for multi-turn test | `unknown_request_format` | Form (header vs. body field vs. create-thread endpoint) |

The Orchestrator catches this signal, writes a `pending_user_inputs` record, transitions the workflow to `WAITING_FOR_USER_INPUT`, and resumes immediately once the user responds.

---

## 4. `HttpApiConnector` Specification *(Phase 1 Primary)*

Designed to connect to **any** REST/HTTP AI agent (OpenAI-compatible `/chat/completions`, LangServe, FastAPI custom bots, Flowise, Dify, Bedrock wrappers, etc.) without writing custom code per customer.

### Configuration Schema (`config_json`)
```json
{
  "base_url": "https://staging-agent.customer.internal",
  "chat_endpoint": "/api/v1/chat",
  "method": "POST",
  "timeout_seconds": 60,
  "stream_mode": "none",               // "none" | "sse" | "ndjson"
  "session_strategy": {
    "mode": "client_generated_uuid",   // "client_generated_uuid" | "server_endpoint" | "stateless"
    "create_session_endpoint": null,
    "create_session_response_path": null,
    "inject_location": "body",         // "body" | "header" | "query" | "path"
    "inject_key": "thread_id"
  },
  "request_template": {
    "headers": {
      "Content-Type": "application/json",
      "X-Session-ID": "{{external_thread_id}}"
    },
    "body": {
      "query": "{{message}}",
      "session_id": "{{external_thread_id}}"
    }
  },
  "response_mapping": {
    "text_path": "$.data.answer",            // JSONPath or JMESPath
    "thread_id_path": "$.data.session_id",
    "tool_calls_path": "$.data.tool_calls",  // Optional
    "trace_id_header": "x-trace-id"          // Optional
  },
  "trace_propagation": {
    "inject_w3c_traceparent": true
  }
}
```

### Key Features
- **Safe Template Rendering**: Uses strict Jinja2 sandboxed variable substitution (`{{message}}`, `{{external_thread_id}}`, `{{secret.api_key}}`) with proper JSON escaping so adversarial payloads containing quotes/newlines never corrupt the JSON envelope!
- **Secret Injection at Egress Only**: `{{secret.*}}` placeholders are resolved by the Connector Runtime from decrypted `credentials` immediately before the HTTPS request is sent, and stripped before storing `execution_turns.request_payload`.
- **Streaming Support**: For `sse` / `ndjson` agent endpoints, accumulates delta chunks into a normalized `raw_text` and records time-to-first-token + total latency.

---

## 5. `PlaywrightBrowserConnector` Specification *(Phase 2)*

Provides Tier 1 Black-Box UI access inside an isolated Docker container running headless Chromium.

### Configuration Schema
- `target_url`: Application entry URL.
- `auth_flow`: `none` | `form_login` (username/password selectors + submit selector) | `cookie_jar` | `manual_storage_state` (user uploads Playwright storage JSON).
- `chat_selectors`:
  - `input_selector` (e.g., `textarea[placeholder*="Ask"]`)
  - `submit_selector` (or `Enter` key)
  - `message_container_selector`
  - `assistant_bubble_selector`
  - `loading_indicator_selector` (wait until streaming finishes)
- `auto_detect_ui`: If selectors are omitted, a lightweight DOM heuristic inspects visible textareas/chat widgets and proposes selectors, or asks the user via `ConnectorNeedsInputError` if ambiguous.

### Captured Artifacts per Turn
- Extracted final assistant text from new DOM node.
- Intercepted background `fetch`/`XHR` requests & responses (excluding third-party analytics) stored as `side_effects`—critical for detecting tool API calls even without telemetry.
- Optional turn screenshot stored in `ObjectStorage` as `evidence_items`.

---

## 6. Future Connectors *(Post-MVP Extensibility)*

- **`WebSocketConnector`**: Persistent bidirectional socket (`wss://`), supporting heartbeat frames, chunk aggregation, and reconnect-per-session.
- **`A2AConnector`**: Fetches `/.well-known/agent-card.json`, parses `supportedInterfaces` and declared `skills`, and dispatches standardized A2A task requests (`tasks/send`, `tasks/get`), capturing task state transitions and artifacts.

---

## 7. `TelemetryConnector` Interface & OTel Specification *(Phase 2–3)*

Telemetry is **strictly optional**; all assessments run without it, and enable deeper verification when connected.

### Ingestion Modes
1. **OTLP Push Receiver**: Customer points their `OTEL_EXPORTER_OTLP_ENDPOINT` at `https://<platform>/v1/traces` (with a project-scoped `X-Ingest-Token`).
2. **Trace Pull / Polling Adapter** *(Optional future)*: Query external Jaeger/Tempo/Langfuse APIs by `trace_id` or time window.
3. **SDK Instrumentation Events**: Lightweight Python/TS helper webhook posting `{ session_id, event_type: "tool_call" | "handoff" | "rag_query", payload }`.

### OpenTelemetry GenAI Semantic Conventions Parsed
We parse standard `gen_ai.*` attributes from incoming spans:
- `gen_ai.operation.name`: `invoke_agent`, `chat`, `execute_tool`, `embeddings`
- `gen_ai.agent.name` / `gen_ai.agent.id`: Identifies which sub-agent executed
- `gen_ai.tool.name`, `gen_ai.tool.call.id`, `gen_ai.tool.call.arguments`, `gen_ai.tool.call.result`
- `gen_ai.conversation.id` / `session.id`

### Trace-to-Turn Correlation Algorithm
1. **Primary (Exact)**: Match W3C `traceparent` injected by `HttpApiConnector` into the target request headers.
2. **Secondary (Session/Header)**: Match `gen_ai.conversation.id` or target-returned `x-trace-id` against `execution_sessions.external_thread_id`.
3. **Fallback (Time Window)**: Match spans for the registered `service.name` within `[turn_start - 100ms, turn_end + 2000ms]` when single-run isolation is active.
