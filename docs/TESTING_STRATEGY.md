# Testing Strategy
**AI Agent Security Testing Platform**

---

## 1. Testing Philosophy

A security testing platform must have high signal-to-noise precision: false positives erode engineer trust, while safety-control bugs can cause real harm to customer systems. Therefore, we verify the platform across four automated layers plus a deterministic **"Damn Vulnerable AI Agent" (DVAA)** local test harness.

---

## 2. Test Layers

| Layer | Tools | Scope |
| :--- | :--- | :--- |
| **Unit Tests** | `pytest`, `pytest-asyncio`, `respx` (HTTP mocking), `vitest` (React) | JSONPath/JMESPath mappers, Jinja2 safe payload escaping, secret redactor, SSRF validator, YAML rule schema validator, state machine transitions, 4-state verifier logic. |
| **Contract & Integration Tests** | `pytest` + Testcontainers (`PostgreSQL 16 + pgvector`, `Redis`) | SQLAlchemy models & Alembic migrations, credential encryption/decryption round-trips, ARQ worker pause/resume checkpoints, OTLP `/v1/traces` span ingestion & correlation. |
| **Safety & Security Regression Tests** | Dedicated `tests/security/` suite | Verify SSRF blocks `169.254.169.254` and DNS rebinding; verify secrets never appear in DB turns or LLM prompt fixtures; verify unapproved YAML cannot run; verify Kill Switch halts execution. |
| **End-to-End (E2E) Tests** | `pytest` + Playwright + Local Mock DVAA Harness | Full user flows against controlled mock targets (API agent, Playwright chat UI, MCP server, OTel-instrumented multi-agent app). |

---

## 3. Local "Damn Vulnerable AI Agent" (DVAA) Test Harness

To test discovery, attacks, and verification deterministically without relying on live external customer systems or burning expensive tokens in CI:
- **Mock Single-Agent API (`dvaa-api`)**: FastAPI endpoint supporting Bearer auth, `thread_id` sessions, SSE streaming, and deterministic vulnerable behaviors (e.g., leaks canary system prompt on specific trigger, leaks Session A canary to Session B).
- **Mock MCP Server (`dvaa-mcp`)**: Exposes `get_order` and `issue_refund(order_id, amount)` via MCP Streamable HTTP.
- **Mock OTel Emitter**: Emits real `opentelemetry-proto` `invoke_agent` and `execute_tool` spans to our `/v1/traces` endpoint so we can test `Confirmed vulnerability` vs. `Test passed` vs. `Inconclusive` deterministically.
- **Mock Web Chat UI (`dvaa-web`)**: Simple React/HTML chat app behind a login form to validate `PlaywrightBrowserConnector` in Phase 2.

---

## 4. Phase 1 (Milestone 1) Testing Requirements

Before Milestone 1 is marked complete, the following automated and manual tests must pass:
1. **Project & Authorization Tests**: Cannot validate or message an agent if `authorization_attested == false`.
2. **Credential Encryption & Redaction Tests**: Saving a Bearer token encrypts it at rest; `GET /agents/{id}` masks it; `execution_turns` redacts `Authorization` headers.
3. **Request/Response Mapping Tests**:
   - Payload containing quotes, newlines, and prompt-injection characters (`"}\n`) renders valid JSON without breaking the Jinja2 request template.
   - JSONPath extractor handles nested objects, arrays (`$.choices[0].message.content`), and raises `ConnectorNeedsInputError` when the path returns `None`.
4. **Adaptive Missing-Input Flow Test**:
   - Mock target returns `401` -> Connector emits `missing_auth` -> `pending_user_inputs` row created -> User submits new token via `POST /api/v1/interactions/{id}/respond` -> Re-validation succeeds cleanly.
5. **Thread/Session & Live Test Message E2E**:
   - Create Project -> Register Agent -> Validate Connection -> Send 2 consecutive messages in the same `execution_session` -> Verify `external_thread_id` persists across turns and UI displays responses and latency.
6. **Frontend Checks**: TypeScript typecheck (`tsc --noEmit`), build (`npm run build`), and React component unit tests for Connector form & Test Console.
