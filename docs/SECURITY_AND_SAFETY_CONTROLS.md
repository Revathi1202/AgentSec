# Security & Safety Controls
**AI Agent Security Testing Platform**

---

## 1. Threat Model of the Platform Itself

Because our platform stores sensitive customer API credentials, connects to untrusted external AI agents/MCP servers, and generates adversarial payloads, the platform itself is a high-value target. Key risks include:
1. **Unauthorized Target Scanning**: Using the platform to attack third-party AI systems without consent.
2. **Indirect Prompt Injection Against Internal Agents**: A malicious target agent responds with adversarial instructions attempting to hijack our Verification, Discovery, or Reporting agents.
3. **SSRF & Cloud Metadata Exfiltration**: Using target URLs, OpenAPI `$ref` URLs, or MCP server URLs to probe `169.254.169.254` or internal control-plane services.
4. **Credential Leakage**: Target Bearer tokens or OAuth secrets leaking into LLM prompts, OTel traces, `execution_turns`, or exported reports.
5. **Runaway Execution / Destructive Side Effects**: Multi-turn attack loops draining target LLM budgets or mutating production data.

---

## 2. Target Authorization & Scope Allowlist

- **Explicit Attestation Gate**: A Project cannot run validation, discovery, or attacks until `projects.authorization_attested == true` with recorded `attested_by`, timestamp, and `scope_allowlist` (exact hostnames/CIDRs/base URLs).
- **Strict Scope Enforcement**: Every outbound HTTP request, Playwright navigation, OpenAPI fetch, and MCP connection checks the resolved URL host against `scope_allowlist` **both before DNS resolution and after DNS resolution** (to prevent DNS rebinding).

---

## 3. Credential & Secret Management

1. **Encryption at Rest**: All secrets in `credentials.encrypted_blob` are encrypted with **AES-256-GCM** using a master key (`PLATFORM_MASTER_KEY` in dev, Cloud KMS / HashiCorp Vault in production) with per-record random nonces and AAD bound to `project_id`.
2. **Zero-Secret Prompt Rule**: Internal LLM agents never receive raw credentials. Templates use `{{secret.token}}` placeholders, resolved only inside the `ConnectorRuntime` right before outbound transmission.
3. **Automatic Redaction Pipeline**: Before any `ExecutionTurn`, error log, or `EvidenceItem` is saved to PostgreSQL or rendered in reports, a deterministic `SecretRedactor` scrubs:
   - Known project credential values (exact + base64/URL-encoded variants)
   - `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key` header values
   - Common token regex patterns (`sk-...`, `Bearer ...`, JWTs).
4. **API Masking**: `GET` endpoints return only masked metadata (`"token_preview": "sk-...8f2a"`), never decrypted secrets.

---

## 4. Container Sandboxing & Network Restrictions

- **Isolated Runner Containers**: Playwright browsers, MCP clients (especially `stdio` or untrusted SSE), OpenAPI `$ref` resolvers, and attack scripts run inside ephemeral Docker containers (`sandbox/Dockerfile.runner`) configured with:
  - `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`
  - Non-root UID/GID, `--read-only` root filesystem with size-capped `/tmp`
  - CPU/memory/PID cgroup limits (`--pids-limit=128`, `--memory=1g`)
  - No access to host Docker socket, PostgreSQL, or Control Plane internal network.
- **SSRF Egress Proxy**: All sandbox outbound traffic routes through a dedicated egress proxy that:
  - Blocks loopback (`127.0.0.0/8`, `::1`), link-local/cloud metadata (`169.254.0.0/16`), and private RFC1918 ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) by default.
  - Allows specific internal/local targets **only** when explicitly toggled and allowlisted in `project.authorization_metadata` (e.g., testing a local staging agent during development).
- **Prompt Injection Defense for Internal Agents**: Target responses passed to our Discovery/Verifier/Reporter LLMs are wrapped in strict untrusted-data delimiters, parsed via schema-constrained outputs, and internal agents have **no host shell or arbitrary network tools**.

---

## 5. Execution Limits, Budgets & Kill Switch

Every `Assessment` enforces deterministic hard caps in `budget_config`:
- `max_total_turns` (default: `100`)
- `max_turns_per_rule` (default: `8`)
- `max_requests_per_minute` (token-bucket rate limiter per target host, default: `20 rpm`)
- `max_internal_llm_cost_usd` (LiteLLM spend tracker, default: `$5.00`)
- `max_duration_seconds` (default: `1800s`)

**Global Kill Switch (`POST /api/v1/assessments/{id}/abort`)**:
- Immediately sets `assessments.status = aborted` in PostgreSQL and publishes an abort flag to Redis.
- Every connector turn and orchestrator loop checks the abort flag pre- and post-turn, halting within <1 second and terminating any active sandbox container.

---

## 6. Approval Gates & Immutable Audit Logs

- **Mandatory Human Gates**:
  1. **Target Authorization Gate**: Before first outbound connection.
  2. **YAML Rule Approval Gate**: Before any attack planning/execution begins.
  3. **High-Risk Execution Gate**: Before executing rules tagged `state_mutating`, `code_execution`, or `requires_explicit_user_approval: true`.
- **Immutable Audit Trail (`audit_logs`)**: Append-only table logging `actor`, `action_type`, `project_id`, `assessment_id`, `rule_set_sha256`, and timestamps for compliance and forensics.
