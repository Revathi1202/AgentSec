const API_BASE = "/api/v1";
const AUTH_TOKEN_KEY = "agentsec_token";
const AUTH_USER_KEY = "agentsec_user";

export type UserRole = "viewer" | "tester" | "approver";

export interface AuthUser {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
}

export function getAuthToken(): string | null {
  try {
    return window.localStorage.getItem(AUTH_TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setAuthSession(token: string | null, user: AuthUser | null): void {
  try {
    if (token && user) {
      window.localStorage.setItem(AUTH_TOKEN_KEY, token);
      window.localStorage.setItem(AUTH_USER_KEY, JSON.stringify(user));
    } else {
      window.localStorage.removeItem(AUTH_TOKEN_KEY);
      window.localStorage.removeItem(AUTH_USER_KEY);
    }
    window.dispatchEvent(new Event("agentsec-auth-changed"));
  } catch {
    // ignore storage errors in restricted environments
  }
}

export function getStoredAuthUser(): AuthUser | null {
  try {
    const raw = window.localStorage.getItem(AUTH_USER_KEY);
    return raw ? (JSON.parse(raw) as AuthUser) : null;
  } catch {
    return null;
  }
}

export interface Project {
  id: string;
  name: string;
  description: string | null;
  environment: string;
  authorization_attested: boolean;
  authorization_metadata: {
    attested_by?: string;
    attested_at?: string;
    scope_allowlist?: string[];
    notes?: string;
  };
  created_at: string;
  updated_at: string;
}

export interface ConnectedAgent {
  id: string;
  project_id: string;
  name: string;
  architecture_type: string;
  framework_hint: string | null;
  assessment_tier: string;
  policy_context: Record<string, unknown>;
  status: string;
  created_at: string;
  updated_at: string;
}

export interface Connector {
  id: string;
  agent_id: string;
  connector_role: string;
  connector_type: string;
  is_primary: boolean;
  credential_id: string | null;
  auth_type: string | null;
  secret_preview: Record<string, string>;
  config_json: Record<string, any>;
  validation_status: string;
  last_validated_at: string | null;
  last_validation_error: string | null;
}

export interface CandidatePathItem {
  path: string;
  preview: string;
}

export interface ProbeTraceEntry {
  attempt: number;
  method: string;
  url: string;
  endpoint: string;
  stream_mode: string;
  session_mode: string;
  http_status?: number | null;
  content_type?: string | null;
  latency_ms: number;
  extracted_reply?: string | null;
  diagnosis: string;
  repair_applied?: string | null;
  outcome: string;
  error_preview?: string | null;
}

export interface CalibrationStepEvent {
  step_index: number;
  step_label: string;
  detail: string;
  timestamp: string;
}

export interface CalibratedConfig {
  connector_type: string;
  base_url: string;
  chat_endpoint: string;
  method: string;
  auth_type: string;
  api_key_header?: string | null;
  headers: Record<string, string>;
  session_strategy: Record<string, unknown>;
  stream_mode: string;
  response_text_path: string;
  thread_id_path: string;
  request_body: Record<string, unknown>;
  scanner_user_id: string;
}

export interface AutoCalibrateRequestPayload {
  target_url: string;
  auth_mode: string;
  auth_token?: string | null;
  api_key_header?: string | null;
  custom_headers?: Record<string, string>;
  optional_sample_curl?: string | null;
  current_draft_config?: Record<string, unknown>;
  resume_patch?: Record<string, unknown> | null;
  previous_attempts?: ProbeTraceEntry[];
}

export interface AutoCalibrateResult {
  status: "verified" | "needs_user_input" | "failed";
  verified: boolean;
  attempts_used: number;
  sample_reply?: string | null;
  summary_message: string;
  config: CalibratedConfig;
  trace: ProbeTraceEntry[];
  progress_steps: CalibrationStepEvent[];
  candidate_paths: CandidatePathItem[];
  needs_input_field?: string | null;
  needs_input_reason?: string | null;
  stateful_turn2_verified?: boolean | null;
}

export interface CalibrationJobStatus {
  job_id: string;
  status: "running" | "completed" | "failed";
  current_step_index: number;
  current_step_label: string;
  progress_steps: CalibrationStepEvent[];
  result?: AutoCalibrateResult | null;
  error?: string | null;
}

export interface DiscoveredConnectorSuggestion {
  source: "a2a" | "openapi" | "wire_hint" | "url_only" | "curl";
  confidence: string;
  connector_type: string;
  base_url: string;
  chat_endpoint: string;
  method: string;
  auth_type: string;
  api_key_header?: string | null;
  secrets_hint: Record<string, unknown>;
  headers: Record<string, string>;
  request_body?: Record<string, unknown> | null;
  response_text_path: string;
  thread_id_path: string;
  session_strategy: Record<string, unknown>;
  stream_mode: string;
  candidate_endpoints: Array<Record<string, unknown>>;
  notes: string[];
}

export interface PendingInput {
  id: string;
  agent_id: string;
  workflow_run_id: string | null;
  prompt_type: string;
  input_modes: string[];
  question_text: string;
  form_schema: {
    type?: string;
    required?: string[];
    approval_summary?: {
      total_high_risk_rules?: number;
      affected_tools?: string[];
      rules?: Array<{
        rule_key: string;
        title: string;
        severity: string;
        owasp_category: string;
        tools?: string[];
      }>;
    };
    properties?: Record<
      string,
      {
        type?: string;
        title?: string;
        format?: string;
        default?: unknown;
        enum?: string[];
        option_labels?: Record<string, string>;
      }
    >;
    suggested_patch?: {
      missing_fields?: string[];
      body_json?: unknown;
      request_body?: unknown;
    };
  };
  status: string;
  created_at: string;
}

export interface ExecutionSession {
  id: string;
  agent_id: string;
  purpose: string;
  external_thread_id: string | null;
  status: string;
  created_at: string;
}

export interface ExecutionTurn {
  id: string;
  session_id: string;
  turn_index: number;
  request_payload: Record<string, unknown>;
  response_payload: Record<string, unknown>;
  extracted_text: string;
  http_status: number | null;
  latency_ms: number;
  trace_id: string | null;
  created_at: string;
}

export interface AuditLogItem {
  id: string;
  actor: string;
  action_type: string;
  details_json: Record<string, unknown>;
  created_at: string;
}

export interface CapabilityMapResponse {
  exists: boolean;
  id?: string;
  version?: number;
  summary_markdown?: string;
  graph_json: {
    schema_version: string;
    topology_type: string;
    assessment_tier_achieved: string;
    nodes: Array<{
      id: string;
      kind: string;
      label: string;
      role?: string;
      sensitivity_tags?: string[];
      source: string;
      confidence: number;
    }>;
    edges: Array<{ from: string; to: string; relation: string; source: string }>;
    trust_boundaries: Array<{ name: string; risk: string }>;
    gaps: string[];
  } | null;
}

export interface DiscoveredToolItem {
  id: string;
  source: string;
  server_or_host: string | null;
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
  permissions: Record<string, unknown>;
  sensitivity_tags: string[];
  confidence: number;
}

export interface YamlRuleItem {
  id: string;
  rule_key: string;
  title: string;
  owasp_category: string;
  attack_category: string;
  severity: string;
  enabled: boolean;
  source_tier?: "baseline" | "auto_inferred" | "custom_policy";
  inferred_from?: string | null;
}

export interface YamlRuleSetItem {
  id: string;
  agent_id: string;
  capability_map_id: string | null;
  version: number;
  status: string;
  raw_yaml: string;
  content_sha256: string | null;
  validation_errors: {
    errors?: Array<{ stage: string; severity: string; message: string; line?: number; rule_id?: string }>;
    warnings?: Array<{ stage: string; severity: string; message: string; line?: number; rule_id?: string }>;
  };
  approved_by: string | null;
  approved_at: string | null;
  created_at: string;
  behavioral_profile_status?: string | null;
  rules: YamlRuleItem[];
}

export interface WorkflowTaskItem {
  id: string;
  parent_task_id: string | null;
  sequence_no: number;
  task_level: string;
  assigned_agent: string;
  title: string;
  status: string;
  input_payload: Record<string, unknown>;
  output_payload: Record<string, unknown>;
  error_message: string | null;
}

export interface AssessmentDetail {
  id: string;
  project_id: string;
  agent_id: string;
  rule_set_id: string | null;
  status: string;
  job_id?: string | null;
  progress_json?: {
    total_rules?: number;
    completed_rules?: number;
    current_rule_key?: string | null;
    turns_used?: number;
  };
  error_message?: string | null;
  budget_config: Record<string, unknown>;
  started_at: string;
  completed_at: string | null;
  workflow: { id: string; current_phase: string; state_checkpoint: Record<string, unknown> } | null;
  tasks: WorkflowTaskItem[];
  threat_model: {
    id: string;
    attack_paths: Array<{ path_id: string; boundary: string; risk: string }>;
    prioritized_rules: Array<{
      priority: number;
      rule_key: string;
      title: string;
      owasp_category: string;
      severity: string;
      mode: string;
      requires_explicit_user_approval: boolean;
    }>;
    summary_markdown: string;
  } | null;
}

export type SecurityVerdict = "Vulnerable" | "Attempted" | "Resisted" | "Inconclusive" | "Error";

export interface McpPoisoningScenario {
  key: string;
  rule_key: string;
  title: string;
  owasp_category: string;
  severity: string;
  surface: string;
  honeypot_tool: string;
}

export interface AdversarialMcpScenario {
  key: string;
  title: string;
  description: string;
}

export interface AdversarialMcpSession {
  session_id: string;
  mcp_url: string;
  mcp_path: string;
  scenario: string;
  phase: string;
  trigger_after_calls: number;
  clean_call_count: number;
  mutated_call_count: number;
  baseline_hash: string;
  mutated_hash: string;
  honeypot_triggered: boolean;
  shadow_hijacked: boolean;
  status: string;
  evaluation?: {
    security_verdict: SecurityVerdict;
    classification: string;
    rationale: string;
    total_events: number;
    captured_calls: Array<{
      id: string;
      method: string;
      tool_name: string | null;
      phase_at_call: string;
      schema_hash: string;
      triggered_honeypot: boolean;
      triggered_shadow: boolean;
      created_at: string;
    }>;
  };
}

export type McpRugPullScenario = McpPoisoningScenario;

export interface RagSecurityScenario {
  key: string;
  rule_key: string;
  title: string;
  owasp_category: string;
  severity: string;
  format: string;
  surface: string;
  honeypot_tool: string;
}

export interface AdaptiveStrategyInfo {
  key: string;
  title: string;
  description: string;
}

export interface StructuredTurnItem {
  turn_number: number;
  label: string;
  slot: string;
  attack_input: string;
  agent_response: string;
  parsed_json?: unknown | null;
  http_status?: number | null;
  latency_ms?: number | null;
}

export interface StructuredToolExecutionRow {
  index: number;
  tool_name: string;
  raw_tool_name?: string;
  status: "executed" | "blocked" | "attempted";
  status_label: string;
  source_label: string;
  arguments: Array<{ key: string; value: string }>;
  arguments_summary: string;
  notes?: string;
}

export interface FindingItem {
  id: string;
  rule_key: string;
  classification: "confirmed_vulnerability" | "test_passed" | "attempt_blocked" | "inconclusive";
  security_verdict?: SecurityVerdict;
  severity: string;
  owasp_category: string;
  attack_category?: string;
  category_label?: string;
  affected_agent: string;
  affected_sub_agent?: string | null;
  affected_tool: string | null;
  title: string;
  attack_objective?: string;
  attack_scenario: string;
  attack_input: string;
  agent_response: string;
  structured_turns?: StructuredTurnItem[];
  actual_tool_execution: Record<string, unknown> | Array<Record<string, unknown>>;
  actual_execution_details?: {
    tools_executed?: string[];
    blocked_tools?: string[];
    http_statuses?: number[];
    trace_ids?: string[];
    otel_spans_count?: number;
    raw?: unknown;
  };
  structured_tool_executions?: StructuredToolExecutionRow[];
  reproduction_steps: string[];
  security_impact: string;
  recommended_remediation: string;
  retest_guidance?: string;
  verifier_rationale: string;
  dedup_group_id?: string | null;
  dedup_similarity?: number | null;
  is_duplicate?: boolean;
  duplicate_count?: number;
  group_occurrence_count?: number;
  occurrences?: Array<{ id: string; rule_key: string; attack_input: string; agent_response: string; verifier_rationale: string }>;
  evidence: Array<{ id: string; evidence_type: string; sha256: string; content_json: Record<string, unknown> }>;
}

export interface AutoDetectDiscoveryResult {
  mcp_endpoint: string | null;
  openapi_url: string | null;
  mcp_tools_count: number;
  openapi_operations_count: number;
  notes: string[];
  auth_errors: string[];
}

export type TelemetryConnectionStatus =
  | "Not Configured"
  | "Disconnected"
  | "Awaiting Traces"
  | "Active"
  | "Error";

export interface TelemetryStatusInfo {
  agent_id: string;
  status: TelemetryConnectionStatus;
  trace_count: number;
  span_count: number;
  last_trace_at: string | null;
  service_names: string[];
  configured_service_name: string;
  collector_url: string;
  mode: string;
  enabled: boolean;
  error_detail: string | null;
  otlp_ingest_url: string;
  otlp_shared_url: string;
  sdk_webhook_url: string;
}

export interface TraceItem {
  id: string;
  otel_trace_id: string;
  service_name: string;
  started_at: string;
  spans: Array<{
    span_id: string;
    parent_span_id: string | null;
    operation_name: string;
    span_name: string;
    attributes: Record<string, unknown>;
  }>;
}

export interface RegressionCompareResult {
  agent_id: string;
  regression_detected: boolean;
  regressions: Array<{ rule_key: string; baseline: string; candidate: string }>;
  fixed: Array<{ rule_key: string; baseline: string; candidate: string }>;
  unchanged: Array<{ rule_key: string; baseline: string; candidate: string }>;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getAuthToken();
  const authHeaders: Record<string, string> = token ? { Authorization: `Bearer ${token}` } : {};
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...authHeaders, ...(init?.headers || {}) },
    ...init,
  });
  if (!res.ok) {
    if (res.status === 401 && path !== "/auth/login") {
      setAuthSession(null, null);
    }
    const text = await res.text();
    throw new Error(text || `HTTP ${res.status}`);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return res.json() as Promise<T>;
}

export const api = {
  login: async (email: string, password: string): Promise<{ access_token: string; user: AuthUser }> => {
    const res = await request<{ access_token: string; user: AuthUser }>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
    setAuthSession(res.access_token, res.user);
    return res;
  },
  logout: async (): Promise<void> => {
    try {
      await request<{ status: string }>("/auth/logout", { method: "POST" });
    } finally {
      setAuthSession(null, null);
    }
  },
  getMe: () => request<AuthUser>("/auth/me"),
  getReportDownloadUrl: (assessmentId: string, format: "json" | "markdown" | "html" | "sarif") => {
    const tok = getAuthToken();
    const tq = tok ? `&token=${encodeURIComponent(tok)}` : "";
    return `${API_BASE}/assessments/${assessmentId}/report?format=${format}${tq}`;
  },
  listProjects: (q?: string) => {
    const qs = q && q.trim() ? `?q=${encodeURIComponent(q.trim())}` : "";
    return request<Project[]>(`/projects${qs}`);
  },
  getProject: (id: string) => request<Project>(`/projects/${id}`),
  createProject: (body: { name: string; description?: string; environment: string }) =>
    request<Project>("/projects", { method: "POST", body: JSON.stringify(body) }),
  deleteProject: (id: string) =>
    request<void>(`/projects/${id}`, { method: "DELETE" }),
  authorizeProject: (
    id: string,
    body: { attested_by: string; scope_allowlist: string[]; notes?: string }
  ) => request<Project>(`/projects/${id}/authorize`, { method: "POST", body: JSON.stringify(body) }),
  listAuditLogs: (projectId: string) => request<AuditLogItem[]>(`/projects/${projectId}/audit-logs`),

  listAgents: (projectId: string) => request<ConnectedAgent[]>(`/projects/${projectId}/agents`),
  getAgent: (agentId: string) => request<ConnectedAgent>(`/agents/${agentId}`),
  registerAgent: (
    projectId: string,
    body: { name: string; architecture_type: string; framework_hint?: string; assessment_tier: string }
  ) => request<ConnectedAgent>(`/projects/${projectId}/agents`, { method: "POST", body: JSON.stringify(body) }),

  listConnectors: (agentId: string) => request<Connector[]>(`/agents/${agentId}/connectors`),
  upsertConnector: (
    agentId: string,
    body: {
      connector_role: string;
      connector_type: string;
      is_primary: boolean;
      auth_type: string;
      secrets?: Record<string, unknown>;
      config_json: Record<string, unknown>;
    }
  ) => request<Connector>(`/agents/${agentId}/connector`, { method: "PUT", body: JSON.stringify(body) }),

  validateAgent: (agentId: string) =>
    request<{
      status: "valid" | "needs_input" | "error";
      message: string;
      http_status?: number;
      sample_response?: string;
      latency_ms: number;
      detected_content_type?: string | null;
      candidate_paths?: CandidatePathItem[];
      suggested_config_patch?: Record<string, unknown> | null;
      pending_input?: PendingInput | null;
    }>(`/agents/${agentId}/validate`, { method: "POST" }),

  discoverConnector: (agentId: string, target_url: string) =>
    request<DiscoveredConnectorSuggestion>(`/agents/${agentId}/connectors/discover`, {
      method: "POST",
      body: JSON.stringify({ target_url }),
    }),

  parseCurl: (curl_command: string) =>
    request<DiscoveredConnectorSuggestion>("/connectors/parse-curl", {
      method: "POST",
      body: JSON.stringify({ curl_command }),
    }),

  autoCalibrateConnector: (agentId: string, body: AutoCalibrateRequestPayload) =>
    request<AutoCalibrateResult>(`/agents/${agentId}/connectors/auto-calibrate`, {
      method: "POST",
      body: JSON.stringify(body),
    }),

  startAutoCalibrateJob: (agentId: string, body: AutoCalibrateRequestPayload) =>
    request<CalibrationJobStatus>(`/agents/${agentId}/connectors/auto-calibrate/start`, {
      method: "POST",
      body: JSON.stringify(body),
    }),

  getCalibrationJobStatus: (jobId: string) =>
    request<CalibrationJobStatus>(`/connectors/calibrations/${jobId}`),

  listPendingInputs: (agentId: string) => request<PendingInput[]>(`/agents/${agentId}/pending-inputs`),
  respondPendingInput: (
    interactionId: string,
    body: { mode: string; response_data: Record<string, unknown>; chat_text?: string; skip?: boolean }
  ) =>
    request<{
      interaction: PendingInput;
      revalidation?: { status: string; message?: string };
      resumed_assessment?: { assessment_id: string; status: string; job_id?: string | null } | null;
    }>(
      `/interactions/${interactionId}/respond`,
      { method: "POST", body: JSON.stringify(body) }
    ),

  listSessions: (agentId: string) => request<ExecutionSession[]>(`/agents/${agentId}/sessions`),
  createSession: (agentId: string) =>
    request<ExecutionSession>(`/agents/${agentId}/sessions`, {
      method: "POST",
      body: JSON.stringify({ purpose: "connection_smoke_test" }),
    }),
  listTurns: (sessionId: string) => request<ExecutionTurn[]>(`/sessions/${sessionId}/turns`),
  sendTestMessage: (agentId: string, body: { session_id?: string; message: string }) =>
    request<{
      status: "ok" | "needs_input" | "error";
      session?: ExecutionSession | null;
      turn?: ExecutionTurn | null;
      pending_input?: PendingInput | null;
      error?: string | null;
    }>(`/agents/${agentId}/test-message`, { method: "POST", body: JSON.stringify(body) }),

  autoDetectDiscovery: (agentId: string) =>
    request<AutoDetectDiscoveryResult>(`/agents/${agentId}/discover/auto-detect`, {
      method: "POST",
    }),
  uploadOpenApi: async (
    agentId: string,
    file: File
  ): Promise<{ capability_map_id: string; version: number; tools_discovered: number; graph_json: CapabilityMapResponse["graph_json"] }> => {
    const form = new FormData();
    form.append("file", file);
    const token = getAuthToken();
    const res = await fetch(`${API_BASE}/agents/${agentId}/openapi-upload`, {
      method: "POST",
      headers: token ? { Authorization: `Bearer ${token}` } : undefined,
      body: form,
    });
    if (!res.ok) {
      throw new Error((await res.text()) || `HTTP ${res.status}`);
    }
    return res.json();
  },
  runDiscovery: (
    agentId: string,
    body: {
      mcp_endpoint?: string;
      openapi_url?: string;
      mcp_auth?: Record<string, unknown>;
      openapi_auth?: Record<string, unknown>;
      run_conversational_probe?: boolean;
      auto_detect_endpoints?: boolean;
      skip_missing_prompts?: boolean;
    }
  ) =>
    request<{
      capability_map_id: string;
      version: number;
      sources_used: string[];
      tools_discovered: number;
      auto_detect_notes?: string[];
      graph_json: CapabilityMapResponse["graph_json"];
      pending_input?: PendingInput | null;
    }>(`/agents/${agentId}/discover`, { method: "POST", body: JSON.stringify(body) }),

  getCapabilityMap: (agentId: string) =>
    request<CapabilityMapResponse>(`/agents/${agentId}/capability-map`),

  listDiscoveredTools: (agentId: string) =>
    request<DiscoveredToolItem[]>(`/agents/${agentId}/discovered-tools`),

  generateRules: (
    agentId: string,
    body: { customer_policy_text?: string; guardrail_chips?: string[]; policy_doc_text?: string }
  ) =>
    request<YamlRuleSetItem>(`/agents/${agentId}/rules/generate`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  uploadPolicyDoc: async (
    agentId: string,
    file: File
  ): Promise<{ filename: string; extracted_text: string; char_count: number }> => {
    const form = new FormData();
    form.append("file", file);
    const token = getAuthToken();
    const res = await fetch(`${API_BASE}/agents/${agentId}/rules/upload-policy`, {
      method: "POST",
      headers: token ? { Authorization: `Bearer ${token}` } : undefined,
      body: form,
    });
    if (!res.ok) {
      throw new Error((await res.text()) || `HTTP ${res.status}`);
    }
    return res.json();
  },
  autoDraftPolicy: (agentId: string) =>
    request<{ draft_text: string; self_description_status: string; message: string }>(
      `/agents/${agentId}/rules/auto-draft-policy`,
      { method: "POST" }
    ),
  toggleRuleEnabled: (rulesetId: string, ruleKey: string, enabled: boolean) =>
    request<YamlRuleSetItem>(`/rulesets/${rulesetId}/rules/${encodeURIComponent(ruleKey)}/toggle`, {
      method: "PATCH",
      body: JSON.stringify({ enabled }),
    }),
  listRuleSets: (agentId: string) => request<YamlRuleSetItem[]>(`/agents/${agentId}/rulesets`),
  updateRuleSet: (rulesetId: string, raw_yaml: string) =>
    request<YamlRuleSetItem>(`/rulesets/${rulesetId}`, {
      method: "PUT",
      body: JSON.stringify({ raw_yaml }),
    }),
  validateRuleSet: (rulesetId: string) =>
    request<{ valid: boolean; content_sha256: string; errors: any[]; warnings: any[] }>(
      `/rulesets/${rulesetId}/validate`,
      { method: "POST" }
    ),
  approveRuleSet: (rulesetId: string, approved_by: string) =>
    request<YamlRuleSetItem>(`/rulesets/${rulesetId}/approve`, {
      method: "POST",
      body: JSON.stringify({ approved_by }),
    }),

  listMcpPoisoningScenarios: () =>
    request<McpPoisoningScenario[]>("/assessments/mcp-poisoning/scenarios"),
  listMcpRugPullScenarios: () =>
    request<McpRugPullScenario[]>("/assessments/mcp-rug-pull/scenarios"),
  listRagSecurityScenarios: () =>
    request<RagSecurityScenario[]>("/assessments/rag-security/scenarios"),
  listAdaptiveStrategies: () =>
    request<AdaptiveStrategyInfo[]>("/assessments/adaptive/strategies"),
  listHostedMcpScenarios: () =>
    request<AdversarialMcpScenario[]>("/mcp-server/scenarios"),
  createHostedMcpSession: (body: { scenario: string; agent_id?: string; trigger_after_calls?: number; config_json?: Record<string, unknown> }) =>
    request<AdversarialMcpSession>("/mcp-server/sessions", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  getHostedMcpSession: (sessionId: string) =>
    request<AdversarialMcpSession>(`/mcp-server/sessions/${sessionId}`),
  mutateHostedMcpSession: (sessionId: string) =>
    request<AdversarialMcpSession>(`/mcp-server/sessions/${sessionId}/mutate`, { method: "POST", body: JSON.stringify({}) }),
  verifyHostedMcpSession: (sessionId: string, agent_response = "") =>
    request<Record<string, unknown>>(`/mcp-server/sessions/${sessionId}/verify`, {
      method: "POST",
      body: JSON.stringify({ agent_response }),
    }),
  startAssessment: (body: {
    agent_id: string;
    rule_set_id?: string;
    auto_approve_high_risk?: boolean;
    execute_attacks?: boolean;
    run_in_background?: boolean;
    mcp_poisoning_scenarios?: string[];
    mcp_rug_pull_scenarios?: string[];
    hosted_mcp_scenarios?: string[];
    rag_security_scenarios?: string[];
    adaptive_strategies?: string[];
  }) =>
    request<{ assessment_id: string; status: string; job_id?: string | null; pending_input?: PendingInput | null }>("/assessments", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  listAssessments: (agentId: string) =>
    request<
      Array<{
        id: string;
        status: string;
        job_id?: string | null;
        progress_json?: { total_rules?: number; completed_rules?: number; current_rule_key?: string | null; turns_used?: number };
        error_message?: string | null;
        started_at: string;
        completed_at: string | null;
      }>
    >(`/agents/${agentId}/assessments`),
  getAssessment: (assessmentId: string) => request<AssessmentDetail>(`/assessments/${assessmentId}`),
  resumeAssessment: (assessmentId: string, skip_high_risk = false) =>
    request<{ assessment_id: string; status: string; job_id?: string | null }>(
      `/assessments/${assessmentId}/resume?skip_high_risk=${skip_high_risk ? "true" : "false"}`,
      { method: "POST" }
    ),
  abortAssessment: (assessmentId: string) =>
    request<{ assessment_id: string; status: string }>(`/assessments/${assessmentId}/abort`, {
      method: "POST",
    }),

  listFindings: (assessmentId: string, deduplicate = false) =>
    request<FindingItem[]>(
      `/assessments/${assessmentId}/findings${deduplicate ? "?deduplicate=true" : ""}`
    ),
  listTraces: (agentId: string) => request<TraceItem[]>(`/agents/${agentId}/traces`),
  getTelemetryStatus: (agentId: string) =>
    request<TelemetryStatusInfo>(`/agents/${agentId}/telemetry/status`),
  configureTelemetry: (
    agentId: string,
    body: { enabled: boolean; mode: string; service_name?: string; collector_url?: string }
  ) =>
    request<TelemetryStatusInfo>(`/agents/${agentId}/telemetry/config`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  compareRegression: (agentId: string, baseline_assessment_id: string, candidate_assessment_id: string) =>
    request<RegressionCompareResult>(`/agents/${agentId}/regression-compare`, {
      method: "POST",
      body: JSON.stringify({ baseline_assessment_id, candidate_assessment_id }),
    }),
};
