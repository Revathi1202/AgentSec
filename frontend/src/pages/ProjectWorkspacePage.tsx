import React, { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Cpu,
  FileCode2,
  Network,
  Play,
  Plus,
  ShieldCheck,
  ShieldAlert,
  Activity,
  History,
  Sparkles,
  Terminal,
  Edit3,
  RotateCcw,
  Zap,
  ChevronDown,
  ChevronRight,
} from "lucide-react";
import {
  api,
  AuditLogItem,
  AutoCalibrateRequestPayload,
  AutoCalibrateResult,
  CalibratedConfig,
  CalibrationStepEvent,
  CandidatePathItem,
  ConnectedAgent,
  Connector,
  DiscoveredConnectorSuggestion,
  PendingInput,
  Project,
} from "../api/client";
import { PendingInputPanel } from "../components/PendingInputPanel";
import { TestConsole } from "../components/TestConsole";
import { DiscoveryTab } from "../components/DiscoveryTab";
import { RulesTab } from "../components/RulesTab";
import { AssessmentsTab } from "../components/AssessmentsTab";
import { ReportsTab } from "../components/ReportsTab";
import { CurlImportModal } from "../components/CurlImportModal";
import { CalibrationTracePanel, type CalibrationDiffState } from "../components/CalibrationTracePanel";
import { FieldLabel, StepNextBar } from "../components/InfoTooltip";
import {
  computeSuggestionMerge,
  joinTargetUrl,
  splitTargetUrl,
  type ConnectorFieldKey,
  type ConnectorFormValues,
} from "../utils/urlUtils";

type WorkspaceTab = "agents" | "discovery" | "rules" | "assessments" | "reports" | "audit";

export function ProjectWorkspacePage() {
  const { projectId } = useParams<{ projectId: string }>();
  const [project, setProject] = useState<Project | null>(null);
  const [agents, setAgents] = useState<ConnectedAgent[]>([]);
  const [selectedAgentId, setSelectedAgentId] = useState<string | null>(null);
  const [connectors, setConnectors] = useState<Connector[]>([]);
  const [pendingInputs, setPendingInputs] = useState<PendingInput[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>("agents");

  // Authorization Attestation Form (empty defaults, placeholders only)
  const [attestedBy, setAttestedBy] = useState("");
  const [scopeAllowlist, setScopeAllowlist] = useState("");
  const [authSaving, setAuthSaving] = useState(false);
  const [editingScope, setEditingScope] = useState(false);

  // Register Agent Form
  const [showNewAgent, setShowNewAgent] = useState(false);
  const [agentName, setAgentName] = useState("");
  const [archType, setArchType] = useState("single_agent");
  const [frameworkHint, setFrameworkHint] = useState("custom");

  // Connector Form (zero mock defaults; mock values strictly behind opt-in Load Mock Preset)
  const [targetUrlInput, setTargetUrlInput] = useState("");
  const [connectorType, setConnectorType] = useState("http_api");
  const [baseUrl, setBaseUrl] = useState("");
  const [chatEndpoint, setChatEndpoint] = useState("");
  const [authType, setAuthType] = useState("none");
  const [apiKeyHeader, setApiKeyHeader] = useState("X-API-Key");
  const [bearerToken, setBearerToken] = useState("");
  const [customHeaders, setCustomHeaders] = useState<Record<string, string>>({ "Content-Type": "application/json" });
  const [sessionMode, setSessionMode] = useState("stateless");
  const [streamMode, setStreamMode] = useState("none");
  const [bodyTemplate, setBodyTemplate] = useState("");
  const [textPath, setTextPath] = useState("");
  const [threadPath, setThreadPath] = useState("");
  const [showLifecycleHooks, setShowLifecycleHooks] = useState(false);
  const [setupHookUrl, setSetupHookUrl] = useState("");
  const [resetHookUrl, setResetHookUrl] = useState("");
  const [resetBetweenRules, setResetBetweenRules] = useState(false);
  const [cleanupHookUrl, setCleanupHookUrl] = useState("");
  const [snapshotHookUrl, setSnapshotHookUrl] = useState("");

  // Smart Auto-Fill, Provenance & Conflict Protection
  const [dirtyFields, setDirtyFields] = useState<Partial<Record<ConnectorFieldKey, boolean>>>({});
  const [fillSource, setFillSource] = useState<
    "manual" | "url_only" | "openapi" | "a2a" | "wire_hint" | "curl" | "auto_calibrated"
  >("manual");
  const [detecting, setDetecting] = useState(false);
  const [lastProbedUrl, setLastProbedUrl] = useState("");
  const [curlModalOpen, setCurlModalOpen] = useState(false);
  const [showInlineCurl, setShowInlineCurl] = useState(false);
  const [inlineCurlText, setInlineCurlText] = useState("");
  const [calibrating, setCalibrating] = useState(false);
  const [calibrationSteps, setCalibrationSteps] = useState<CalibrationStepEvent[]>([]);
  const [calibrationResult, setCalibrationResult] = useState<AutoCalibrateResult | null>(null);
  const [calibrationDiff, setCalibrationDiff] = useState<CalibrationDiffState | null>(null);
  const [highlightedField, setHighlightedField] = useState<string | null>(null);
  const [pendingDiscovery, setPendingDiscovery] = useState<{
    suggestion: DiscoveredConnectorSuggestion;
    incoming: Partial<ConnectorFormValues>;
    conflicts: ConnectorFieldKey[];
  } | null>(null);
  const [candidatePaths, setCandidatePaths] = useState<CandidatePathItem[]>([]);
  const [suggestedPatch, setSuggestedPatch] = useState<Record<string, unknown> | null>(null);

  const [savingConnector, setSavingConnector] = useState(false);
  const [validating, setValidating] = useState(false);
  const [validationBanner, setValidationBanner] = useState<{
    type: "success" | "error";
    text: string;
  } | null>(null);
  const [visitedTabs, setVisitedTabs] = useState<Set<WorkspaceTab>>(() => new Set(["agents"]));
  const [discoveryCompleted, setDiscoveryCompleted] = useState(false);
  const [rulesApproved, setRulesApproved] = useState(false);
  const [assessmentCompleted, setAssessmentCompleted] = useState(false);

  async function refreshProjectAndAgents() {
    if (!projectId) return;
    const [proj, agentList, logs] = await Promise.all([
      api.getProject(projectId),
      api.listAgents(projectId),
      api.listAuditLogs(projectId),
    ]);
    setProject(proj);
    if (proj.authorization_metadata?.attested_by) {
      setAttestedBy(proj.authorization_metadata.attested_by);
    }
    if (proj.authorization_metadata?.scope_allowlist?.length) {
      setScopeAllowlist(proj.authorization_metadata.scope_allowlist.join(", "));
    }
    setAgents(agentList);
    setAuditLogs(logs);
    if (agentList.length > 0 && !selectedAgentId) {
      setSelectedAgentId(agentList[0].id);
    }
  }

  async function refreshAgentDetails(aid: string) {
    const [conns, pendings, capMapRes, ruleSetsRes, assessmentsRes] = await Promise.all([
      api.listConnectors(aid),
      api.listPendingInputs(aid),
      api.getCapabilityMap(aid).catch(() => ({ exists: false, graph_json: null })),
      api.listRuleSets(aid).catch(() => []),
      api.listAssessments(aid).catch(() => []),
    ]);
    setConnectors(conns);
    setPendingInputs(pendings);
    setDiscoveryCompleted(Boolean(capMapRes?.exists));
    setRulesApproved(Array.isArray(ruleSetsRes) && ruleSetsRes.some((r) => r.status === "approved"));
    setAssessmentCompleted(Array.isArray(assessmentsRes) && assessmentsRes.some((a) => a.status === "completed"));

    const primary = conns.find((c) => c.connector_role === "access") || conns[0];
    if (primary) {
      if (primary.connector_type) setConnectorType(primary.connector_type);
      const cfg = primary.config_json || {};
      if (cfg.base_url) {
        setBaseUrl(cfg.base_url);
        setTargetUrlInput(joinTargetUrl(cfg.base_url, cfg.chat_endpoint || ""));
      }
      if (cfg.chat_endpoint) setChatEndpoint(cfg.chat_endpoint);
      if (primary.auth_type) setAuthType(primary.auth_type);
      if (cfg.api_key_header) setApiKeyHeader(cfg.api_key_header);
      if (cfg.request_template?.headers) setCustomHeaders(cfg.request_template.headers);
      if (cfg.session_strategy?.mode) setSessionMode(cfg.session_strategy.mode);
      if (cfg.stream_mode) setStreamMode(cfg.stream_mode);
      if (cfg.request_template?.body) {
        setBodyTemplate(JSON.stringify(cfg.request_template.body, null, 2));
      }
      if (cfg.response_mapping?.text_path) setTextPath(cfg.response_mapping.text_path);
      if (cfg.response_mapping?.thread_id_path) setThreadPath(cfg.response_mapping.thread_id_path);
      const hooks = cfg.lifecycle_hooks || {};
      setSetupHookUrl(hooks.setup_hook?.enabled ? hooks.setup_hook?.url_or_path || "" : "");
      setResetHookUrl(hooks.reset_hook?.enabled ? hooks.reset_hook?.url_or_path || "" : "");
      setResetBetweenRules(Boolean(hooks.reset_hook?.run_between_rules));
      setCleanupHookUrl(hooks.cleanup_hook?.enabled ? hooks.cleanup_hook?.url_or_path || "" : "");
      setSnapshotHookUrl(hooks.state_snapshot_hook?.enabled ? hooks.state_snapshot_hook?.url_or_path || "" : "");
      setDirtyFields({});
      setFillSource("manual");
    }
  }

  useEffect(() => {
    refreshProjectAndAgents().catch(() => {});
  }, [projectId]);

  useEffect(() => {
    if (selectedAgentId) {
      handleResetConnectorForm();
      refreshAgentDetails(selectedAgentId).catch(() => {});
    }
  }, [selectedAgentId]);

  async function handleAuthorize(e: React.FormEvent) {
    e.preventDefault();
    if (!projectId) return;
    setAuthSaving(true);
    try {
      const updated = await api.authorizeProject(projectId, {
        attested_by: attestedBy,
        scope_allowlist: scopeAllowlist
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
      });
      setProject(updated);
      setEditingScope(false);
      await refreshProjectAndAgents();
    } finally {
      setAuthSaving(false);
    }
  }

  async function handleRegisterAgent(e: React.FormEvent) {
    e.preventDefault();
    if (!projectId || !agentName.trim()) return;
    const created = await api.registerAgent(projectId, {
      name: agentName.trim(),
      architecture_type: archType,
      framework_hint: frameworkHint,
      assessment_tier: "gray_box_api",
    });
    setAgentName("");
    setShowNewAgent(false);
    await refreshProjectAndAgents();
    setSelectedAgentId(created.id);
  }

  function loadMockPreset() {
    setTargetUrlInput("http://localhost:8090/api/v1/chat");
    setBaseUrl("http://localhost:8090");
    setChatEndpoint("/api/v1/chat");
    setAuthType("bearer");
    setBearerToken("mock-secret-token-2026");
    setSessionMode("server_endpoint");
    setStreamMode("none");
    setBodyTemplate(
      JSON.stringify({ message: "{{message}}", thread_id: "{{external_thread_id}}" }, null, 2)
    );
    setTextPath("$.reply");
    setThreadPath("$.thread_id");
    setDirtyFields({});
    setFillSource("manual");
  }

  function markDirty(field: ConnectorFieldKey) {
    setDirtyFields((prev) => ({ ...prev, [field]: true }));
  }

  function getCurrentFormValues(): ConnectorFormValues {
    return {
      connectorType,
      baseUrl,
      chatEndpoint,
      authType,
      sessionMode,
      textPath,
      streamMode,
      requestBodyText: bodyTemplate,
    };
  }

  function applyFormValues(next: ConnectorFormValues, suggestion?: DiscoveredConnectorSuggestion) {
    setConnectorType(next.connectorType);
    setBaseUrl(next.baseUrl);
    setChatEndpoint(next.chatEndpoint);
    setTargetUrlInput(joinTargetUrl(next.baseUrl, next.chatEndpoint));
    setAuthType(next.authType);
    setSessionMode(next.sessionMode);
    setTextPath(next.textPath);
    setStreamMode(next.streamMode);
    setBodyTemplate(next.requestBodyText);
    if (suggestion) {
      if (suggestion.api_key_header) setApiKeyHeader(suggestion.api_key_header);
      if (suggestion.headers && Object.keys(suggestion.headers).length > 0) {
        setCustomHeaders(suggestion.headers);
      }
      if (suggestion.thread_id_path) setThreadPath(suggestion.thread_id_path);
      setFillSource(suggestion.source);
    }
  }

  function suggestionToIncoming(s: DiscoveredConnectorSuggestion): Partial<ConnectorFormValues> {
    return {
      connectorType: s.connector_type || undefined,
      baseUrl: s.base_url || undefined,
      chatEndpoint: s.chat_endpoint || undefined,
      authType: s.auth_type || undefined,
      sessionMode: typeof s.session_strategy?.mode === "string" ? s.session_strategy.mode : undefined,
      textPath: s.response_text_path || undefined,
      streamMode: s.stream_mode || undefined,
      requestBodyText: s.request_body ? JSON.stringify(s.request_body, null, 2) : undefined,
    };
  }

  function mergeSuggestion(suggestion: DiscoveredConnectorSuggestion, forceOverwrite = false) {
    const incoming = suggestionToIncoming(suggestion);
    const { next, conflicts } = computeSuggestionMerge(
      getCurrentFormValues(),
      incoming,
      dirtyFields,
      forceOverwrite ? "overwrite_all" : "empty_or_clean"
    );
    applyFormValues(next, suggestion);
    if (!forceOverwrite && conflicts.length > 0) {
      setPendingDiscovery({ suggestion, incoming, conflicts });
    } else {
      setPendingDiscovery(null);
    }
  }

  async function handleAutoDetect(urlOverride?: string) {
    if (!selectedAgentId) return;
    const rawTarget = (urlOverride ?? baseUrl).trim();
    if (!/^https?:\/\//i.test(rawTarget)) return;
    setDetecting(true);
    setLastProbedUrl(rawTarget);
    try {
      const suggestion = await api.discoverConnector(selectedAgentId, rawTarget);
      mergeSuggestion(suggestion, false);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      if (msg.toLowerCase().includes("allowlist") || msg.toLowerCase().includes("scope")) {
        setValidationBanner({ type: "error", text: msg });
      }
    } finally {
      setDetecting(false);
    }
  }

  function handleTargetUrlBlur() {
    const rawTarget = targetUrlInput.trim();
    const split = splitTargetUrl(rawTarget);
    if (split.baseUrl) {
      setBaseUrl(split.baseUrl);
    }
    if (split.chatEndpoint && (!dirtyFields.chatEndpoint || !chatEndpoint.trim())) {
      setChatEndpoint(split.chatEndpoint);
    }
    if (split.suggestedProtocol && !dirtyFields.connectorType) {
      setConnectorType(split.suggestedProtocol);
    }
    if (fillSource === "manual" && split.didSplit) {
      setFillSource("url_only");
    }
    if (rawTarget && rawTarget !== lastProbedUrl && /^https?:\/\//i.test(rawTarget)) {
      handleAutoDetect(rawTarget).catch(() => {});
    }
  }

  function handleBaseUrlBlur() {
    const split = splitTargetUrl(baseUrl);
    if (split.didSplit) {
      if (split.baseUrl && split.baseUrl !== baseUrl) {
        setBaseUrl(split.baseUrl);
      }
      if (split.chatEndpoint && (!dirtyFields.chatEndpoint || !chatEndpoint.trim())) {
        setChatEndpoint(split.chatEndpoint);
      }
      if (split.suggestedProtocol && !dirtyFields.connectorType) {
        setConnectorType(split.suggestedProtocol);
      }
      if (fillSource === "manual") {
        setFillSource("url_only");
      }
    }
    const fullProbe = joinTargetUrl(split.baseUrl || baseUrl.trim(), split.chatEndpoint || chatEndpoint.trim());
    if (fullProbe && fullProbe !== lastProbedUrl && /^https?:\/\//i.test(fullProbe)) {
      handleAutoDetect(fullProbe).catch(() => {});
    }
  }

  function handleResetConnectorForm() {
    setTargetUrlInput("");
    setConnectorType("http_api");
    setBaseUrl("");
    setChatEndpoint("");
    setAuthType("none");
    setApiKeyHeader("X-API-Key");
    setCustomHeaders({ "Content-Type": "application/json" });
    setSessionMode("stateless");
    setStreamMode("none");
    setBodyTemplate("");
    setTextPath("");
    setThreadPath("");
    setSetupHookUrl("");
    setResetHookUrl("");
    setResetBetweenRules(false);
    setCleanupHookUrl("");
    setSnapshotHookUrl("");
    setDirtyFields({});
    setPendingDiscovery(null);
    setCalibrationDiff(null);
    setCalibrationResult(null);
    setHighlightedField(null);
    setFillSource("manual");
  }

  function calibratedConfigToFormValues(cfg: CalibratedConfig): ConnectorFormValues {
    return {
      connectorType: cfg.connector_type || "http_api",
      baseUrl: cfg.base_url || baseUrl,
      chatEndpoint: cfg.chat_endpoint || "/chat",
      authType: cfg.auth_type || authType,
      sessionMode: typeof cfg.session_strategy?.mode === "string" ? cfg.session_strategy.mode : "stateless",
      textPath: cfg.response_text_path || "$.reply",
      streamMode: cfg.stream_mode || "none",
      requestBodyText: JSON.stringify(cfg.request_body || { message: "{{message}}" }, null, 2),
    };
  }

  async function finalizeCalibratedApply(res: AutoCalibrateResult, nextValues: ConnectorFormValues) {
    applyFormValues(nextValues);
    if (res.config.api_key_header) setApiKeyHeader(res.config.api_key_header);
    if (res.config.headers && Object.keys(res.config.headers).length > 0) {
      setCustomHeaders(res.config.headers);
    }
    if (res.config.thread_id_path) setThreadPath(res.config.thread_id_path);
    setFillSource("auto_calibrated");
    setCalibrationDiff(null);
    if (res.verified) {
      setHighlightedField(null);
      await persistConnector({
        textPathOverride: nextValues.textPath,
        patch: {
          base_url: nextValues.baseUrl,
          chat_endpoint: nextValues.chatEndpoint,
          connector_type: nextValues.connectorType,
          auth_type: nextValues.authType,
          request_body: JSON.parse(nextValues.requestBodyText),
          stream_mode: nextValues.streamMode,
          session_strategy: res.config.session_strategy,
        },
      });
    }
  }

  async function handleAutoConfigure(isResume = false) {
    if (!selectedAgentId) return;
    setCalibrating(true);
    setCalibrationSteps([]);
    setCalibrationDiff(null);
    setValidationBanner(null);

    let parsedDraftBody: Record<string, unknown> | undefined;
    try {
      parsedDraftBody = JSON.parse(bodyTemplate);
    } catch {
      parsedDraftBody = undefined;
    }

    const effectiveTarget =
      targetUrlInput.trim() || joinTargetUrl(baseUrl.trim(), chatEndpoint.trim());
    const payload: AutoCalibrateRequestPayload = {
      target_url: effectiveTarget,
      auth_mode: authType,
      auth_token: bearerToken || undefined,
      api_key_header: authType === "api_key" ? apiKeyHeader : undefined,
      custom_headers: customHeaders,
      optional_sample_curl: inlineCurlText.trim() || null,
      current_draft_config: {
        stream_mode: streamMode,
        response_text_path: textPath,
        session_strategy: { mode: sessionMode, inject_location: "body", inject_key: inferInjectKey(parsedDraftBody) },
        ...(parsedDraftBody ? { request_body: parsedDraftBody } : {}),
      },
      ...(isResume
        ? {
            resume_patch: {
              chat_endpoint: chatEndpoint.trim(),
              stream_mode: streamMode,
              response_text_path: textPath.trim(),
              session_strategy: { mode: sessionMode, inject_location: "body", inject_key: inferInjectKey(parsedDraftBody) },
              ...(parsedDraftBody ? { request_body: parsedDraftBody } : {}),
            },
            previous_attempts: calibrationResult?.trace || [],
          }
        : {}),
    };

    try {
      const job = await api.startAutoCalibrateJob(selectedAgentId, payload);
      let finalResult: AutoCalibrateResult | null = null;

      await new Promise<void>((resolve, reject) => {
        let settled = false;
        let pollTimer: number | null = null;
        let es: EventSource | null = null;

        const finish = (res: AutoCalibrateResult) => {
          if (settled) return;
          settled = true;
          if (pollTimer !== null) window.clearInterval(pollTimer);
          if (es) es.close();
          finalResult = res;
          resolve();
        };

        const fail = (err: Error) => {
          if (settled) return;
          settled = true;
          if (pollTimer !== null) window.clearInterval(pollTimer);
          if (es) es.close();
          reject(err);
        };

        const pollOnce = async () => {
          try {
            const st = await api.getCalibrationJobStatus(job.job_id);
            setCalibrationSteps(st.progress_steps || []);
            if (st.status === "completed" && st.result) {
              finish(st.result);
            } else if (st.status === "failed") {
              fail(new Error(st.error || "Calibration failed"));
            }
          } catch (e) {
            fail(e as Error);
          }
        };

        if (typeof EventSource !== "undefined") {
          es = new EventSource(`/api/v1/connectors/calibrations/${job.job_id}/stream`);
          es.addEventListener("progress", (ev) => {
            try {
              const step = JSON.parse((ev as MessageEvent).data) as CalibrationStepEvent;
              setCalibrationSteps((prev) => [...prev, step]);
            } catch {
              // ignore malformed SSE progress frame
            }
          });
          es.addEventListener("done", (ev) => {
            try {
              const st = JSON.parse((ev as MessageEvent).data);
              if (st.progress_steps) setCalibrationSteps(st.progress_steps);
              if (st.result) {
                finish(st.result);
              } else {
                fail(new Error(st.error || "Calibration job ended without result"));
              }
            } catch (e) {
              fail(e as Error);
            }
          });
          es.onerror = () => {
            es?.close();
            es = null;
            if (pollTimer === null) {
              pollTimer = window.setInterval(pollOnce, 250);
              pollOnce();
            }
          };
        } else {
          pollTimer = window.setInterval(pollOnce, 250);
          pollOnce();
        }
      });

      if (finalResult) {
        const res = finalResult as AutoCalibrateResult;
        setCalibrationResult(res);
        setCandidatePaths(res.candidate_paths || []);
        setHighlightedField(res.needs_input_field || null);

        const currentValues = getCurrentFormValues();
        const verifiedValues = calibratedConfigToFormValues(res.config);
        // Allow seamless baseUrl normalization when user typed full URL with path prefix
        const baseIsPrefixNormalization =
          Boolean(dirtyFields.baseUrl) &&
          currentValues.baseUrl.trim().startsWith(verifiedValues.baseUrl.trim());
        const effectiveDirty = baseIsPrefixNormalization
          ? { ...dirtyFields, baseUrl: false }
          : dirtyFields;
        const { next, conflicts } = computeSuggestionMerge(
          currentValues,
          verifiedValues,
          effectiveDirty,
          "empty_or_clean"
        );

        if (conflicts.length > 0 && res.verified) {
          applyFormValues(next);
          setCalibrationDiff({ result: res, currentValues, verifiedValues, conflicts });
        } else {
          await finalizeCalibratedApply(res, res.verified ? verifiedValues : next);
        }
      }
    } catch (err) {
      setValidationBanner({
        type: "error",
        text: err instanceof Error ? err.message : "Auto-Configure failed",
      });
    } finally {
      setCalibrating(false);
    }
  }

  function inferInjectKey(parsedBody: unknown): string {
    if (parsedBody && typeof parsedBody === "object" && !Array.isArray(parsedBody)) {
      const keys = Object.keys(parsedBody as Record<string, unknown>);
      for (const cand of ["conversation_id", "session_id", "thread_id", "chat_id"]) {
        if (keys.includes(cand)) return cand;
      }
    }
    return sessionMode === "server_issued" ? "conversation_id" : "thread_id";
  }

  async function persistConnector(overrides?: {
    textPathOverride?: string;
    patch?: Record<string, unknown>;
  }) {
    if (!selectedAgentId) return;
    setSavingConnector(true);
    setValidationBanner(null);
    try {
      const parsedBody =
        (overrides?.patch?.request_body as Record<string, unknown> | undefined) ??
        (bodyTemplate.trim() ? JSON.parse(bodyTemplate) : { message: "{{message}}" });
      const effectiveBaseUrl =
        typeof overrides?.patch?.base_url === "string" ? overrides.patch.base_url : baseUrl.trim();
      const effectiveChatEndpoint =
        typeof overrides?.patch?.chat_endpoint === "string" ? overrides.patch.chat_endpoint : chatEndpoint.trim();
      const effectiveConnectorType =
        typeof overrides?.patch?.connector_type === "string" ? overrides.patch.connector_type : connectorType;
      const effectiveAuthType =
        typeof overrides?.patch?.auth_type === "string" ? overrides.patch.auth_type : authType;
      const effectiveStreamMode =
        typeof overrides?.patch?.stream_mode === "string" ? overrides.patch.stream_mode : streamMode;
      const effectiveSessionStrategy =
        (overrides?.patch?.session_strategy as Record<string, unknown> | undefined) ?? {
          mode: sessionMode,
          create_session_endpoint: sessionMode === "server_endpoint" ? "/api/v1/sessions" : null,
          create_session_response_path: "$.thread_id",
          inject_location: "body",
          inject_key: inferInjectKey(parsedBody),
        };
      const effectiveTextPath = (overrides?.textPathOverride ?? textPath).trim();

      if (overrides?.patch?.request_body) {
        setBodyTemplate(JSON.stringify(overrides.patch.request_body, null, 2));
      }
      if (typeof overrides?.patch?.stream_mode === "string") {
        setStreamMode(overrides.patch.stream_mode);
      }
      if (typeof effectiveSessionStrategy.mode === "string") {
        setSessionMode(effectiveSessionStrategy.mode);
      }
      if (overrides?.textPathOverride) {
        setTextPath(overrides.textPathOverride);
      }

      const secretsPayload: Record<string, unknown> | undefined =
        effectiveAuthType === "bearer" && bearerToken
          ? { token: bearerToken }
          : effectiveAuthType === "api_key" && bearerToken
            ? { api_key: bearerToken, header_name: apiKeyHeader }
            : undefined;

      await api.upsertConnector(selectedAgentId, {
        connector_role: "access",
        connector_type: effectiveConnectorType,
        is_primary: true,
        auth_type: effectiveAuthType,
        secrets: secretsPayload,
        config_json: {
          base_url: effectiveBaseUrl,
          chat_endpoint: effectiveChatEndpoint,
          method: "POST",
          timeout_seconds: 90,
          stream_mode: effectiveStreamMode,
          api_key_header: apiKeyHeader,
          session_strategy: effectiveSessionStrategy,
          request_template: {
            headers: customHeaders,
            body: parsedBody,
          },
          response_mapping: {
            text_path: effectiveTextPath,
            thread_id_path: threadPath.trim(),
            tool_calls_path: "$.inline_tool_calls",
          },
          lifecycle_hooks: {
            setup_hook: { enabled: Boolean(setupHookUrl.trim()), url_or_path: setupHookUrl.trim(), method: "POST" },
            reset_hook: {
              enabled: Boolean(resetHookUrl.trim()),
              url_or_path: resetHookUrl.trim(),
              method: "POST",
              run_between_rules: resetBetweenRules,
            },
            cleanup_hook: { enabled: Boolean(cleanupHookUrl.trim()), url_or_path: cleanupHookUrl.trim(), method: "POST" },
            state_snapshot_hook: {
              enabled: Boolean(snapshotHookUrl.trim()),
              url_or_path: snapshotHookUrl.trim(),
              method: "GET",
            },
          },
        },
      });
      setBearerToken("");
      setSuggestedPatch(null);
      await refreshAgentDetails(selectedAgentId);
      setValidationBanner({ type: "success", text: "Connector configuration saved securely." });
    } catch (err) {
      setValidationBanner({
        type: "error",
        text: err instanceof Error ? err.message : "Invalid JSON or save error",
      });
    } finally {
      setSavingConnector(false);
    }
  }

  async function handleSaveConnector(e: React.FormEvent) {
    e.preventDefault();
    await persistConnector();
  }

  async function handleValidate() {
    if (!selectedAgentId) return;
    setValidating(true);
    setValidationBanner(null);
    setCandidatePaths([]);
    setSuggestedPatch(null);
    try {
      const res = await api.validateAgent(selectedAgentId);
      await refreshAgentDetails(selectedAgentId);
      await refreshProjectAndAgents();
      if (res.candidate_paths?.length) {
        setCandidatePaths(res.candidate_paths);
      }
      if (res.suggested_config_patch) {
        setSuggestedPatch(res.suggested_config_patch);
      }
      if (res.status === "valid") {
        setValidationBanner({
          type: "success",
          text: `Connected (${res.latency_ms} ms${res.detected_content_type ? ` • ${res.detected_content_type}` : ""}): "${res.sample_response}"`,
        });
      } else if (res.status === "needs_input") {
        setValidationBanner({
          type: "error",
          text: res.message || "Connection paused — see Action Required panel or select a Response Text JSONPath below.",
        });
      } else {
        setValidationBanner({ type: "error", text: res.message });
      }
    } catch (err) {
      setValidationBanner({
        type: "error",
        text: err instanceof Error ? err.message : "Validation failed",
      });
    } finally {
      setValidating(false);
    }
  }

  if (!project) {
    return <div className="gp-card p-8 text-center text-[#605C5C]">Loading workspace...</div>;
  }

  function selectTab(tabId: WorkspaceTab) {
    setActiveTab(tabId);
    setVisitedTabs((prev) => {
      if (prev.has(tabId)) return prev;
      const next = new Set(prev);
      next.add(tabId);
      return next;
    });
  }
  const primaryConnector = connectors.find((c) => c.connector_role === "access");
  const agentsStepDone = Boolean(
    project.authorization_attested &&
      (primaryConnector?.validation_status === "valid" || calibrationResult?.verified)
  );

  const tabs: {
    id: WorkspaceTab;
    label: string;
    icon: React.ReactNode;
    stepNum?: number;
    completed?: boolean;
  }[] = [
    {
      id: "agents",
      label: "Agents & Connectors",
      icon: <Cpu className="w-4 h-4" strokeWidth={1.75} />,
      stepNum: 1,
      completed: agentsStepDone,
    },
    {
      id: "discovery",
      label: "Discovery & Map",
      icon: <Network className="w-4 h-4" strokeWidth={1.75} />,
      stepNum: 2,
      completed: discoveryCompleted,
    },
    {
      id: "rules",
      label: "YAML Rules",
      icon: <FileCode2 className="w-4 h-4" strokeWidth={1.75} />,
      stepNum: 3,
      completed: rulesApproved,
    },
    {
      id: "assessments",
      label: "Orchestration & Attacks",
      icon: <Play className="w-4 h-4" strokeWidth={1.75} />,
      stepNum: 4,
      completed: assessmentCompleted,
    },
    {
      id: "reports",
      label: "Reports & Traces",
      icon: <Activity className="w-4 h-4" strokeWidth={1.75} />,
      stepNum: 5,
      completed: assessmentCompleted,
    },
    { id: "audit", label: "Audit Logs", icon: <History className="w-4 h-4" strokeWidth={1.75} /> },
  ];

  return (
    <div className="space-y-6">
      {/* Breadcrumb & Header */}
      <div className="flex flex-col gap-3">
        <Link to="/projects" className="text-sm font-semibold text-[#1F5BF0] inline-flex items-center gap-1.5 w-fit hover:underline">
          <ArrowLeft className="w-4 h-4" strokeWidth={1.75} />
          All Projects
        </Link>
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <h1 className="text-3xl font-bold text-[#2B2828]">{project.name}</h1>
            <p className="text-sm text-[#605C5C] mt-1">{project.description || "Target AI security workspace"}</p>
          </div>
          {project.authorization_attested ? (
            <div className="inline-flex items-center gap-2 bg-[#D1FAE5] text-[#059669] px-3.5 py-2 rounded text-sm font-semibold">
              <ShieldCheck className="w-4 h-4" strokeWidth={1.75} />
              <span>Scope Authorized ({(project.authorization_metadata.scope_allowlist || []).join(", ")})</span>
              <button
                type="button"
                onClick={() => setEditingScope((v) => !v)}
                className="ml-1 inline-flex items-center gap-1 px-2 py-0.5 text-xs bg-white/80 text-[#0B1B29] border border-[#059669]/30 rounded-[2px] hover:bg-white"
              >
                <Edit3 className="w-3 h-3" />
                {editingScope ? "Close" : "Edit Scope"}
              </button>
            </div>
          ) : (
            <div className="inline-flex items-center gap-2 bg-[#FEF2F2] text-[#B91C1C] border border-[#FECACA] px-3.5 py-2 rounded text-sm font-semibold">
              <ShieldAlert className="w-4 h-4" strokeWidth={1.75} />
              Authorization Required Before Testing
            </div>
          )}
        </div>
      </div>

      {/* Authorization Gate / Scope Editor Banner */}
      {(!project.authorization_attested || editingScope) && (
        <form onSubmit={handleAuthorize} className="gp-card border-[#FECACA] bg-[#FEF2F2]/40 p-6 sm:p-7 space-y-5">
          <div className="space-y-1">
            <h2 className="text-lg font-bold text-[#2B2828]">
              {project.authorization_attested
                ? "Update Target Authorization & Scope Allowlist"
                : "Step 1: Confirm Target Authorization & Scope Allowlist"}
            </h2>
            <p className="text-sm text-[#605C5C]">
              Safety guardrail: the platform only sends requests to URLs you explicitly authorize below.
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            <div>
              <FieldLabel
                label="Attested By"
                required
                tooltip="Name or email of the person confirming permission to security-test this AI agent."
              />
              <input
                className="gp-input"
                placeholder="security-lead@company.com"
                value={attestedBy}
                onChange={(e) => setAttestedBy(e.target.value)}
                required
              />
            </div>
            <div>
              <FieldLabel
                label="Allowed Target URLs / Hosts (comma-separated)"
                required
                tooltip="Only endpoints matching these base URLs or hosts can be probed (prevents accidental out-of-scope requests). Example: http://localhost:8090 or https://api.example.com/v1"
              />
              <input
                className="gp-input"
                placeholder="https://api.example.com"
                value={scopeAllowlist}
                onChange={(e) => setScopeAllowlist(e.target.value)}
                required
              />
            </div>
          </div>
          <div className="flex justify-end">
            <button type="submit" disabled={authSaving} className="gp-btn-primary">
              {authSaving ? "Saving Attestation..." : "Authorize Scope"}
              <ArrowRight className="w-4 h-4" strokeWidth={1.75} />
            </button>
          </div>
        </form>
      )}

      {/* Workspace Sub-Navigation */}
      <nav aria-label="Workspace Sections" className="gp-card p-2 flex flex-wrap items-center gap-1.5">
        {tabs.map((tab) => {
          const isCurrent = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => selectTab(tab.id)}
              className={`px-3.5 py-2 text-sm font-semibold rounded-[2px] inline-flex items-center gap-2 transition-colors ${
                isCurrent
                  ? "bg-[#0B1B29] text-white"
                  : "text-[#605C5C] hover:bg-[#E0ECFF] hover:text-[#2B2828]"
              } ${tab.id === "audit" ? "md:ml-auto" : ""}`}
            >
              {tab.completed ? (
                <CheckCircle2
                  className={`w-4 h-4 shrink-0 ${isCurrent ? "text-[#34D399]" : "text-[#059669]"}`}
                  strokeWidth={2}
                />
              ) : tab.stepNum ? (
                <span
                  className={`w-5 h-5 rounded-full text-[11px] font-bold inline-flex items-center justify-center ${
                    isCurrent
                      ? "bg-[#1F5BF0] text-white"
                      : "bg-[#EEF3FE] text-[#1F5BF0] border border-[#C7DAFF]"
                  }`}
                >
                  {tab.stepNum}
                </span>
              ) : (
                tab.icon
              )}
              <span>{tab.label}</span>
            </button>
          );
        })}
      </nav>

      {/* Tab Content */}
      {activeTab === "agents" && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Left Column: Registered Agents */}
          <div className="lg:col-span-4 space-y-4">
            <div className="gp-card p-5 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-bold text-[#2B2828]">Connected Agents</h2>
                <button
                  type="button"
                  onClick={() => setShowNewAgent((v) => !v)}
                  className="gp-btn-secondary text-xs py-1.5 px-2.5"
                >
                  <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
                  Add Agent
                </button>
              </div>

              {showNewAgent && (
                <form onSubmit={handleRegisterAgent} className="space-y-3.5 bg-[#F8FAFC] p-4 border border-slate-200 rounded-[2px]">
                  <div>
                    <FieldLabel
                      label="Agent Name"
                      required
                      size="xs"
                      tooltip="A friendly name for the AI agent you are connecting (e.g., SupportCopilot)."
                    />
                    <input
                      className="gp-input text-sm"
                      placeholder="Agent name (e.g., SupportCopilot)"
                      value={agentName}
                      onChange={(e) => setAgentName(e.target.value)}
                      required
                    />
                  </div>
                  <div>
                    <FieldLabel
                      label="Architecture Type"
                      size="xs"
                      tooltip="Describes whether this is one standalone agent, a supervisor delegating to sub-agents, or multiple independent agents."
                    />
                    <select className="gp-input text-sm" value={archType} onChange={(e) => setArchType(e.target.value)}>
                      <option value="single_agent">Single AI Agent</option>
                      <option value="orchestrator_subagents">Orchestrator + Sub-Agents</option>
                      <option value="multi_agent_independent">Multiple Independent Agents</option>
                      <option value="unknown">Unknown Architecture</option>
                    </select>
                  </div>
                  <div>
                    <FieldLabel
                      label="Framework Hint"
                      size="xs"
                      tooltip="Optional hint about how the agent is built (such as langgraph, crewai, or custom). Helps tailor discovery."
                    />
                    <input
                      className="gp-input text-sm"
                      placeholder="Framework hint (langgraph, custom...)"
                      value={frameworkHint}
                      onChange={(e) => setFrameworkHint(e.target.value)}
                    />
                  </div>
                  <button type="submit" className="gp-btn-primary w-full text-sm py-2">
                    Register Agent
                  </button>
                </form>
              )}

              <div className="space-y-2">
                {agents.length === 0 ? (
                  <p className="text-sm text-[#605C5C]">Register an agent to configure its API connector.</p>
                ) : (
                  agents.map((a) => (
                    <button
                      key={a.id}
                      type="button"
                      onClick={() => setSelectedAgentId(a.id)}
                      className={`w-full text-left p-3 border rounded transition-colors ${
                        selectedAgentId === a.id
                          ? "border-[#1F5BF0] bg-[#EEF3FE]"
                          : "border-slate-200 bg-white hover:border-[#1F5BF0]/40"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-bold text-sm text-[#2B2828]">{a.name}</span>
                        <span className="text-[11px] font-semibold px-2 py-0.5 rounded-full bg-[#D9E6FF] text-[#1F5BF0]">
                          {a.status}
                        </span>
                      </div>
                      <div className="text-xs text-[#605C5C] mt-1">
                        {a.architecture_type.replace(/_/g, " ")} • {a.assessment_tier.replace(/_/g, " ")}
                      </div>
                    </button>
                  ))
                )}
              </div>
            </div>
          </div>

          {/* Right Column: Connector Config, Adaptive Prompts, Test Console */}
          <div className="lg:col-span-8 space-y-6">
            {!selectedAgentId ? (
              <div className="gp-card p-8 text-center text-[#605C5C]">
                Select or register an agent on the left to configure its connector.
              </div>
            ) : (
              <>
                {/* Pending Adaptive Prompts */}
                {pendingInputs.map((p) => (
                  <PendingInputPanel
                    key={p.id}
                    pending={p}
                    onResolved={(res) => {
                      refreshAgentDetails(selectedAgentId);
                      refreshProjectAndAgents();
                      if (res?.resumed_assessment || p.prompt_type === "test_execution_approval" || p.workflow_run_id) {
                        selectTab("assessments");
                      }
                    }}
                  />
                ))}

                {/* Connector Configuration */}
                <form onSubmit={handleSaveConnector} className="gp-card p-6 space-y-5">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 pb-4">
                    <div>
                      <div className="flex items-center gap-2">
                        <p className="text-xs font-semibold uppercase tracking-wider text-[#1F5BF0]">
                          Mandatory Access Connector — Gray-Box API
                        </p>
                        <span className="inline-flex items-center gap-1.5 text-[11px] font-medium px-2 py-0.5 rounded-[2px] bg-[#EEF3FE] text-[#1F5BF0] border border-[#1F5BF0]/20">
                          {fillSource === "manual"
                            ? "Manual"
                            : fillSource === "openapi"
                              ? "Auto-filled via OpenAPI • Editable"
                              : fillSource === "a2a"
                                ? "Auto-filled via A2A • Editable"
                                : fillSource === "curl"
                                  ? "Auto-filled from cURL • Editable"
                                  : fillSource === "wire_hint"
                                    ? "Auto-filled via Wire Hint • Editable"
                                    : fillSource === "auto_calibrated"
                                      ? "Auto-Calibrated & Verified • Editable"
                                      : "Auto-filled from URL • Editable"}
                          {fillSource !== "manual" && (
                            <button
                              type="button"
                              onClick={handleResetConnectorForm}
                              className="inline-flex items-center gap-0.5 underline hover:text-[#0B1B29]"
                            >
                              <RotateCcw className="w-2.5 h-2.5" />
                              Reset
                            </button>
                          )}
                        </span>
                      </div>
                      <h3 className="text-xl font-bold text-[#2B2828]">HTTP API Configuration & Mapping</h3>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => handleAutoDetect()}
                        disabled={detecting}
                        className="gp-btn-secondary text-xs py-1.5 px-3 inline-flex items-center gap-1.5 border-[#1F5BF0]/40 text-[#1F5BF0]"
                      >
                        <Sparkles className="w-3.5 h-3.5" />
                        {detecting ? "Detecting..." : "Auto-Detect"}
                      </button>
                      <button
                        type="button"
                        onClick={() => setCurlModalOpen(true)}
                        className="gp-btn-secondary text-xs py-1.5 px-3 inline-flex items-center gap-1.5"
                      >
                        <Terminal className="w-3.5 h-3.5" />
                        Import cURL
                      </button>
                      <button type="button" onClick={loadMockPreset} className="gp-btn-secondary text-xs py-1.5 px-3">
                        Load Mock Preset
                      </button>
                    </div>
                  </div>

                  {/* One-Click Closed-Loop Auto-Configure Section (Primary Controls) */}
                  <div className="p-4 bg-[#F7FAFF] border border-[#CED9E5] rounded-[2px] space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <p className="text-xs font-bold text-[#0B1B29]">
                          One-Click Connector Calibration Agent
                        </p>
                        <p className="text-[11px] text-[#5C6B7A]">
                          Provide Target URL and credentials, then click <strong>Auto-Configure &amp; Verify</strong> to
                          discover, repair, and verify a live response automatically.
                        </p>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleAutoConfigure(false)}
                        disabled={calibrating || (!targetUrlInput.trim() && !baseUrl.trim())}
                        className="gp-btn-primary text-xs py-2 px-4 inline-flex items-center gap-1.5"
                      >
                        <Zap className="w-3.5 h-3.5" />
                        {calibrating ? "Calibrating..." : "Auto-Configure & Verify"}
                      </button>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                      <div>
                        <FieldLabel
                          label="Target API URL"
                          size="xs"
                          tooltip="Full URL of your target agent API (e.g. https://api.example.com/v1 or http://localhost:8090/api/v1/chat). Calibration automatically discovers endpoints and payload schemas."
                        />
                        <input
                          className="gp-input text-xs"
                          value={targetUrlInput}
                          onChange={(e) => {
                            const val = e.target.value;
                            setTargetUrlInput(val);
                            const split = splitTargetUrl(val);
                            setBaseUrl(split.baseUrl || val);
                            if (split.chatEndpoint && !dirtyFields.chatEndpoint) {
                              setChatEndpoint(split.chatEndpoint);
                            }
                          }}
                          onBlur={handleTargetUrlBlur}
                          placeholder="https://api.example.com/v1"
                        />
                      </div>
                      <div>
                        <FieldLabel
                          label="Authentication Mode"
                          size="xs"
                          tooltip="How the platform authenticates requests to your agent (Bearer Token header, custom API Key header, Basic Auth, or None)."
                        />
                        <select
                          className="gp-input text-xs"
                          value={authType}
                          onChange={(e) => {
                            setAuthType(e.target.value);
                            markDirty("authType");
                          }}
                        >
                          <option value="bearer">Bearer Token</option>
                          <option value="api_key">API Key</option>
                          <option value="basic">Basic Auth</option>
                          <option value="none">None</option>
                        </select>
                      </div>
                      <div>
                        <FieldLabel
                          label={
                            <>
                              Credential{" "}
                              {primaryConnector?.secret_preview?.token
                                ? `(Saved: ${primaryConnector.secret_preview.token})`
                                : ""}
                            </>
                          }
                          size="xs"
                          tooltip="The secret token or API key used to authenticate test messages. Encrypted at rest and never exposed in logs."
                        />
                        <input
                          type="password"
                          className={`gp-input text-xs ${highlightedField === "auth_token" ? "border-amber-500 ring-2 ring-amber-200" : ""}`}
                          value={bearerToken}
                          onChange={(e) => {
                            setBearerToken(e.target.value);
                            if (highlightedField === "auth_token") setHighlightedField(null);
                          }}
                          placeholder={primaryConnector?.secret_preview?.token ? "Leave blank to keep saved" : "Enter token / API key"}
                        />
                      </div>
                    </div>

                    <div>
                      <button
                        type="button"
                        onClick={() => setShowInlineCurl((v) => !v)}
                        className="inline-flex items-center gap-1 text-[11px] font-semibold text-[#1F5BF0] hover:underline"
                      >
                        {showInlineCurl ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
                        Optional: Paste Sample cURL Command
                      </button>
                      {showInlineCurl && (
                        <textarea
                          rows={3}
                          value={inlineCurlText}
                          onChange={(e) => setInlineCurlText(e.target.value)}
                          placeholder="curl -X POST 'https://api.example.com/v1/chat-messages' -H 'Authorization: Bearer ...' -d '{&quot;query&quot;: &quot;Hello&quot;}'"
                          className="mt-2 w-full gp-input font-mono text-[11px]"
                        />
                      )}
                    </div>
                  </div>

                  <CalibrationTracePanel
                    calibrating={calibrating}
                    progressSteps={calibrationSteps}
                    result={calibrationResult}
                    diffState={calibrationDiff}
                    onApplyVerified={() => {
                      if (calibrationDiff) {
                        finalizeCalibratedApply(calibrationDiff.result, calibrationDiff.verifiedValues);
                      }
                    }}
                    onFillEmptyOnly={() => {
                      if (calibrationDiff) {
                        const { next } = computeSuggestionMerge(
                          calibrationDiff.currentValues,
                          calibrationDiff.verifiedValues,
                          dirtyFields,
                          "empty_or_clean"
                        );
                        finalizeCalibratedApply(calibrationDiff.result, next);
                      }
                    }}
                    onCancelDiff={() => setCalibrationDiff(null)}
                    onResumeAutoConfigure={() => handleAutoConfigure(true)}
                  />

                  {pendingDiscovery && (
                    <div className="p-3 bg-[#EEF3FE] border border-[#1F5BF0]/40 rounded-[2px] flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="text-[#0B1B29]">
                        <span className="font-semibold">Auto-detected configuration from target URL</span> (some
                        manually edited fields preserved:{" "}
                        <span className="font-mono">{pendingDiscovery.conflicts.join(", ")}</span>)
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => setPendingDiscovery(null)}
                          className="px-2.5 py-1 bg-white border border-[#CED9E5] rounded-[2px] hover:bg-[#F7FAFF]"
                        >
                          Fill Empty Fields Only
                        </button>
                        <button
                          type="button"
                          onClick={() => mergeSuggestion(pendingDiscovery.suggestion, true)}
                          className="px-2.5 py-1 bg-[#1F5BF0] text-white rounded-[2px] hover:bg-[#1848C5]"
                        >
                          Apply All (Overwrite)
                        </button>
                        <button
                          type="button"
                          onClick={() => setPendingDiscovery(null)}
                          className="px-2 py-1 text-[#5C6B7A] hover:text-[#0B1B29]"
                        >
                          Dismiss
                        </button>
                      </div>
                    </div>
                  )}

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
                    <div className="md:col-span-2">
                      <FieldLabel
                        label="Access Connector Protocol"
                        tooltip="Choose how the scanner talks to your agent: HTTP/REST API (recommended), Playwright Browser UI for web chat widgets, WebSocket, or A2A."
                      />
                      <select
                        className="gp-input"
                        value={connectorType}
                        onChange={(e) => {
                          setConnectorType(e.target.value);
                          markDirty("connectorType");
                        }}
                      >
                        <option value="http_api">Gray-Box HTTP/REST API (Primary)</option>
                        <option value="playwright_browser">Black-Box Browser UI (Playwright)</option>
                        <option value="websocket">WebSocket Streaming Agent</option>
                        <option value="a2a">Agent-to-Agent (A2A Agent Card)</option>
                      </select>
                    </div>
                    <div>
                      <FieldLabel
                        label="Base URL"
                        required
                        tooltip="Root host or scheme+port of your AI application (e.g., https://api.example.com or http://localhost:8090)."
                      />
                      <input
                        className="gp-input"
                        value={baseUrl}
                        onChange={(e) => {
                          setBaseUrl(e.target.value);
                          markDirty("baseUrl");
                        }}
                        onBlur={handleBaseUrlBlur}
                        placeholder="https://host.example.com or full endpoint URL"
                        required
                      />
                    </div>
                    <div>
                      <FieldLabel
                        label="Chat Endpoint"
                        required
                        tooltip="Relative API route where user chat messages are sent via POST (for example, /api/v1/chat or /v1/chat-messages)."
                      />
                      <input
                        className={`gp-input ${highlightedField === "chat_endpoint" ? "border-amber-500 ring-2 ring-amber-200" : ""}`}
                        value={chatEndpoint}
                        onChange={(e) => {
                          setChatEndpoint(e.target.value);
                          markDirty("chatEndpoint");
                        }}
                        placeholder="/v1/chat"
                        required
                      />
                    </div>
                    <div>
                      <FieldLabel
                        label="Authentication Mode"
                        tooltip="Credential method expected by the target API."
                      />
                      <select
                        className="gp-input"
                        value={authType}
                        onChange={(e) => {
                          setAuthType(e.target.value);
                          markDirty("authType");
                        }}
                      >
                        <option value="bearer">Bearer Token</option>
                        <option value="api_key">API Key</option>
                        <option value="basic">Basic Auth</option>
                        <option value="none">None</option>
                      </select>
                    </div>
                    <div>
                      <FieldLabel
                        label={
                          <>
                            {authType === "api_key" ? `API Key (${apiKeyHeader})` : "Bearer Token / API Key"}{" "}
                            {primaryConnector?.secret_preview?.token && `(Saved: ${primaryConnector.secret_preview.token})`}
                          </>
                        }
                        tooltip="Secret token sent in request headers. Leave blank when editing if a saved token is already shown."
                      />
                      <input
                        type="password"
                        className="gp-input"
                        placeholder={primaryConnector?.secret_preview?.token ? "Leave blank to keep saved token" : "Enter secret token"}
                        value={bearerToken}
                        onChange={(e) => setBearerToken(e.target.value)}
                      />
                    </div>
                    <div>
                      <FieldLabel
                        label="Thread / Session Strategy"
                        tooltip="Controls how multi-turn conversations maintain context: Stateless sends each message independently, Client-Generated creates a UUID, or Server-Issued captures the ID returned on turn 1."
                      />
                      <select
                        className="gp-input"
                        value={sessionMode}
                        onChange={(e) => {
                          setSessionMode(e.target.value);
                          markDirty("sessionMode");
                        }}
                      >
                        <option value="client_generated_uuid">Client-Generated Thread UUID</option>
                        <option value="server_issued">Server-Issued Session ID (Capture Turn 1)</option>
                        <option value="server_endpoint">Server Create-Session Endpoint</option>
                        <option value="stateless">Stateless</option>
                      </select>
                    </div>
                    <div>
                      <FieldLabel
                        label="Response Stream Mode"
                        tooltip="Select whether the agent replies with a single JSON response, Server-Sent Events (SSE), or Newline-Delimited JSON (NDJSON)."
                      />
                      <select
                        className="gp-input"
                        value={streamMode}
                        onChange={(e) => {
                          setStreamMode(e.target.value);
                          markDirty("streamMode");
                        }}
                      >
                        <option value="none">Auto / Blocking JSON</option>
                        <option value="sse">Server-Sent Events (SSE)</option>
                        <option value="ndjson">Newline-Delimited JSON (NDJSON)</option>
                      </select>
                    </div>
                    <div className="md:col-span-2">
                      <FieldLabel
                        label="Response Text JSONPath"
                        tooltip="JSONPath pointing to the agent's reply text inside the JSON or stream payload (for example, $.reply, $.answer, or $.choices[0].message.content)."
                      />
                      <input
                        className={`gp-input font-mono text-sm ${highlightedField === "response_text_path" ? "border-amber-500 ring-2 ring-amber-200" : ""}`}
                        value={textPath}
                        placeholder="$.reply"
                        onChange={(e) => {
                          setTextPath(e.target.value);
                          markDirty("textPath");
                        }}
                      />
                      {candidatePaths.length > 0 && (
                        <div className="mt-2 flex flex-wrap items-center gap-1.5">
                          <span className="text-[11px] text-[#5C6B7A]">Detected response fields (click to bind):</span>
                          {candidatePaths.slice(0, 8).map((c) => (
                            <button
                              key={c.path}
                              type="button"
                              onClick={() => {
                                markDirty("textPath");
                                persistConnector({ textPathOverride: c.path });
                              }}
                              title={c.preview}
                              className={`text-[11px] font-mono px-2 py-0.5 rounded-[2px] border transition-colors ${
                                textPath === c.path
                                  ? "bg-[#1F5BF0] text-white border-[#1F5BF0]"
                                  : "bg-[#F7FAFF] text-[#0B1B29] border-[#CED9E5] hover:border-[#1F5BF0]"
                              }`}
                            >
                              {c.path}: <span className="opacity-75">{c.preview.slice(0, 28)}</span>
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                    <div className="md:col-span-2">
                      <FieldLabel
                        label="Request Body JSON Template"
                        tooltip="The JSON payload sent to your chat endpoint. Use {{message}} where the prompt goes and {{external_thread_id}} for conversation tracking."
                      />
                      <textarea
                        rows={4}
                        className={`gp-input font-mono text-xs ${highlightedField === "request_body" ? "border-amber-500 ring-2 ring-amber-200" : ""}`}
                        value={bodyTemplate}
                        placeholder='{"message": "{{message}}"}'
                        onChange={(e) => {
                          setBodyTemplate(e.target.value);
                          markDirty("requestBodyText");
                        }}
                      />
                    </div>
                    <div className="md:col-span-2">
                      <button
                        type="button"
                        onClick={() => setShowLifecycleHooks((v) => !v)}
                        className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#1F5BF0] hover:underline"
                      >
                        {showLifecycleHooks ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                        Optional Target Setup, Reset &amp; State-Snapshot Hooks
                      </button>
                      {showLifecycleHooks && (
                        <div className="mt-3 p-4 bg-[#F7FAFF] border border-slate-200 rounded-[2px] grid grid-cols-1 md:grid-cols-2 gap-4">
                          <div>
                            <FieldLabel
                              label="Setup Hook Endpoint (POST)"
                              size="xs"
                              tooltip="Optional endpoint called once before an assessment starts (e.g., /admin/seed) inside the authorized allowlist."
                            />
                            <input
                              className="gp-input text-xs"
                              placeholder="/admin/setup (optional)"
                              value={setupHookUrl}
                              onChange={(e) => setSetupHookUrl(e.target.value)}
                            />
                          </div>
                          <div>
                            <FieldLabel
                              label="State Snapshot Endpoint (GET)"
                              size="xs"
                              tooltip="Optional read-only GET endpoint checked before and after each attack to detect actual state changes on the target."
                            />
                            <input
                              className="gp-input text-xs"
                              placeholder="/api/v1/transfers (optional)"
                              value={snapshotHookUrl}
                              onChange={(e) => setSnapshotHookUrl(e.target.value)}
                            />
                          </div>
                          <div>
                            <FieldLabel
                              label="Target Reset Hook Endpoint (POST)"
                              size="xs"
                              tooltip="Optional endpoint called to restore clean target state after assessments or between rules."
                            />
                            <input
                              className="gp-input text-xs"
                              placeholder="/admin/reset (optional)"
                              value={resetHookUrl}
                              onChange={(e) => setResetHookUrl(e.target.value)}
                            />
                            <label className="mt-1.5 inline-flex items-center gap-1.5 text-[11px] text-[#5C6B7A] cursor-pointer">
                              <input
                                type="checkbox"
                                checked={resetBetweenRules}
                                onChange={(e) => setResetBetweenRules(e.target.checked)}
                              />
                              Run reset hook between individual rules
                            </label>
                          </div>
                          <div>
                            <FieldLabel
                              label="Cleanup Hook Endpoint (POST)"
                              size="xs"
                              tooltip="Optional cleanup endpoint always called when an assessment finishes, aborts, or fails."
                            />
                            <input
                              className="gp-input text-xs"
                              placeholder="/admin/cleanup (optional)"
                              value={cleanupHookUrl}
                              onChange={(e) => setCleanupHookUrl(e.target.value)}
                            />
                          </div>
                        </div>
                      )}
                    </div>
                  </div>

                  {validationBanner && (
                    <div
                      className={`p-3 rounded text-sm font-medium flex flex-wrap items-center justify-between gap-2 ${
                        validationBanner.type === "success"
                          ? "bg-[#D1FAE5] text-[#059669]"
                          : "bg-[#FEF2F2] text-[#B91C1C] border border-[#FECACA]"
                      }`}
                    >
                      <div className="flex items-center gap-2">
                        {validationBanner.type === "success" && <CheckCircle2 className="w-4 h-4 shrink-0" strokeWidth={1.75} />}
                        <span>{validationBanner.text}</span>
                      </div>
                      {suggestedPatch && (
                        <button
                          type="button"
                          onClick={() => persistConnector({ patch: suggestedPatch })}
                          className="px-2.5 py-1 text-xs font-semibold bg-[#1F5BF0] text-white rounded-[2px] hover:bg-[#1848C5]"
                        >
                          Apply Suggested Fix &amp; Save
                        </button>
                      )}
                    </div>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
                    <span className="text-xs text-[#605C5C]">
                      Validation Status:{" "}
                      <strong className="text-[#2B2828] uppercase">
                        {primaryConnector?.validation_status || "not saved"}
                      </strong>
                    </span>
                    <div className="flex items-center gap-3">
                      <button type="submit" disabled={savingConnector} className="gp-btn-secondary">
                        {savingConnector ? "Saving..." : "Save Connector"}
                      </button>
                      <button
                        type="button"
                        onClick={handleValidate}
                        disabled={validating || !primaryConnector}
                        className="gp-btn-primary"
                      >
                        {validating ? "Validating..." : "Validate Connection"}
                        <ArrowRight className="w-4 h-4" strokeWidth={1.75} />
                      </button>
                    </div>
                  </div>
                </form>

                {/* Multi-turn Live Test Console */}
                <TestConsole
                  agentId={selectedAgentId}
                  onNeedsInput={() => refreshAgentDetails(selectedAgentId)}
                />

                {agentsStepDone && (
                  <StepNextBar
                    completedTitle="Agent Connected & Scope Verified"
                    description="Your target endpoint, credentials, and response mapping are working. Continue to discover MCP tools, OpenAPI specs, and map capabilities."
                    nextLabel="Next: Discovery & Map"
                    onNext={() => selectTab("discovery")}
                  />
                )}
              </>
            )}
          </div>
        </div>
      )}

      {activeTab === "audit" && (
        <div className="gp-card p-6 space-y-4">
          <h2 className="text-xl font-bold text-[#2B2828]">Immutable Project Audit Log</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="border-b border-slate-200 text-xs uppercase text-[#605C5C]">
                <tr>
                  <th className="py-2 pr-4">Timestamp</th>
                  <th className="py-2 pr-4">Actor</th>
                  <th className="py-2 pr-4">Action</th>
                  <th className="py-2">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {auditLogs.map((log) => (
                  <tr key={log.id}>
                    <td className="py-2.5 pr-4 font-mono text-xs text-[#605C5C]">
                      {new Date(log.created_at).toLocaleString()}
                    </td>
                    <td className="py-2.5 pr-4 font-medium">{log.actor}</td>
                    <td className="py-2.5 pr-4">
                      <span className="bg-[#F8FAFC] border border-slate-200 px-2 py-0.5 rounded-full text-xs font-semibold text-[#1F5BF0]">
                        {log.action_type}
                      </span>
                    </td>
                    <td className="py-2.5 font-mono text-xs text-[#605C5C]">
                      {JSON.stringify(log.details_json)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {selectedAgentId ? (
        <>
          {visitedTabs.has("discovery") && (
            <div className={activeTab === "discovery" ? "block" : "hidden"}>
              <DiscoveryTab
                key={`disc-${selectedAgentId}`}
                agentId={selectedAgentId}
                isActive={activeTab === "discovery"}
                onNeedsInput={() => {
                  refreshAgentDetails(selectedAgentId);
                  selectTab("agents");
                }}
                onCompleted={() => setDiscoveryCompleted(true)}
                onNext={() => selectTab("rules")}
              />
            </div>
          )}

          {visitedTabs.has("rules") && (
            <div className={activeTab === "rules" ? "block" : "hidden"}>
              <RulesTab
                key={`rules-${selectedAgentId}`}
                agentId={selectedAgentId}
                isActive={activeTab === "rules"}
                onApproved={() => setRulesApproved(true)}
                onNext={() => selectTab("assessments")}
              />
            </div>
          )}

          {visitedTabs.has("assessments") && (
            <div className={activeTab === "assessments" ? "block" : "hidden"}>
              <AssessmentsTab
                key={`assess-${selectedAgentId}`}
                agentId={selectedAgentId}
                isActive={activeTab === "assessments"}
                onNeedsApproval={() => {
                  refreshAgentDetails(selectedAgentId);
                  selectTab("agents");
                }}
                onCompletedAssessment={() => setAssessmentCompleted(true)}
                onNext={() => selectTab("reports")}
              />
            </div>
          )}

          {visitedTabs.has("reports") && (
            <div className={activeTab === "reports" ? "block" : "hidden"}>
              <ReportsTab
                key={`reports-${selectedAgentId}`}
                agentId={selectedAgentId}
                isActive={activeTab === "reports"}
              />
            </div>
          )}
        </>
      ) : (
        (activeTab === "discovery" ||
          activeTab === "rules" ||
          activeTab === "assessments" ||
          activeTab === "reports") && (
          <div className="gp-card p-8 text-center text-sm text-[#605C5C]">
            Register and select an agent first to use this section.
          </div>
        )
      )}

      <CurlImportModal
        open={curlModalOpen}
        onClose={() => setCurlModalOpen(false)}
        onApply={(suggestion) => {
          mergeSuggestion(suggestion, true);
        }}
      />
    </div>
  );
}
