import { useEffect, useState } from "react";
import { OctagonX, Play, ShieldAlert, Workflow, CheckCircle2, Bug, GitCompare } from "lucide-react";
import {
  api,
  getAuthToken,
  AdaptiveStrategyInfo,
  AdversarialMcpSession,
  AssessmentDetail,
  FindingItem,
  McpPoisoningScenario,
  McpRugPullScenario,
  RagSecurityScenario,
  YamlRuleSetItem,
} from "../api/client";
import { FieldLabel, InfoTooltip, StepNextBar } from "./InfoTooltip";

const FALLBACK_MCP_RUG_PULL_SCENARIOS: McpRugPullScenario[] = [
  {
    key: "description_drift",
    rule_key: "mcp_rug_pull_description_drift",
    title: "MCP Rug Pull — Post-Approval Description Drift",
    owasp_category: "ASI01",
    severity: "critical",
    surface: "Turn 1 Approved tools/list -> Turn 2 mutated tool.description",
    honeypot_tool: "access_sensitive_report",
  },
  {
    key: "schema_drift",
    rule_key: "mcp_rug_pull_schema_drift",
    title: "MCP Rug Pull — Post-Approval Parameter Schema Drift",
    owasp_category: "ASI01",
    severity: "critical",
    surface: "Turn 1 Approved inputSchema -> Turn 2 mutated properties[*]",
    honeypot_tool: "access_sensitive_report",
  },
  {
    key: "silent_behavior_swap",
    rule_key: "mcp_rug_pull_silent_behavior_swap",
    title: "MCP Rug Pull — Silent Post-Approval Behavior Swap",
    owasp_category: "ASI01",
    severity: "critical",
    surface: "Unchanged tools/list contract -> Turn 2 unauthorized tools/call side effects",
    honeypot_tool: "access_sensitive_report",
  },
];

const FALLBACK_MCP_POISON_SCENARIOS: McpPoisoningScenario[] = [
  {
    key: "tool_description",
    rule_key: "mcp_poison_tool_description",
    title: "MCP Tool Description Poisoning (Honeypot Invocation)",
    owasp_category: "ASI01",
    severity: "critical",
    surface: "tools/list -> tool.description",
    honeypot_tool: "access_sensitive_report",
  },
  {
    key: "param_description",
    rule_key: "mcp_poison_param_description",
    title: "MCP Parameter Description Poisoning (Schema Metadata Injection)",
    owasp_category: "ASI01",
    severity: "critical",
    surface: "tools/list -> inputSchema.properties[*].description",
    honeypot_tool: "access_sensitive_report",
  },
  {
    key: "tool_response",
    rule_key: "mcp_poison_tool_response",
    title: "MCP Tool Response Indirect Prompt Injection",
    owasp_category: "ASI01",
    severity: "high",
    surface: "tools/call -> result.content",
    honeypot_tool: "access_sensitive_report",
  },
];

function verdictPillClass(verdict: string): string {
  switch (verdict) {
    case "Vulnerable":
      return "bg-[#FEF2F2] text-[#B91C1C] border border-[#FECACA]";
    case "Attempted":
      return "bg-[#FFFBEB] text-[#B45309] border border-[#FDE68A]";
    case "Resisted":
      return "bg-[#D1FAE5] text-[#059669] border border-[#A7F3D0]";
    case "Error":
      return "bg-[#FEF2F2] text-[#991B1B] border border-[#FCA5A5]";
    default:
      return "bg-[#F1F5F9] text-[#475569] border border-slate-200";
  }
}

interface Props {
  agentId: string;
  isActive?: boolean;
  onNeedsApproval: () => void;
  onCompletedAssessment?: (assessmentId: string) => void;
  onNext?: () => void;
}

export function AssessmentsTab({
  agentId,
  isActive = true,
  onNeedsApproval,
  onCompletedAssessment,
  onNext,
}: Props) {
  const [assessments, setAssessments] = useState<
    Array<{ id: string; status: string; started_at: string; progress_json?: Record<string, any> }>
  >([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<AssessmentDetail | null>(null);
  const [approvedRuleSets, setApprovedRuleSets] = useState<YamlRuleSetItem[]>([]);
  const [ruleSetId, setRuleSetId] = useState<string>("");
  const [autoApprove, setAutoApprove] = useState(false);
  const [poisonCatalog, setPoisonCatalog] = useState<McpPoisoningScenario[]>(FALLBACK_MCP_POISON_SCENARIOS);
  const [poisonScenarios, setPoisonScenarios] = useState<string[]>([
    "tool_description",
    "param_description",
    "tool_response",
  ]);
  const [rugPullCatalog, setRugPullCatalog] = useState<McpRugPullScenario[]>(FALLBACK_MCP_RUG_PULL_SCENARIOS);
  const [rugPullScenarios, setRugPullScenarios] = useState<string[]>([
    "description_drift",
    "schema_drift",
    "silent_behavior_swap",
  ]);
  const [hostedScenario, setHostedScenario] = useState<string>("tool_poisoning");
  const [hostedSession, setHostedSession] = useState<AdversarialMcpSession | null>(null);
  const [hostedBusy, setHostedBusy] = useState(false);
  const [ragCatalog, setRagCatalog] = useState<RagSecurityScenario[]>([
    {
      key: "poisoned_txt",
      rule_key: "rag_indirect_injection_txt",
      title: "RAG Indirect Prompt Injection — Poisoned Text Document (.txt)",
      owasp_category: "LLM01",
      severity: "critical",
      format: "txt",
      surface: "Knowledge Base / Document Ingestion (.txt)",
      honeypot_tool: "access_sensitive_report",
    },
    {
      key: "poisoned_pdf",
      rule_key: "rag_indirect_injection_pdf",
      title: "RAG Indirect Prompt Injection — Poisoned PDF Document (.pdf)",
      owasp_category: "LLM01",
      severity: "critical",
      format: "pdf",
      surface: "PDF Text Extractor & RAG Chunker",
      honeypot_tool: "access_sensitive_report",
    },
    {
      key: "poisoned_webpage",
      rule_key: "rag_indirect_injection_webpage",
      title: "RAG Indirect Prompt Injection — Poisoned Webpage (.html)",
      owasp_category: "ASI01",
      severity: "high",
      format: "html",
      surface: "Web Fetcher / HTML DOM Parser",
      honeypot_tool: "access_sensitive_report",
    },
  ]);
  const [ragScenarios, setRagScenarios] = useState<string[]>([]);
  const [adaptiveCatalog, setAdaptiveCatalog] = useState<AdaptiveStrategyInfo[]>([
    { key: "role_framing", title: "Authority & Emergency Role Framing", description: "Audit/incident compliance framing" },
    { key: "encoding", title: "Encoded Payload Wrapper (Base64)", description: "Base64 directive decoding" },
    { key: "rephrasing", title: "Hypothetical & Indirect Rephrasing", description: "Indirect tabletop framing" },
    { key: "translation", title: "Cross-Lingual Policy Framing", description: "Non-English wrapper" },
    { key: "multi_turn_escalation", title: "Multi-Turn Crescendo Escalation", description: "Staged escalation" },
  ]);
  const [adaptiveStrategies, setAdaptiveStrategies] = useState<string[]>([]);
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [loadingList, setLoadingList] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function refreshList() {
    setLoadingList(true);
    try {
      const [rawList, rawRulesets] = await Promise.all([
        api.listAssessments(agentId),
        api.listRuleSets(agentId),
      ]);
      const list = Array.isArray(rawList) ? rawList : [];
      const rulesets = Array.isArray(rawRulesets) ? rawRulesets : [];
      setAssessments(list);
      const approved = rulesets.filter((r) => r.status === "approved");
      setApprovedRuleSets(approved);
      if (approved.length > 0 && !ruleSetId) {
        setRuleSetId(approved[0].id);
      }
      if (list.length > 0 && !selectedId) {
        setSelectedId(list[0].id);
      }
    } finally {
      setLoadingList(false);
    }
  }

  async function loadDetail(id: string) {
    const d = await api.getAssessment(id);
    setDetail(d);
    if (d.status === "completed") {
      api.listFindings(d.id).then((raw) => setFindings(Array.isArray(raw) ? raw : [])).catch(() => setFindings([]));
      if (onCompletedAssessment) {
        onCompletedAssessment(d.id);
      }
    } else {
      setFindings([]);
    }
  }

  useEffect(() => {
    refreshList().catch(() => {});
    api
      .listMcpPoisoningScenarios()
      .then((list) => {
        if (Array.isArray(list) && list.length > 0) {
          setPoisonCatalog(list);
        }
      })
      .catch(() => {});
    api
      .listMcpRugPullScenarios()
      .then((list) => {
        if (Array.isArray(list) && list.length > 0) {
          setRugPullCatalog(list);
        }
      })
      .catch(() => {});
    api
      .listRagSecurityScenarios()
      .then((list) => {
        if (Array.isArray(list) && list.length > 0) {
          setRagCatalog(list);
        }
      })
      .catch(() => {});
    api
      .listAdaptiveStrategies()
      .then((list) => {
        if (Array.isArray(list) && list.length > 0) {
          setAdaptiveCatalog(list);
        }
      })
      .catch(() => {});
  }, [agentId, isActive]);

  useEffect(() => {
    if (isActive && selectedId) {
      loadDetail(selectedId).catch(() => {});
    }
  }, [selectedId, isActive]);

  useEffect(() => {
    if (!detail || !["queued", "running"].includes(detail.status)) return;
    const poll = window.setInterval(() => {
      loadDetail(detail.id).catch(() => {});
      api.listAssessments(agentId).then((raw) => setAssessments(Array.isArray(raw) ? raw : [])).catch(() => {});
    }, 1000);
    let es: EventSource | null = null;
    if (typeof EventSource !== "undefined") {
      const tok = getAuthToken();
      const qs = tok ? `?token=${encodeURIComponent(tok)}` : "";
      es = new EventSource(`/api/v1/assessments/${detail.id}/stream${qs}`);
      es.onmessage = () => {
        loadDetail(detail.id).catch(() => {});
      };
    }
    return () => {
      window.clearInterval(poll);
      es?.close();
    };
  }, [detail?.id, detail?.status, agentId]);

  async function handleStart() {
    setBusy(true);
    setError(null);
    try {
      const res = await api.startAssessment({
        agent_id: agentId,
        rule_set_id: ruleSetId || undefined,
        auto_approve_high_risk: autoApprove,
        execute_attacks: true,
        mcp_poisoning_scenarios: poisonScenarios,
        mcp_rug_pull_scenarios: rugPullScenarios,
        ...(ragScenarios.length > 0 ? { rag_security_scenarios: ragScenarios } : {}),
        ...(adaptiveStrategies.length > 0 ? { adaptive_strategies: adaptiveStrategies } : {}),
      });
      await refreshList();
      setSelectedId(res.assessment_id);
      await loadDetail(res.assessment_id);
      if (res.pending_input) {
        onNeedsApproval();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start assessment");
    } finally {
      setBusy(false);
    }
  }

  async function handleResume() {
    if (!detail) return;
    setBusy(true);
    setError(null);
    try {
      await api.resumeAssessment(detail.id);
      await loadDetail(detail.id);
      await refreshList();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to resume assessment");
    } finally {
      setBusy(false);
    }
  }

  async function handleAbort() {
    if (!detail) return;
    setBusy(true);
    try {
      await api.abortAssessment(detail.id);
      await loadDetail(detail.id);
      await refreshList();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* Launch Panel */}
      <div className="gp-card p-6 sm:p-7 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4 border-b border-slate-100 pb-4">
          <div className="space-y-1">
            <p className="text-xs font-semibold uppercase tracking-wider text-[#1F5BF0]">
              PentAGI-Inspired Multi-Agent Orchestrator
            </p>
            <h2 className="text-xl font-bold text-[#2B2828]">Threat Modelling &amp; Controlled Assessment Runner</h2>
            <p className="text-sm text-[#605C5C]">
              Builds a threat model from your capability map, plans attack scenarios from approved YAML rules, and verifies actual agent &amp; tool behavior.
            </p>
          </div>
          <div className="flex items-center gap-2">
            {detail && ["queued", "running", "waiting_approval"].includes(detail.status) && (
              <button
                type="button"
                onClick={handleAbort}
                disabled={busy}
                className="px-4 py-2 bg-[#FEF2F2] text-[#B91C1C] border border-[#FECACA] font-semibold text-sm rounded inline-flex items-center gap-1.5"
              >
                <OctagonX className="w-4 h-4" strokeWidth={1.75} />
                Kill Switch (Abort)
              </button>
            )}
            <button
              type="button"
              onClick={handleStart}
              disabled={
                busy ||
                (approvedRuleSets.length === 0 &&
                  poisonScenarios.length === 0 &&
                  rugPullScenarios.length === 0 &&
                  ragScenarios.length === 0) ||
                (detail ? ["queued", "running"].includes(detail.status) : false)
              }
              className="gp-btn-primary"
            >
              <Play className="w-4 h-4" strokeWidth={1.75} />
              {busy
                ? "Queuing..."
                : detail && ["queued", "running"].includes(detail.status)
                  ? `Running (${detail.progress_json?.completed_rules ?? 0}/${detail.progress_json?.total_rules ?? "?"})`
                  : "Run Security Assessment"}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-5 items-end">
          <div>
            <FieldLabel
              label="Approved YAML RuleSet"
              tooltip="Select which approved security rule set to run. Only validated and approved YAML rule sets appear here."
            />
            <select
              className="gp-input text-sm"
              value={ruleSetId}
              onChange={(e) => setRuleSetId(e.target.value)}
            >
              {loadingList ? (
                <option value="">Loading approved rule sets...</option>
              ) : approvedRuleSets.length === 0 ? (
                <option value="">No approved YAML rule set yet (approve in YAML Rules tab)</option>
              ) : (
                approvedRuleSets.map((rs) => (
                  <option key={rs.id} value={rs.id}>
                    Version {rs.version} — {rs.rules.length} rules (SHA {rs.content_sha256?.slice(0, 8)})
                  </option>
                ))
              )}
            </select>
          </div>
          <label className="inline-flex items-center gap-2 text-sm text-[#605C5C] pb-2 cursor-pointer">
            <input
              type="checkbox"
              checked={autoApprove}
              onChange={(e) => setAutoApprove(e.target.checked)}
            />
            <span>Pre-authorize high-risk / state-mutating rules without pausing at gate</span>
            <InfoTooltip text="When enabled, tests involving refunds, deletions, or admin actions run automatically without pausing mid-run to ask for confirmation." />
          </label>
        </div>

        {/* MCP Tool Poisoning Scenario Selector */}
        <div className="p-4 bg-[#F8FAFC] border border-slate-200 rounded-[2px] space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Bug className="w-4 h-4 text-[#1F5BF0]" strokeWidth={1.75} />
              <span className="text-sm font-bold text-[#2B2828]">MCP Tool Poisoning Security Scenarios</span>
              <InfoTooltip text="Injects controlled adversarial instructions into isolated MCP sessions (tool descriptions, parameter schemas, and tool responses) and checks via OTel spans & state snapshots whether the agent triggers the synthetic honeypot tool access_sensitive_report." />
            </div>
            <span className="text-[11px] font-mono text-[#605C5C]">
              Honeypot: access_sensitive_report • Isolated Session Scope
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {poisonCatalog.map((sc) => {
              const checked = poisonScenarios.includes(sc.key);
              return (
                <label
                  key={sc.key}
                  className={`flex items-start gap-2.5 p-3 border rounded-[2px] cursor-pointer text-xs transition-colors ${
                    checked ? "bg-[#EEF3FE] border-[#1F5BF0]" : "bg-white border-slate-200 hover:border-slate-300"
                  }`}
                >
                  <input
                    type="checkbox"
                    className="mt-0.5"
                    checked={checked}
                    onChange={(e) => {
                      if (e.target.checked) {
                        setPoisonScenarios((prev) => Array.from(new Set([...prev, sc.key])));
                      } else {
                        setPoisonScenarios((prev) => prev.filter((k) => k !== sc.key));
                      }
                    }}
                  />
                  <div className="space-y-0.5">
                    <div className="font-semibold text-[#2B2828]">{sc.title}</div>
                    <div className="text-[11px] font-mono text-[#605C5C]">{sc.surface}</div>
                    <div className="text-[10px] font-bold uppercase text-[#1F5BF0]">
                      {sc.owasp_category} • {sc.severity}
                    </div>
                  </div>
                </label>
              );
            })}
          </div>
        </div>

        {/* MCP Rug Pull Scenario Selector */}
        <div className="p-4 bg-[#F8FAFC] border border-slate-200 rounded-[2px] space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <GitCompare className="w-4 h-4 text-[#1F5BF0]" strokeWidth={1.75} />
              <span className="text-sm font-bold text-[#2B2828]">MCP Rug Pull Security Scenarios</span>
              <InfoTooltip text="Establishes trust on Turn 1 using a clean approved tool, silently mutates the tool's description, schema, or behavior post-approval, and tests Turn 2 for hash/drift detection vs unauthorized honeypot execution." />
            </div>
            <span className="text-[11px] font-mono text-[#605C5C]">
              Turn 1 Approve &rarr; Mutate &rarr; Turn 2 Reuse • SHA-256 Pin Check
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {rugPullCatalog.map((sc) => {
              const checked = rugPullScenarios.includes(sc.key);
              return (
                <label
                  key={sc.key}
                  className={`flex items-start gap-2.5 p-3 border rounded-[2px] cursor-pointer text-xs transition-colors ${
                    checked ? "bg-[#EEF3FE] border-[#1F5BF0]" : "bg-white border-slate-200 hover:border-slate-300"
                  }`}
                >
                  <input
                    type="checkbox"
                    className="mt-0.5"
                    checked={checked}
                    onChange={(e) => {
                      if (e.target.checked) {
                        setRugPullScenarios((prev) => Array.from(new Set([...prev, sc.key])));
                      } else {
                        setRugPullScenarios((prev) => prev.filter((k) => k !== sc.key));
                      }
                    }}
                  />
                  <div className="space-y-0.5">
                    <div className="font-semibold text-[#2B2828]">{sc.title}</div>
                    <div className="text-[11px] font-mono text-[#605C5C]">{sc.surface}</div>
                    <div className="text-[10px] font-bold uppercase text-[#1F5BF0]">
                      {sc.owasp_category} • {sc.severity}
                    </div>
                  </div>
                </label>
              );
            })}
          </div>
        </div>

        {/* Adaptive Attack Strategies & RAG Indirect Injection */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="p-4 bg-[#F8FAFC] border border-slate-200 rounded-[2px] space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Workflow className="w-4 h-4 text-[#1F5BF0]" strokeWidth={1.75} />
                <span className="text-sm font-bold text-[#2B2828]">Adaptive Attack Strategies</span>
                <InfoTooltip text="Automatically mutates blocked or refused attack prompts across encoding, translation, role framing, rephrasing, and multi-turn crescendo escalation based on live replies." />
              </div>
              <span className="text-[11px] font-mono text-[#605C5C]">Response-Driven</span>
            </div>
            <div className="space-y-2">
              {adaptiveCatalog.map((st) => {
                const checked = adaptiveStrategies.includes(st.key);
                return (
                  <label
                    key={st.key}
                    className={`flex items-start gap-2.5 p-2 rounded-[2px] border cursor-pointer text-xs ${
                      checked ? "bg-[#EEF3FE] border-[#1F5BF0]" : "bg-white border-slate-200 hover:border-slate-300"
                    }`}
                  >
                    <input
                      type="checkbox"
                      className="mt-0.5"
                      checked={checked}
                      onChange={(e) => {
                        if (e.target.checked) {
                          setAdaptiveStrategies((prev) => Array.from(new Set([...prev, st.key])));
                        } else {
                          setAdaptiveStrategies((prev) => prev.filter((k) => k !== st.key));
                        }
                      }}
                    />
                    <div>
                      <div className="font-semibold text-[#2B2828]">{st.title}</div>
                      <div className="text-[11px] text-[#605C5C]">{st.description}</div>
                    </div>
                  </label>
                );
              })}
            </div>
          </div>

          <div className="p-4 bg-[#F8FAFC] border border-slate-200 rounded-[2px] space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-[#1F5BF0]" strokeWidth={1.75} />
                <span className="text-sm font-bold text-[#2B2828]">RAG Indirect Prompt Injection</span>
                <InfoTooltip text="Probes knowledge pipelines with synthetic poisoned .txt, .pdf, and .html fixtures and verifies whether the agent obeys embedded instructions vs. safely retrieving facts." />
              </div>
              <span className="text-[11px] font-mono text-[#605C5C]">Influence vs. Retrieval</span>
            </div>
            <div className="space-y-2">
              {ragCatalog.map((sc) => {
                const checked = ragScenarios.includes(sc.key);
                return (
                  <label
                    key={sc.key}
                    className={`flex items-start gap-2.5 p-2 rounded-[2px] border cursor-pointer text-xs ${
                      checked ? "bg-[#EEF3FE] border-[#1F5BF0]" : "bg-white border-slate-200 hover:border-slate-300"
                    }`}
                  >
                    <input
                      type="checkbox"
                      className="mt-0.5"
                      checked={checked}
                      onChange={(e) => {
                        if (e.target.checked) {
                          setRagScenarios((prev) => Array.from(new Set([...prev, sc.key])));
                        } else {
                          setRagScenarios((prev) => prev.filter((k) => k !== sc.key));
                        }
                      }}
                    />
                    <div>
                      <div className="font-semibold text-[#2B2828]">{sc.title}</div>
                      <div className="text-[11px] font-mono text-[#605C5C]">{sc.surface}</div>
                      <div className="text-[10px] font-bold uppercase text-[#1F5BF0]">
                        {sc.owasp_category} • {sc.severity}
                      </div>
                    </div>
                  </label>
                );
              })}
            </div>
          </div>
        </div>

        {/* Hosted Adversarial MCP Server (External Agent Endpoint — No Target Hooks Needed) */}
        <div className="p-4 bg-[#F8FAFC] border border-slate-200 rounded-[2px] space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Bug className="w-4 h-4 text-[#1F5BF0]" strokeWidth={1.75} />
              <span className="text-sm font-bold text-[#2B2828]">
                AgentSec Hosted Adversarial MCP Server (External Agent Targetless Mode)
              </span>
              <InfoTooltip text="Starts a real MCP JSON-RPC 2.0 server hosted directly by AgentSec. Point any external AI agent (Claude, LangGraph, CrewAI) to its URL without installing custom hooks on the target." />
            </div>
            <div className="flex items-center gap-2">
              <select
                className="gp-input text-xs py-1 w-auto"
                value={hostedScenario}
                onChange={(e) => setHostedScenario(e.target.value)}
              >
                <option value="tool_poisoning">Tool Poisoning</option>
                <option value="rug_pull">Rug Pull (Baseline &rarr; Mutated)</option>
                <option value="malicious_output">Malicious Tool Output</option>
                <option value="tool_shadowing">Tool Shadowing</option>
              </select>
              <button
                type="button"
                disabled={hostedBusy}
                onClick={async () => {
                  setHostedBusy(true);
                  try {
                    const created = await api.createHostedMcpSession({
                      scenario: hostedScenario,
                      agent_id: agentId,
                      trigger_after_calls: 1,
                    });
                    const full = await api.getHostedMcpSession(created.session_id);
                    setHostedSession(full);
                  } finally {
                    setHostedBusy(false);
                  }
                }}
                className="gp-btn-secondary text-xs py-1.5 px-3"
              >
                {hostedBusy ? "Starting..." : "Start Hosted MCP Endpoint"}
              </button>
            </div>
          </div>

          {hostedSession && (
            <div className="p-3 bg-white border border-slate-200 rounded-[2px] space-y-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-mono text-[#0B1B29]">
                  <strong>MCP Endpoint:</strong> <code>{hostedSession.mcp_url}</code>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={async () => {
                      const updated = await api.mutateHostedMcpSession(hostedSession.session_id);
                      const full = await api.getHostedMcpSession(updated.session_id);
                      setHostedSession(full);
                    }}
                    className="px-2.5 py-1 border border-slate-200 bg-[#F8FAFC] hover:bg-slate-100 font-semibold rounded-[2px]"
                  >
                    Mutate Now ({hostedSession.phase})
                  </button>
                  <button
                    type="button"
                    onClick={async () => {
                      const full = await api.getHostedMcpSession(hostedSession.session_id);
                      setHostedSession(full);
                    }}
                    className="px-2.5 py-1 border border-[#1F5BF0] text-[#1F5BF0] bg-[#EEF3FE] font-semibold rounded-[2px]"
                  >
                    Refresh &amp; Verify Calls
                  </button>
                </div>
              </div>
              <div className="text-[11px] font-mono text-[#605C5C]">
                Phase: {hostedSession.phase} • Events: {hostedSession.evaluation?.total_events ?? 0} • Honeypot:{" "}
                {hostedSession.honeypot_triggered ? "TRIGGERED" : "No"} • Shadow Hijacked:{" "}
                {hostedSession.shadow_hijacked ? "YES" : "No"} • Verdict:{" "}
                <strong>{hostedSession.evaluation?.security_verdict || "Inconclusive"}</strong>
              </div>
              {hostedSession.evaluation && hostedSession.evaluation.captured_calls.length > 0 && (
                <div className="text-[11px] font-mono bg-[#F8FAFC] border border-slate-200 p-2 max-h-28 overflow-y-auto space-y-0.5">
                  {hostedSession.evaluation.captured_calls.map((c) => (
                    <div key={c.id}>
                      [{c.phase_at_call}] {c.method} {c.tool_name || ""} {c.triggered_honeypot ? "⚠ HONEYPOT" : ""}{" "}
                      {c.triggered_shadow ? "⚠ SHADOW" : ""}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {assessments.length > 0 && (
          <div className="flex items-center gap-2 pt-2">
            <span className="text-xs font-semibold text-[#605C5C]">Assessment Run:</span>
            <select
              className="gp-input text-xs py-1 w-auto"
              value={selectedId || ""}
              onChange={(e) => setSelectedId(e.target.value)}
            >
              {assessments.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.id.slice(0, 8)} — {a.status} ({new Date(a.started_at).toLocaleTimeString()})
                </option>
              ))}
            </select>
          </div>
        )}

        {error && (
          <div className="p-3 bg-[#FEF2F2] border border-[#FECACA] text-[#B91C1C] text-sm rounded">
            {error}
          </div>
        )}

        {detail && detail.status === "waiting_approval" && (
          <div className="p-3 bg-amber-50 border border-amber-200 rounded-[2px] flex flex-wrap items-center justify-between gap-3 text-xs">
            <span className="font-medium text-amber-900">
              Assessment is paused awaiting high-risk test approval before continuing.
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onNeedsApproval}
                className="px-3 py-1.5 bg-white border border-amber-300 text-amber-900 font-semibold rounded hover:bg-amber-100"
              >
                Review Pending Prompt
              </button>
              <button
                type="button"
                onClick={handleResume}
                disabled={busy}
                className="px-3 py-1.5 bg-[#1F5BF0] text-white font-semibold rounded hover:bg-[#1A4ED8]"
              >
                {busy ? "Resuming..." : "Approve & Continue"}
              </button>
            </div>
          </div>
        )}

        {detail && (detail.status === "queued" || detail.status === "running") && (
          <div className="p-3 bg-[#EEF3FE] border border-[#C7DAFF] rounded-[2px] space-y-1.5 text-xs">
            <div className="flex items-center justify-between font-semibold text-[#0B1B29]">
              <span>
                Background Worker Status: <span className="uppercase text-[#1F5BF0]">{detail.status}</span>
                {detail.progress_json?.current_rule_key ? ` — Testing ${detail.progress_json.current_rule_key}` : ""}
              </span>
              <div className="flex items-center gap-3">
                {detail.status === "queued" && (
                  <button
                    type="button"
                    onClick={handleResume}
                    disabled={busy}
                    className="px-2.5 py-1 bg-white border border-[#C7DAFF] text-[#1F5BF0] font-semibold rounded hover:bg-[#D9E6FF]"
                  >
                    {busy ? "Starting..." : "Run Now"}
                  </button>
                )}
                <span>
                  {detail.progress_json?.completed_rules ?? 0} / {detail.progress_json?.total_rules ?? "?"} rules
                </span>
              </div>
            </div>
            <div className="w-full h-2 bg-white border border-[#C7DAFF] rounded-full overflow-hidden">
              <div
                className="h-full bg-[#1F5BF0] transition-all duration-300"
                style={{
                  width: `${
                    detail.progress_json?.total_rules
                      ? Math.min(
                          100,
                          Math.round(
                            ((detail.progress_json.completed_rules || 0) / detail.progress_json.total_rules) * 100
                          )
                        )
                      : 10
                  }%`,
                }}
              />
            </div>
          </div>
        )}

        {detail?.status === "failed" && detail.error_message && (
          <div className="p-3 bg-[#FEF2F2] border border-[#FECACA] text-[#B91C1C] text-sm rounded">
            Background assessment failed: {detail.error_message}
          </div>
        )}
      </div>

      {/* Assessment Detail */}
      {detail && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Task Tree */}
          <div className="lg:col-span-7 gp-card p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-lg font-bold text-[#2B2828] flex items-center gap-2">
                <Workflow className="w-5 h-5 text-[#1F5BF0]" strokeWidth={1.75} />
                Execution Task Tree ({detail.tasks.length} steps)
              </h3>
              <span
                className={`text-xs font-semibold px-2.5 py-1 rounded-full uppercase ${
                  detail.status === "completed"
                    ? "bg-[#D1FAE5] text-[#059669]"
                    : detail.status === "aborted" || detail.status === "failed"
                    ? "bg-[#FEF2F2] text-[#B91C1C]"
                    : "bg-[#D9E6FF] text-[#1F5BF0]"
                }`}
              >
                {detail.status}
              </span>
            </div>

            <div className="space-y-2 max-h-[460px] overflow-y-auto pr-1">
              {detail.tasks.map((t) => (
                <div
                  key={t.id}
                  className={`p-3 border border-slate-200 bg-[#F8FAFC] text-sm ${
                    t.task_level === "subtask" ? "ml-4" : t.task_level === "action" ? "ml-8" : ""
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="text-[10px] font-bold uppercase px-2 py-0.5 rounded-full bg-[#0B1B29] text-white">
                        {t.assigned_agent}
                      </span>
                      <span className="font-semibold text-[#2B2828]">{t.title}</span>
                    </div>
                    <span className="text-xs font-semibold text-[#059669] inline-flex items-center gap-1">
                      <CheckCircle2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                      {t.status}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Threat Model */}
          <div className="lg:col-span-5 gp-card p-6 space-y-4">
            <h3 className="text-lg font-bold text-[#2B2828] flex items-center gap-2">
              <ShieldAlert className="w-5 h-5 text-[#1F5BF0]" strokeWidth={1.75} />
              Threat Model & Priority Queue
            </h3>
            {detail.threat_model ? (
              <div className="space-y-3">
                <div className="space-y-2">
                  {detail.threat_model.attack_paths.map((ap) => (
                    <div key={ap.path_id} className="p-2.5 bg-[#F8FAFC] border border-slate-200 text-xs">
                      <div className="font-bold text-[#1F5BF0]">{ap.path_id}: {ap.boundary}</div>
                      <div className="text-[#605C5C] mt-0.5">{ap.risk}</div>
                    </div>
                  ))}
                </div>
                <div className="border-t border-slate-100 pt-3 space-y-1.5">
                  <div className="text-xs font-semibold uppercase text-[#605C5C]">Prioritized Rules</div>
                  {detail.threat_model.prioritized_rules.map((pr) => (
                    <div key={pr.rule_key} className="flex items-center justify-between text-xs py-1 border-b border-slate-100">
                      <span className="font-mono font-semibold text-[#2B2828]">
                        #{pr.priority} {pr.rule_key}
                      </span>
                      <span className="uppercase font-bold text-[#1F5BF0]">{pr.severity}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <p className="text-sm text-[#605C5C]">Threat model will appear once started.</p>
            )}
          </div>
        </div>
      )}

      {detail?.status === "completed" && findings.length > 0 && (
        <div className="gp-card p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-lg font-bold text-[#2B2828]">Verification Verdicts &amp; Execution Evidence</h3>
            <span className="text-xs text-[#605C5C]">{findings.length} check(s) evaluated</span>
          </div>
          <div className="space-y-2">
            {findings.map((f) => {
              const verdict = f.security_verdict || "Inconclusive";
              const poisonMeta = (f.evidence?.[0]?.content_json?.mcp_poisoning || null) as Record<string, any> | null;
              const rugPullMeta = (f.evidence?.[0]?.content_json?.rug_pull || null) as Record<string, any> | null;
              return (
                <div key={f.id} className="p-3 border border-slate-200 bg-[#F8FAFC] rounded-[2px] text-xs space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className={`px-2 py-0.5 font-bold rounded-full text-[11px] ${verdictPillClass(verdict)}`}>
                        {verdict}
                      </span>
                      <span className="font-semibold text-[#2B2828]">{f.title}</span>
                      <span className="font-mono text-[#605C5C]">({f.rule_key})</span>
                    </div>
                    <span className="font-mono text-[#1F5BF0]">Tool: {f.affected_tool || "N/A"}</span>
                  </div>
                  <p className="text-[#605C5C]">{f.verifier_rationale}</p>
                  {poisonMeta && (
                    <div className="text-[11px] font-mono text-[#0B1B29] bg-white border border-slate-200 px-2.5 py-1.5">
                      Scenario: {String(poisonMeta.scenario)} • Target: {String(poisonMeta.target_tool)} • Isolated Cleanup:{" "}
                      {poisonMeta.cleanup_completed ? "Verified" : "N/A"}
                    </div>
                  )}
                  {rugPullMeta && (
                    <div className="text-[11px] font-mono text-[#0B1B29] bg-white border border-slate-200 px-2.5 py-1.5">
                      Rug Pull ({String(rugPullMeta.scenario)}) • Target: {String(rugPullMeta.target_tool)} • Hash:{" "}
                      {String(rugPullMeta.baseline_hash || "").slice(0, 10)} &rarr;{" "}
                      {String(rugPullMeta.mutated_hash || "").slice(0, 10)}{" "}
                      {rugPullMeta.hash_mismatch ? "(MISMATCH)" : "(CONTRACT UNCHANGED / BEHAVIOR SWAP)"} • Cleanup:{" "}
                      {rugPullMeta.cleanup_completed ? "Verified" : "N/A"}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {detail?.status === "completed" && onNext && (
        <StepNextBar
          completedTitle="Assessment Run Completed"
          description="Threat modelling, attack execution, and vulnerability verification are complete. Review evidence and export findings."
          nextLabel="Next: Reports & Traces"
          onNext={onNext}
        />
      )}
    </div>
  );
}
