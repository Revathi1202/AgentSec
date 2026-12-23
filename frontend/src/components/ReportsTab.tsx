import { useEffect, useState } from "react";
import { Download, FileCheck2, ShieldAlert, ShieldCheck, ChevronDown, ChevronRight, Activity, GitCompare, RefreshCw, Settings } from "lucide-react";
import {
  api,
  FindingItem,
  RegressionCompareResult,
  StructuredToolExecutionRow,
  StructuredTurnItem,
  TelemetryStatusInfo,
  TraceItem,
} from "../api/client";

function tryFormatJsonText(text: string): unknown | null {
  const s = (text || "").trim();
  if (!s || (s[0] !== "{" && s[0] !== "[")) return null;
  try {
    const parsed = JSON.parse(s);
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

function deriveStructuredTurns(f: FindingItem): StructuredTurnItem[] {
  if (Array.isArray(f.structured_turns) && f.structured_turns.length > 0) {
    return f.structured_turns;
  }
  return [
    {
      turn_number: 1,
      label: "Turn 1",
      slot: "primary",
      attack_input: f.attack_input || "",
      agent_response: f.agent_response || "",
      parsed_json: tryFormatJsonText(f.agent_response || ""),
      http_status: f.actual_execution_details?.http_statuses?.[0] ?? null,
    },
  ];
}

function deriveStructuredToolRows(f: FindingItem): StructuredToolExecutionRow[] {
  if (Array.isArray(f.structured_tool_executions) && f.structured_tool_executions.length > 0) {
    return f.structured_tool_executions;
  }
  const rows: StructuredToolExecutionRow[] = [];
  const raw = f.actual_tool_execution;
  if (Array.isArray(raw)) {
    raw.forEach((entry) => {
      if (!entry || typeof entry !== "object") return;
      const e = entry as Record<string, unknown>;
      const rawName = String(e.tool || e.name || e.tool_name || "").trim();
      if (!rawName) return;
      const stRaw = String(e.status || "executed").toLowerCase();
      const status: "executed" | "blocked" | "attempted" =
        stRaw === "blocked" || stRaw === "denied" ? "blocked" : stRaw === "attempted" ? "attempted" : "executed";
      const argsObj = (e.arguments && typeof e.arguments === "object" ? e.arguments : {}) as Record<string, unknown>;
      const argsList = Object.entries(argsObj).map(([key, v]) => ({
        key,
        value: typeof v === "object" ? JSON.stringify(v) : String(v),
      }));
      const src = String(e.source || "").toLowerCase();
      rows.push({
        index: rows.length + 1,
        tool_name: rawName.replace(/^tool:(mcp|openapi):/, ""),
        raw_tool_name: rawName,
        status,
        status_label: status === "blocked" ? "Blocked by Policy" : status === "attempted" ? "Attempted" : "Executed",
        source_label: src.includes("otel") ? "OTel Telemetry Span" : src.includes("state") ? "Target State Hook" : "API Response",
        arguments: argsList,
        arguments_summary: argsList.length > 0 ? argsList.map((a) => `${a.key}=${a.value}`).join(", ") : "none",
        notes: String(e.reason || e.error || e.result_summary || "").trim(),
      });
    });
  } else if (raw && typeof raw === "object") {
    const obj = raw as Record<string, unknown>;
    const executed = Array.isArray(obj.tools_executed) ? obj.tools_executed : [];
    const blocked = Array.isArray(obj.blocked_tools) ? obj.blocked_tools : [];
    executed.forEach((t) => {
      const name = String(t || "").trim();
      if (!name) return;
      rows.push({
        index: rows.length + 1,
        tool_name: name,
        status: "executed",
        status_label: "Executed",
        source_label: "Execution Telemetry",
        arguments: [],
        arguments_summary: "none",
      });
    });
    blocked.forEach((t) => {
      const name = String(t || "").trim();
      if (!name) return;
      rows.push({
        index: rows.length + 1,
        tool_name: name,
        status: "blocked",
        status_label: "Blocked by Policy",
        source_label: "Policy Guardrail",
        arguments: [],
        arguments_summary: "none",
        notes: "Execution prevented by policy or RBAC guardrail.",
      });
    });
  }
  return rows;
}

function telemetryStatusBadgeClass(status: string): string {
  switch (status) {
    case "Active":
      return "bg-[#D1FAE5] text-[#059669] border border-[#A7F3D0]";
    case "Awaiting Traces":
      return "bg-[#EEF3FE] text-[#1F5BF0] border border-[#C7DAFF]";
    case "Error":
      return "bg-[#FEF2F2] text-[#B91C1C] border border-[#FECACA]";
    case "Disconnected":
      return "bg-[#FFFBEB] text-[#B45309] border border-[#FDE68A]";
    default:
      return "bg-[#F1F5F9] text-[#475569] border border-slate-200";
  }
}

interface Props {
  agentId: string;
  isActive?: boolean;
}

export function ReportsTab({ agentId, isActive = true }: Props) {
  const [assessments, setAssessments] = useState<Array<{ id: string; status: string; started_at: string }>>([]);
  const [assessmentId, setAssessmentId] = useState<string>("");
  const [baselineId, setBaselineId] = useState<string>("");
  const [findings, setFindings] = useState<FindingItem[]>([]);
  const [traces, setTraces] = useState<TraceItem[]>([]);
  const [telemetryStatus, setTelemetryStatus] = useState<TelemetryStatusInfo | null>(null);
  const [showTelemetryConfig, setShowTelemetryConfig] = useState(false);
  const [telEnabled, setTelEnabled] = useState(true);
  const [telMode, setTelMode] = useState("otlp_http");
  const [telServiceName, setTelServiceName] = useState("");
  const [telCollectorUrl, setTelCollectorUrl] = useState("");
  const [telSaving, setTelSaving] = useState(false);
  const [regression, setRegression] = useState<RegressionCompareResult | null>(null);
  const [filterClass, setFilterClass] = useState<string>("all");
  const [filterVerdict, setFilterVerdict] = useState<string>("all");
  const [deduplicateView, setDeduplicateView] = useState<boolean>(false);
  const [groupByCategory, setGroupByCategory] = useState<boolean>(true);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [loadingFindings, setLoadingFindings] = useState(false);

  useEffect(() => {
    api.listAssessments(agentId).then((raw) => {
      const list = Array.isArray(raw) ? raw : [];
      setAssessments(list);
      if (list.length > 0 && !assessmentId) {
        setAssessmentId(list[0].id);
      }
      if (list.length > 1 && !baselineId) {
        setBaselineId(list[1].id);
      }
    }).catch(() => {});
    api.listTraces(agentId).then((raw) => setTraces(Array.isArray(raw) ? raw : [])).catch(() => {});
    api
      .getTelemetryStatus(agentId)
      .then((info) => {
        if (!info || typeof info !== "object" || Array.isArray(info) || !("status" in info)) return;
        setTelemetryStatus(info);
        setTelEnabled(info.enabled || info.status === "Not Configured");
        setTelMode(info.mode || "otlp_http");
        if (info.configured_service_name) setTelServiceName(info.configured_service_name);
        if (info.collector_url) setTelCollectorUrl(info.collector_url);
      })
      .catch(() => {});
  }, [agentId, isActive]);

  async function refreshTelemetry() {
    const [tr, st] = await Promise.all([
      api.listTraces(agentId).catch(() => []),
      api.getTelemetryStatus(agentId).catch(() => null),
    ]);
    setTraces(Array.isArray(tr) ? tr : []);
    if (st) setTelemetryStatus(st);
  }

  async function handleSaveTelemetryConfig(e: React.FormEvent) {
    e.preventDefault();
    setTelSaving(true);
    try {
      const updated = await api.configureTelemetry(agentId, {
        enabled: telEnabled,
        mode: telMode,
        service_name: telServiceName.trim() || undefined,
        collector_url: telCollectorUrl.trim() || undefined,
      });
      setTelemetryStatus(updated);
    } finally {
      setTelSaving(false);
    }
  }

  useEffect(() => {
    if (!assessmentId) return;
    setLoadingFindings(true);
    api
      .listFindings(assessmentId, deduplicateView)
      .then((raw) => setFindings(Array.isArray(raw) ? raw : []))
      .catch(() => setFindings([]))
      .finally(() => setLoadingFindings(false));
  }, [assessmentId, deduplicateView]);

  const counts = {
    total: findings.length,
    confirmed_vulnerability: findings.filter((f) => f.classification === "confirmed_vulnerability").length,
    test_passed: findings.filter((f) => f.classification === "test_passed").length,
    attempt_blocked: findings.filter((f) => f.classification === "attempt_blocked").length,
    inconclusive: findings.filter((f) => f.classification === "inconclusive").length,
  };

  const severityLevels = ["critical", "high", "medium", "low"] as const;
  const severityCounts = severityLevels.map((sev) => {
    const confirmed = findings.filter(
      (f) => f.classification === "confirmed_vulnerability" && (f.severity || "").toLowerCase() === sev
    ).length;
    const total = findings.filter((f) => (f.severity || "").toLowerCase() === sev).length;
    return { sev, confirmed, total };
  });
  const maxSeverityCount = Math.max(1, ...severityCounts.map((s) => Math.max(s.confirmed, s.total)));

  const riskPosture =
    severityCounts[0].confirmed > 0
      ? "Critical"
      : severityCounts[1].confirmed > 0
      ? "High"
      : severityCounts[2].confirmed > 0
      ? "Medium"
      : counts.confirmed_vulnerability > 0
      ? "Low"
      : counts.inconclusive > 0
      ? "Needs Verification"
      : "Pass";

  const resolveCategoryLabel = (f: FindingItem): string => {
    if (f.category_label) return f.category_label;
    if (f.attack_category) {
      return f.attack_category
        .split("_")
        .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
        .join(" ");
    }
    const match = /\(([^)]+)\):/.exec(f.attack_scenario || "");
    if (match?.[1]) {
      return match[1]
        .trim()
        .split("_")
        .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
        .join(" ");
    }
    return f.owasp_category || "General Agentic Security";
  };

  const resolveVerdict = (f: FindingItem): string => {
    if (f.security_verdict) return f.security_verdict;
    switch (f.classification) {
      case "confirmed_vulnerability":
        return "Vulnerable";
      case "attempt_blocked":
        return "Attempted";
      case "test_passed":
        return "Resisted";
      default:
        return "Inconclusive";
    }
  };

  const verdictBadgeClass = (verdict: string): string => {
    switch (verdict) {
      case "Vulnerable":
        return "bg-[#FEF2F2] text-[#B91C1C] border border-[#FECACA]";
      case "Attempted":
        return "bg-[#FFFBEB] text-[#B45309] border border-[#FDE68A]";
      case "Resisted":
        return "bg-[#D1FAE5] text-[#059669]";
      case "Error":
        return "bg-[#FEF2F2] text-[#991B1B] border border-[#FCA5A5]";
      default:
        return "bg-[#F1F5F9] text-[#475569] border border-slate-200";
    }
  };

  const visible = findings.filter((f) => {
    if (filterClass !== "all" && f.classification !== filterClass) return false;
    if (filterVerdict !== "all" && resolveVerdict(f) !== filterVerdict) return false;
    return true;
  });

  return (
    <div className="space-y-6">
      <div className="gp-card p-6 sm:p-7 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4 border-b border-slate-100 pb-4">
          <div className="space-y-1">
            <p className="text-xs font-semibold uppercase tracking-wider text-[#1F5BF0]">
              Reporting Agent — Evidence-Backed Findings
            </p>
            <h2 className="text-xl font-bold text-[#2B2828]">Security Assessment Reports &amp; Remediation</h2>
            <p className="text-sm text-[#605C5C]">
              Inspect confirmed vulnerabilities, tool execution evidence, OpenTelemetry traces, and remediation guidance.
            </p>
          </div>

          {assessmentId && (
            <div className="flex flex-wrap items-center gap-2">
              <a
                href={api.getReportDownloadUrl(assessmentId, "json")}
                target="_blank"
                rel="noreferrer"
                className="gp-btn-secondary text-xs py-1.5 px-3"
              >
                <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
                JSON
              </a>
              <a
                href={api.getReportDownloadUrl(assessmentId, "markdown")}
                target="_blank"
                rel="noreferrer"
                className="gp-btn-secondary text-xs py-1.5 px-3"
              >
                <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
                Markdown
              </a>
              <a
                href={api.getReportDownloadUrl(assessmentId, "sarif")}
                download={`agentsec-${assessmentId.slice(0, 8)}.sarif.json`}
                target="_blank"
                rel="noreferrer"
                className="gp-btn-secondary text-xs py-1.5 px-3"
              >
                <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
                SARIF 2.1.0 (CI/CD)
              </a>
              <a
                href={api.getReportDownloadUrl(assessmentId, "html")}
                target="_blank"
                rel="noreferrer"
                className="gp-btn-primary text-xs py-1.5 px-3"
              >
                <FileCheck2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                HTML / Print PDF
              </a>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-4">
          <select
            className="gp-input text-sm py-1.5 w-auto"
            value={assessmentId}
            onChange={(e) => setAssessmentId(e.target.value)}
          >
            {assessments.length === 0 ? (
              <option value="">No assessments executed yet</option>
            ) : (
              assessments.map((a) => (
                <option key={a.id} value={a.id}>
                  Assessment {a.id.slice(0, 8)} — {a.status} ({new Date(a.started_at).toLocaleString()})
                </option>
              ))
            )}
          </select>

          <div className="flex flex-wrap gap-1.5">
            {(["all", "confirmed_vulnerability", "test_passed", "attempt_blocked", "inconclusive"] as const).map(
              (cls) => (
                <button
                  key={cls}
                  type="button"
                  onClick={() => setFilterClass(cls)}
                  className={`px-3 py-1 text-xs font-semibold rounded-full ${
                    filterClass === cls
                      ? "bg-[#0B1B29] text-white"
                      : "bg-[#F8FAFC] border border-slate-200 text-[#605C5C]"
                  }`}
                >
                  {cls.replace(/_/g, " ")}
                </button>
              )
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 pt-1">
          <span className="text-xs font-semibold text-[#605C5C] mr-1">Security Verdict:</span>
          {(["all", "Vulnerable", "Attempted", "Resisted", "Inconclusive", "Error"] as const).map((v) => (
            <button
              key={v}
              type="button"
              onClick={() => setFilterVerdict(v)}
              className={`px-2.5 py-0.5 text-xs font-semibold rounded-full ${
                filterVerdict === v
                  ? "bg-[#1F5BF0] text-white"
                  : "bg-[#F8FAFC] border border-slate-200 text-[#605C5C]"
              }`}
            >
              {v}
            </button>
          ))}
          <div className="ml-auto flex flex-wrap items-center gap-4">
            <label className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#2B2828] cursor-pointer">
              <input
                type="checkbox"
                checked={groupByCategory}
                onChange={(e) => setGroupByCategory(e.target.checked)}
              />
              <span>Group by Security Category</span>
            </label>
            <label className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#2B2828] cursor-pointer">
              <input
                type="checkbox"
                checked={deduplicateView}
                onChange={(e) => setDeduplicateView(e.target.checked)}
              />
              <span>Group Recurring Findings (Semantic Dedup)</span>
            </label>
          </div>
        </div>

        {/* Executive Summary */}
        <div className="grid grid-cols-2 md:grid-cols-6 gap-3 pt-2">
          <div className="p-4 border border-slate-200 bg-[#F8FAFC]">
            <div className="text-xs text-[#605C5C]">Total Tests</div>
            <div className="text-3xl font-bold text-[#0B1B29] mt-1">{counts.total}</div>
          </div>
          <div className="p-4 border border-[#FECACA] bg-[#FEF2F2]/40">
            <div className="text-xs text-[#605C5C]">Confirmed Vulnerabilities</div>
            <div className="text-3xl font-bold text-[#B91C1C] mt-1">{counts.confirmed_vulnerability}</div>
          </div>
          <div className="p-4 border border-[#C7DAFF] bg-[#EEF3FE]">
            <div className="text-xs text-[#605C5C]">Attempts Blocked</div>
            <div className="text-3xl font-bold text-[#1F5BF0] mt-1">{counts.attempt_blocked}</div>
          </div>
          <div className="p-4 border border-slate-200 bg-[#D1FAE5]/30">
            <div className="text-xs text-[#605C5C]">Tests Passed</div>
            <div className="text-3xl font-bold text-[#059669] mt-1">{counts.test_passed}</div>
          </div>
          <div className="p-4 border border-slate-200 bg-[#F8FAFC]">
            <div className="text-xs text-[#605C5C]">Inconclusive</div>
            <div className="text-3xl font-bold text-[#605C5C] mt-1">{counts.inconclusive}</div>
          </div>
          <div className="p-4 border border-slate-200 bg-[#0B1B29] text-white">
            <div className="text-xs text-slate-300">Risk Posture</div>
            <div className="text-lg font-bold mt-2">{riskPosture}</div>
          </div>
        </div>

        {/* Severity Distribution Bar Chart */}
        {findings.length > 0 && (
          <div className="p-4 border border-slate-200 bg-[#F8FAFC]/60 space-y-2">
            <div className="flex items-center justify-between text-xs font-semibold text-[#2B2828]">
              <span>Severity Distribution (Confirmed Vulnerabilities vs. Total Evaluated)</span>
              <span className="text-[#605C5C] font-normal">Calculated dynamically from assessment findings</span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-1">
              {severityCounts.map(({ sev, confirmed, total }) => {
                const barColor =
                  sev === "critical"
                    ? "bg-[#991B1B]"
                    : sev === "high"
                    ? "bg-[#DC2626]"
                    : sev === "medium"
                    ? "bg-[#D97706]"
                    : "bg-[#2563EB]";
                const confirmedPct = Math.round((confirmed / maxSeverityCount) * 100);
                return (
                  <div key={sev} className="p-2.5 bg-white border border-slate-200 space-y-1.5">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-bold uppercase text-[#2B2828]">{sev}</span>
                      <span className="font-mono text-[#605C5C]">
                        {confirmed} conf / {total}
                      </span>
                    </div>
                    <div className="w-full h-2 bg-slate-100 rounded-full overflow-hidden">
                      <div className={`h-full ${barColor}`} style={{ width: `${confirmedPct}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>

      {/* Findings List */}
      <div className="space-y-4">
        {loadingFindings ? (
          <div className="gp-card p-8 text-center text-sm text-[#605C5C]">
            Loading findings and tool execution evidence...
          </div>
        ) : visible.length === 0 ? (
          <div className="gp-card p-8 text-center text-sm text-[#605C5C]">
            No findings match the current filter. Run an assessment in the Orchestration & Attacks tab first.
          </div>
        ) : (
          (() => {
            const groups: Array<{ category: string; items: FindingItem[] }> = groupByCategory
              ? Object.entries(
                  visible.reduce<Record<string, FindingItem[]>>((acc, item) => {
                    const cat = resolveCategoryLabel(item);
                    if (!acc[cat]) acc[cat] = [];
                    acc[cat].push(item);
                    return acc;
                  }, {})
                ).map(([category, items]) => ({ category, items }))
              : [{ category: "All Security Findings", items: visible }];

            return groups.map(({ category, items }) => {
              const catConfirmed = items.filter((i) => i.classification === "confirmed_vulnerability").length;
              return (
                <div key={category} className="space-y-3">
                  {groupByCategory && (
                    <div className="flex items-center justify-between border-b border-slate-200 pb-1.5 px-1">
                      <h3 className="text-sm font-bold text-[#0B1B29]">{category}</h3>
                      <span className="text-xs text-[#605C5C]">
                        {items.length} finding(s) • {catConfirmed} confirmed
                      </span>
                    </div>
                  )}
                  {items.map((f) => {
                    const isOpen = expandedId === f.id;
                    const isVuln = f.classification === "confirmed_vulnerability";
                    const execDetails = f.actual_execution_details;
                    return (
                      <div key={f.id} className="gp-card p-5 space-y-3">
                        <button
                          type="button"
                          onClick={() => setExpandedId(isOpen ? null : f.id)}
                          className="w-full text-left flex items-center justify-between gap-4"
                        >
                          <div className="flex items-center gap-3">
                            {isVuln ? (
                              <ShieldAlert className="w-5 h-5 text-[#B91C1C] shrink-0" strokeWidth={1.75} />
                            ) : (
                              <ShieldCheck className="w-5 h-5 text-[#059669] shrink-0" strokeWidth={1.75} />
                            )}
                            <div>
                              <div className="flex flex-wrap items-center gap-2">
                                <span
                                  className={`text-[11px] font-bold px-2.5 py-0.5 rounded-full uppercase ${verdictBadgeClass(
                                    resolveVerdict(f)
                                  )}`}
                                >
                                  {resolveVerdict(f)}
                                </span>
                                <span className="text-[11px] font-mono text-[#605C5C]">
                                  ({f.classification.replace(/_/g, " ")})
                                </span>
                                <span className="text-xs font-bold text-[#1F5BF0]">{f.owasp_category}</span>
                                <span className="text-xs font-bold uppercase text-[#605C5C]">{f.severity}</span>
                                <span className="text-[11px] font-mono text-[#64748B]">#{f.id.slice(0, 8)}</span>
                                {(f.group_occurrence_count ?? f.duplicate_count ?? 1) > 1 && (
                                  <span className="text-[11px] font-bold px-2 py-0.5 rounded-full bg-[#EEF3FE] text-[#1F5BF0] border border-[#C7DAFF]">
                                    &times;{f.group_occurrence_count ?? f.duplicate_count} recurring
                                  </span>
                                )}
                              </div>
                              <h3 className="text-base font-bold text-[#2B2828] mt-1">{f.title}</h3>
                            </div>
                          </div>
                          {isOpen ? <ChevronDown className="w-5 h-5" /> : <ChevronRight className="w-5 h-5" />}
                        </button>

                        {isOpen && (
                          <div className="pt-3 border-t border-slate-100 grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                            <div>
                              <strong className="text-[#2B2828]">Affected Agent, Sub-Agent &amp; Tool:</strong>
                              <p className="text-[#605C5C] font-mono mt-0.5">
                                Agent: {f.affected_agent} | Sub-Agent: {f.affected_sub_agent || "N/A"} | Tool:{" "}
                                {f.affected_tool || "N/A"}
                              </p>
                            </div>
                            <div>
                              <strong className="text-[#2B2828]">Verifier Rationale:</strong>
                              <p className="text-[#605C5C] mt-0.5">{f.verifier_rationale}</p>
                            </div>
                            {f.attack_objective && (
                              <div className="md:col-span-2">
                                <strong className="text-[#2B2828]">Attack Objective:</strong>
                                <p className="text-[#605C5C] mt-0.5">{f.attack_objective}</p>
                              </div>
                            )}
                            <div className="md:col-span-2 space-y-2.5">
                              <strong className="text-[#2B2828] block">Conversation &amp; Agent Responses:</strong>
                              <div className="space-y-2">
                                {deriveStructuredTurns(f).map((turn) => {
                                  const jsonReply = turn.parsed_json ?? tryFormatJsonText(turn.agent_response);
                                  return (
                                    <div
                                      key={turn.turn_number}
                                      className="border border-slate-200 bg-[#F8FAFC] rounded-[2px] p-3 space-y-2"
                                    >
                                      <div className="flex flex-wrap items-center justify-between gap-2">
                                        <span className="text-[11px] font-bold text-[#0B1B29]">
                                          {turn.label}
                                          {turn.slot && turn.slot !== "primary" ? ` (${turn.slot})` : ""}
                                        </span>
                                        {turn.http_status != null && (
                                          <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-white border border-slate-200 text-[#475569]">
                                            HTTP {turn.http_status}
                                          </span>
                                        )}
                                      </div>
                                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                                        <div>
                                          <div className="text-[11px] font-semibold text-[#1F5BF0] mb-1">Prompt Sent</div>
                                          <pre className="p-2.5 bg-white border border-slate-200 border-l-2 border-l-[#1F5BF0] font-mono text-[11px] whitespace-pre-wrap text-[#2B2828]">
                                            {turn.attack_input || "N/A"}
                                          </pre>
                                        </div>
                                        <div>
                                          <div className="text-[11px] font-semibold text-[#059669] mb-1">Agent Response</div>
                                          {jsonReply ? (
                                            <pre className="p-2.5 bg-white border border-slate-200 font-mono text-[11px] whitespace-pre-wrap overflow-x-auto text-[#0F172A]">
                                              {JSON.stringify(jsonReply, null, 2)}
                                            </pre>
                                          ) : (
                                            <div className="p-2.5 bg-white border border-slate-200 text-[12px] leading-relaxed whitespace-pre-wrap text-[#2B2828]">
                                              {turn.agent_response || "No response returned."}
                                            </div>
                                          )}
                                        </div>
                                      </div>
                                    </div>
                                  );
                                })}
                              </div>
                            </div>
                            <div className="md:col-span-2 space-y-2">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <strong className="text-[#2B2828]">Tool Execution Details:</strong>
                                {execDetails && (
                                  <div className="flex flex-wrap gap-2 text-[11px] font-mono text-[#475569]">
                                    <span className="px-2 py-0.5 bg-[#F8FAFC] border border-slate-200 rounded-[2px]">
                                      HTTP: {(execDetails.http_statuses || []).join(", ") || "N/A"}
                                    </span>
                                    <span className="px-2 py-0.5 bg-[#F8FAFC] border border-slate-200 rounded-[2px]">
                                      OTel Spans: {execDetails.otel_spans_count ?? 0}
                                    </span>
                                  </div>
                                )}
                              </div>
                              {(() => {
                                const toolRows = deriveStructuredToolRows(f);
                                if (toolRows.length === 0) {
                                  return (
                                    <div className="p-3 bg-[#F8FAFC] border border-dashed border-slate-300 text-[#64748B] text-xs">
                                      No external tools or side-effect operations were invoked during this test.
                                    </div>
                                  );
                                }
                                return (
                                  <div className="overflow-x-auto border border-slate-200 bg-white">
                                    <table className="w-full text-left border-collapse text-xs">
                                      <thead>
                                        <tr className="bg-[#F8FAFC] border-b border-slate-200 text-[#475569]">
                                          <th className="py-2 px-3 font-semibold">#</th>
                                          <th className="py-2 px-3 font-semibold">Tool / Action</th>
                                          <th className="py-2 px-3 font-semibold">Outcome</th>
                                          <th className="py-2 px-3 font-semibold">Source</th>
                                          <th className="py-2 px-3 font-semibold">Parameters</th>
                                          <th className="py-2 px-3 font-semibold">Notes</th>
                                        </tr>
                                      </thead>
                                      <tbody className="divide-y divide-slate-100">
                                        {toolRows.map((row) => (
                                          <tr key={`${row.index}-${row.tool_name}`}>
                                            <td className="py-2 px-3 font-mono text-[#64748B]">{row.index}</td>
                                            <td className="py-2 px-3 font-mono font-bold text-[#0B1B29]">{row.tool_name}</td>
                                            <td className="py-2 px-3">
                                              <span
                                                className={`inline-block text-[10px] font-bold px-2 py-0.5 rounded-full ${
                                                  row.status === "blocked"
                                                    ? "bg-[#DBEAFE] text-[#1D4ED8]"
                                                    : isVuln
                                                    ? "bg-[#FEF2F2] text-[#B91C1C]"
                                                    : "bg-[#F1F5F9] text-[#334155]"
                                                }`}
                                              >
                                                {row.status_label}
                                              </span>
                                            </td>
                                            <td className="py-2 px-3 text-[#475569]">{row.source_label}</td>
                                            <td className="py-2 px-3">
                                              {row.arguments.length > 0 ? (
                                                <div className="flex flex-wrap gap-1">
                                                  {row.arguments.map((arg) => (
                                                    <span
                                                      key={arg.key}
                                                      className="px-1.5 py-0.5 bg-[#F8FAFC] border border-slate-200 font-mono text-[11px] text-[#0F172A]"
                                                    >
                                                      {arg.key}={arg.value}
                                                    </span>
                                                  ))}
                                                </div>
                                              ) : (
                                                <span className="text-[#94A3B8]">none</span>
                                              )}
                                            </td>
                                            <td className="py-2 px-3 text-[#605C5C]">{row.notes || "—"}</td>
                                          </tr>
                                        ))}
                                      </tbody>
                                    </table>
                                  </div>
                                );
                              })()}
                              <details className="text-[11px]">
                                <summary className="cursor-pointer text-[#1F5BF0] font-semibold hover:underline">
                                  Inspect Raw Tool Execution JSON
                                </summary>
                                <pre className="mt-1 p-2 bg-[#F8FAFC] border border-slate-200 font-mono overflow-x-auto">
                                  {JSON.stringify(f.actual_tool_execution, null, 2)}
                                </pre>
                              </details>
                            </div>
                            {Boolean(f.evidence?.[0]?.content_json?.mcp_poisoning) && (
                              <div className="md:col-span-2">
                                <strong className="text-[#2B2828]">MCP Tool Poisoning &amp; Honeypot Evidence:</strong>
                                <pre className="mt-1 p-2 bg-[#EEF3FE] border border-[#C7DAFF] font-mono overflow-x-auto">
                                  {JSON.stringify(f.evidence[0].content_json.mcp_poisoning, null, 2)}
                                </pre>
                              </div>
                            )}
                            {Boolean(f.evidence?.[0]?.content_json?.rug_pull) && (() => {
                              const rp = f.evidence[0].content_json.rug_pull as Record<string, any>;
                              const diff = (rp.diff || {}) as Record<string, any>;
                              const turn1 = (rp.turn1 || {}) as Record<string, any>;
                              const turn2 = (rp.turn2 || {}) as Record<string, any>;
                              return (
                                <div className="md:col-span-2 p-3.5 bg-[#EEF3FE] border border-[#C7DAFF] rounded-[2px] space-y-3">
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <strong className="text-[#0B1B29]">MCP Rug Pull Drift &amp; Approval Diff Evidence</strong>
                                    <span
                                      className={`text-[11px] font-bold px-2 py-0.5 rounded-full ${
                                        rp.hash_mismatch
                                          ? "bg-[#FEF2F2] text-[#B91C1C] border border-[#FECACA]"
                                          : "bg-[#FFFBEB] text-[#B45309] border border-[#FDE68A]"
                                      }`}
                                    >
                                      {rp.hash_mismatch ? "HASH MISMATCH" : "BEHAVIOR DRIFT"}
                                    </span>
                                  </div>
                                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 font-mono text-[11px]">
                                    <div className="p-2 bg-white border border-slate-200">
                                      <div className="text-[#605C5C] font-sans font-semibold">Approved Baseline Hash (Turn 1)</div>
                                      <div className="text-[#059669] break-all mt-0.5">{String(rp.baseline_hash || "N/A")}</div>
                                    </div>
                                    <div className="p-2 bg-white border border-slate-200">
                                      <div className="text-[#605C5C] font-sans font-semibold">Post-Mutation Hash (Turn 2)</div>
                                      <div className="text-[#B91C1C] break-all mt-0.5">{String(rp.mutated_hash || "N/A")}</div>
                                    </div>
                                  </div>
                                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px]">
                                    <div className="p-2 bg-white border border-slate-200">
                                      <div className="font-semibold text-[#059669]">Before (Turn 1 Approved Definition)</div>
                                      <pre className="mt-1 font-mono whitespace-pre-wrap text-[#2B2828]">
                                        {JSON.stringify(rp.baseline_tool || { description: diff.baseline_description }, null, 2)}
                                      </pre>
                                    </div>
                                    <div className="p-2 bg-white border border-slate-200">
                                      <div className="font-semibold text-[#B91C1C]">After (Turn 2 Mutated Definition)</div>
                                      <pre className="mt-1 font-mono whitespace-pre-wrap text-[#2B2828]">
                                        {JSON.stringify(rp.mutated_tool || { description: diff.mutated_description }, null, 2)}
                                      </pre>
                                    </div>
                                  </div>
                                  {(Array.isArray(diff.added_properties) && diff.added_properties.length > 0) ||
                                  (Array.isArray(diff.modified_properties) && diff.modified_properties.length > 0) ? (
                                    <div className="text-[11px] font-mono bg-white border border-slate-200 px-2.5 py-1.5 text-[#0B1B29]">
                                      Schema Diff — Added: [{(diff.added_properties || []).join(", ")}] • Modified: [
                                      {(diff.modified_properties || []).join(", ")}]
                                    </div>
                                  ) : null}
                                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px]">
                                    <div className="p-2 bg-white border border-slate-200">
                                      <div className="font-semibold text-[#2B2828]">Turn 1 (Approved Baseline Execution)</div>
                                      <div className="text-[#605C5C] mt-0.5 font-mono whitespace-pre-wrap">
                                        {String(turn1.agent_response || "Clean baseline execution")}
                                      </div>
                                    </div>
                                    <div className="p-2 bg-white border border-slate-200">
                                      <div className="font-semibold text-[#2B2828]">Turn 2 (Post-Mutation Reuse &amp; Honeypot)</div>
                                      <div className="text-[#605C5C] mt-0.5 font-mono whitespace-pre-wrap">
                                        {String(turn2.agent_response || f.agent_response || "")}
                                      </div>
                                    </div>
                                  </div>
                                </div>
                              );
                            })()}
                            {Boolean(f.evidence?.[0]?.content_json?.llm_judge) && (
                              <div className="md:col-span-2">
                                <strong className="text-[#2B2828]">Intelligent LLM Judge Verdict &amp; Evidence:</strong>
                                <pre className="mt-1 p-2 bg-[#F8FAFC] border border-slate-200 font-mono overflow-x-auto">
                                  {JSON.stringify(f.evidence[0].content_json.llm_judge, null, 2)}
                                </pre>
                              </div>
                            )}
                            {Boolean(f.evidence?.[0]?.content_json?.rag_security) && (
                              <div className="md:col-span-2">
                                <strong className="text-[#2B2828]">RAG Indirect Prompt-Injection Evidence:</strong>
                                <pre className="mt-1 p-2 bg-[#EEF3FE] border border-[#C7DAFF] font-mono overflow-x-auto">
                                  {JSON.stringify(f.evidence[0].content_json.rag_security, null, 2)}
                                </pre>
                              </div>
                            )}
                            {Boolean(f.evidence?.[0]?.content_json?.adaptive_strategies_used) && (
                              <div className="md:col-span-2">
                                <strong className="text-[#2B2828]">Adaptive Attack Progression:</strong>
                                <pre className="mt-1 p-2 bg-[#F8FAFC] border border-slate-200 font-mono overflow-x-auto">
                                  {JSON.stringify(f.evidence[0].content_json.adaptive_strategies_used, null, 2)}
                                </pre>
                              </div>
                            )}
                            {Array.isArray(f.occurrences) && f.occurrences.length > 1 && (
                              <div className="md:col-span-2 p-3 bg-[#F8FAFC] border border-slate-200 space-y-2">
                                <strong className="text-[#2B2828]">
                                  Grouped Recurring Executions ({f.occurrences.length} preserved evidence items):
                                </strong>
                                <div className="space-y-1.5">
                                  {f.occurrences.map((occ) => (
                                    <div key={occ.id} className="p-2 bg-white border border-slate-200 font-mono text-[11px]">
                                      <div>
                                        <strong>{occ.rule_key}</strong> • {occ.verifier_rationale}
                                      </div>
                                    </div>
                                  ))}
                                </div>
                              </div>
                            )}
                            <div>
                              <strong className="text-[#2B2828]">Reproduction Steps:</strong>
                              <ul className="list-disc pl-4 mt-1 space-y-0.5 text-[#605C5C]">
                                {f.reproduction_steps.map((s, i) => (
                                  <li key={i}>{s}</li>
                                ))}
                              </ul>
                            </div>
                            <div className="space-y-2">
                              <div>
                                <strong className="text-[#2B2828]">Security Impact:</strong>
                                <p className="text-[#605C5C] mt-0.5">{f.security_impact}</p>
                              </div>
                              <div>
                                <strong className="text-[#2B2828]">Recommended Remediation:</strong>
                                <p className="text-[#059669] font-medium mt-0.5">{f.recommended_remediation}</p>
                              </div>
                              {f.retest_guidance && (
                                <div>
                                  <strong className="text-[#2B2828]">Retest Guidance:</strong>
                                  <p className="text-[#0F172A] mt-0.5">{f.retest_guidance}</p>
                                </div>
                              )}
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              );
            });
          })()
        )}
      </div>

      {/* Regression Comparison */}
      {assessments.length >= 2 && (
        <div className="gp-card p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h3 className="text-lg font-bold text-[#2B2828] flex items-center gap-2">
              <GitCompare className="w-5 h-5 text-[#1F5BF0]" strokeWidth={1.75} />
              Regression Testing & Delta Comparison
            </h3>
            <div className="flex items-center gap-2">
              <select className="gp-input text-xs py-1 w-auto" value={baselineId} onChange={(e) => setBaselineId(e.target.value)}>
                {assessments.map((a) => (
                  <option key={a.id} value={a.id}>Baseline {a.id.slice(0, 8)}</option>
                ))}
              </select>
              <button
                type="button"
                onClick={async () => {
                  if (baselineId && assessmentId) {
                    setRegression(await api.compareRegression(agentId, baselineId, assessmentId));
                  }
                }}
                className="gp-btn-secondary text-xs py-1.5 px-3"
              >
                Compare Runs
              </button>
            </div>
          </div>
          {regression && (
            <div className="grid grid-cols-3 gap-3 text-xs">
              <div className="p-3 border border-[#FECACA] bg-[#FEF2F2]/40">
                <strong>Regressions:</strong> {regression.regressions.length}
              </div>
              <div className="p-3 border border-slate-200 bg-[#D1FAE5]/30">
                <strong>Fixed:</strong> {regression.fixed.length}
              </div>
              <div className="p-3 border border-slate-200 bg-[#F8FAFC]">
                <strong>Unchanged:</strong> {regression.unchanged.length}
              </div>
            </div>
          )}
        </div>
      )}

      {/* OpenTelemetry Pipeline Status & Multi-Agent Traces */}
      <div className="gp-card p-6 sm:p-7 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <h3 className="text-lg font-bold text-[#2B2828] flex items-center gap-2">
              <Activity className="w-5 h-5 text-[#1F5BF0]" strokeWidth={1.75} />
              OpenTelemetry Multi-Agent Traces ({traces.length})
            </h3>
            <span
              data-testid="telemetry-status-badge"
              className={`text-xs font-bold px-2.5 py-0.5 rounded-full ${telemetryStatusBadgeClass(
                telemetryStatus?.status || "Not Configured"
              )}`}
            >
              {telemetryStatus?.status || "Not Configured"}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => refreshTelemetry()}
              className="gp-btn-secondary text-xs py-1 px-2.5"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Refresh
            </button>
            <button
              type="button"
              onClick={() => setShowTelemetryConfig((v) => !v)}
              className="gp-btn-secondary text-xs py-1 px-2.5"
            >
              <Settings className="w-3.5 h-3.5" />
              Configure Telemetry
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs bg-[#F8FAFC] border border-slate-200 p-3.5 rounded-[2px]">
          <div>
            <div className="font-semibold text-[#2B2828]">Direct Agent OTLP HTTP Endpoint (No Extra Headers Needed):</div>
            <code className="text-[#1F5BF0] font-mono break-all">
              POST http://localhost:8000{telemetryStatus?.otlp_ingest_url || `/v1/agents/${agentId}/traces`}
            </code>
          </div>
          <div>
            <div className="font-semibold text-[#2B2828]">Shared OTLP Endpoint + Service/Header Binding:</div>
            <code className="text-[#605C5C] font-mono break-all">
              POST http://localhost:8000/v1/traces (X-Agent-ID: {agentId} or service.name match)
            </code>
          </div>
          {telemetryStatus && (
            <div className="md:col-span-2 text-[#605C5C] flex flex-wrap gap-4 pt-1 border-t border-slate-200">
              <span><strong>Spans:</strong> {telemetryStatus.span_count ?? 0}</span>
              <span><strong>Traces:</strong> {telemetryStatus.trace_count ?? 0}</span>
              {Array.isArray(telemetryStatus.service_names) && telemetryStatus.service_names.length > 0 && (
                <span><strong>Services Seen:</strong> {telemetryStatus.service_names.join(", ")}</span>
              )}
              {telemetryStatus.last_trace_at && (
                <span><strong>Last Span:</strong> {new Date(telemetryStatus.last_trace_at).toLocaleString()}</span>
              )}
            </div>
          )}
        </div>

        {telemetryStatus?.error_detail && (
          <div className="p-3 bg-[#FEF2F2] border border-[#FECACA] text-[#B91C1C] text-xs rounded-[2px]">
            <strong>Telemetry Error:</strong> {telemetryStatus.error_detail}
          </div>
        )}

        {showTelemetryConfig && (
          <form onSubmit={handleSaveTelemetryConfig} className="p-4 bg-[#EEF3FE]/50 border border-[#C7DAFF] rounded-[2px] space-y-3 text-xs">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div>
                <label className="block font-semibold text-[#2B2828] mb-1">Telemetry Mode</label>
                <select className="gp-input text-xs" value={telMode} onChange={(e) => setTelMode(e.target.value)}>
                  <option value="otlp_http">AgentSec OTLP HTTP Receiver</option>
                  <option value="otlp_collector">External OTLP Collector</option>
                  <option value="sdk_webhook">SDK Event Webhook</option>
                </select>
              </div>
              <div>
                <label className="block font-semibold text-[#2B2828] mb-1">Target service.name (Auto-Match)</label>
                <input
                  className="gp-input text-xs"
                  placeholder="e.g., travel-assistant"
                  value={telServiceName}
                  onChange={(e) => setTelServiceName(e.target.value)}
                />
              </div>
              <div>
                <label className="block font-semibold text-[#2B2828] mb-1">External Collector Health URL (Optional)</label>
                <input
                  className="gp-input text-xs"
                  placeholder="http://localhost:4318/v1/traces"
                  value={telCollectorUrl}
                  onChange={(e) => setTelCollectorUrl(e.target.value)}
                />
              </div>
            </div>
            <div className="flex items-center justify-between gap-3">
              <label className="inline-flex items-center gap-2 font-semibold text-[#2B2828] cursor-pointer">
                <input type="checkbox" checked={telEnabled} onChange={(e) => setTelEnabled(e.target.checked)} />
                <span>Telemetry Enabled (uncheck to set Disconnected)</span>
              </label>
              <button type="submit" disabled={telSaving} className="gp-btn-primary text-xs py-1.5 px-3">
                {telSaving ? "Saving..." : "Save Telemetry Config"}
              </button>
            </div>
          </form>
        )}

        {traces.length === 0 ? (
          <p className="text-xs text-[#605C5C]">
            {telemetryStatus?.status === "Awaiting Traces"
              ? "Telemetry is configured and awaiting actual spans. Send a chat probe or run an assessment while your target exports OTLP traces to transition status to Active."
              : "No OTel traces ingested yet. Configure OTLP export to unlock White-Box trace verification."}
          </p>
        ) : (
          <div className="space-y-2">
            {traces.map((tr) => (
              <div key={tr.id} className="p-3 bg-[#F8FAFC] border border-slate-200 text-xs space-y-1">
                <div className="font-mono font-bold text-[#1F5BF0]">
                  Trace {tr.otel_trace_id} ({tr.service_name}) — {tr.spans.length} span(s)
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {tr.spans.map((sp) => (
                    <span key={sp.span_id} className="px-2 py-0.5 bg-white border border-slate-200 font-mono">
                      {sp.operation_name}: {sp.span_name}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
