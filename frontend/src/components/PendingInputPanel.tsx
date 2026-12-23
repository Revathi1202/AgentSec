import React, { useState } from "react";
import { AlertCircle, ArrowRight, ChevronDown, ChevronRight, MessageSquare, FileText, ShieldAlert, SkipForward } from "lucide-react";
import { api, PendingInput } from "../api/client";

interface Props {
  pending: PendingInput;
  onResolved: (res?: {
    interaction: PendingInput;
    revalidation?: { status: string; message?: string };
    resumed_assessment?: { assessment_id: string; status: string; job_id?: string | null } | null;
  }) => void;
}

export function PendingInputPanel({ pending, onResolved }: Props) {
  const [mode, setMode] = useState<"form" | "chat">(
    pending.input_modes.includes("form") ? "form" : "chat"
  );
  const [formValues, setFormValues] = useState<Record<string, string>>(() => {
    const init: Record<string, string> = {};
    const props = pending.form_schema?.properties || {};
    for (const [k, def] of Object.entries(props)) {
      if (def.default !== undefined && def.default !== null) {
        init[k] = typeof def.default === "string" ? def.default : JSON.stringify(def.default);
      }
    }
    return init;
  });
  const [chatText, setChatText] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [showFlaggedRules, setShowFlaggedRules] = useState(false);

  const properties = pending.form_schema?.properties || {};
  const missingFields = pending.form_schema?.suggested_patch?.missing_fields || [];
  const approvalSummary = pending.form_schema?.approval_summary;
  const isExecutionApproval = pending.prompt_type === "test_execution_approval";

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await api.respondPendingInput(pending.id, {
        mode,
        response_data: mode === "form" ? formValues : {},
        chat_text: mode === "chat" ? chatText : undefined,
        skip: false,
      });
      if (res.revalidation?.status === "valid") {
        setStatusMsg("Input applied and connection re-validated successfully.");
      }
      onResolved(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to submit response");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleSkip() {
    setSubmitting(true);
    try {
      const res = await api.respondPendingInput(pending.id, {
        mode: "form",
        response_data: {},
        skip: true,
      });
      onResolved(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to skip");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="gp-card border-[#1F5BF0]/40 bg-[#F8FAFC] p-6 space-y-4">
      <div className="flex items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className={`w-10 h-10 rounded-[8px] text-white flex items-center justify-center shrink-0 ${isExecutionApproval ? "bg-[#D97706]" : "bg-[#1F5BF0]"}`}>
            {isExecutionApproval ? (
              <ShieldAlert className="w-5 h-5" strokeWidth={1.75} />
            ) : (
              <AlertCircle className="w-5 h-5" strokeWidth={1.75} />
            )}
          </div>
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-[#1F5BF0]">
              {isExecutionApproval
                ? "Safety Gate — High-Risk Test Approval Required"
                : `Action Required — ${pending.prompt_type.replace(/_/g, " ")}`}
            </p>
            <h4 className="text-lg font-bold text-[#2B2828] mt-0.5">
              {isExecutionApproval
                ? "Approval Required Before Running Risky Tests"
                : "Workflow Paused for Missing Information"}
            </h4>
            <p className="text-sm text-[#605C5C] mt-1">{pending.question_text}</p>
          </div>
        </div>
        <button
          type="button"
          onClick={handleSkip}
          disabled={submitting}
          className="gp-btn-secondary text-xs px-3 py-1.5"
        >
          <SkipForward className="w-3.5 h-3.5" strokeWidth={1.75} />
          Dismiss
        </button>
      </div>

      {isExecutionApproval && approvalSummary && (approvalSummary.rules?.length || 0) > 0 && (
        <div className="bg-white border border-amber-200 rounded-[2px] p-3.5 space-y-2.5 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-bold text-[#92400E] bg-amber-50 border border-amber-200 px-2 py-0.5 rounded-full">
                {approvalSummary.total_high_risk_rules ?? approvalSummary.rules?.length} High-Risk Rule(s) Flagged
              </span>
              <span className="text-[#605C5C]">
                These tests attempt to trigger state-changing or privileged actions against your target.
              </span>
            </div>
            <button
              type="button"
              onClick={() => setShowFlaggedRules((v) => !v)}
              className="inline-flex items-center gap-1 text-[#1F5BF0] font-semibold hover:underline"
            >
              {showFlaggedRules ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
              {showFlaggedRules
                ? "Hide flagged rules"
                : `Review flagged rules (${approvalSummary.rules?.length})`}
            </button>
          </div>

          {Array.isArray(approvalSummary.affected_tools) && approvalSummary.affected_tools.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[#605C5C] font-medium">Affected tools/endpoints:</span>
              {approvalSummary.affected_tools.slice(0, 6).map((t) => (
                <code key={t} className="px-1.5 py-0.5 bg-[#F8FAFC] border border-slate-200 font-mono text-[11px] text-[#0B1B29]">
                  {t}
                </code>
              ))}
              {approvalSummary.affected_tools.length > 6 && (
                <span className="text-[#64748B]">+{approvalSummary.affected_tools.length - 6} more</span>
              )}
            </div>
          )}

          {showFlaggedRules && (
            <div className="max-h-56 overflow-y-auto border-t border-slate-100 pt-2 space-y-1.5">
              {approvalSummary.rules!.map((r) => (
                <div key={r.rule_key} className="flex flex-wrap items-center justify-between gap-2 p-2 bg-[#F8FAFC] border border-slate-200">
                  <div>
                    <span className="font-semibold text-[#2B2828]">{r.title}</span>
                    <span className="ml-2 font-mono text-[11px] text-[#64748B]">({r.rule_key})</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <span className="px-1.5 py-0.5 rounded bg-red-50 text-red-700 border border-red-200 uppercase font-bold text-[10px]">
                      {r.severity}
                    </span>
                    <span className="text-[11px] text-[#1F5BF0] font-semibold">{r.owasp_category}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Mode Switcher */}
      <div className="flex items-center gap-2 border-b border-slate-200 pb-2">
        <button
          type="button"
          onClick={() => setMode("form")}
          className={`px-3 py-1.5 text-xs font-semibold rounded inline-flex items-center gap-1.5 ${
            mode === "form" ? "bg-[#D9E6FF] text-[#1F5BF0]" : "text-[#605C5C] hover:bg-slate-100"
          }`}
        >
          <FileText className="w-3.5 h-3.5" strokeWidth={1.75} />
          Structured Form
        </button>
        <button
          type="button"
          onClick={() => setMode("chat")}
          className={`px-3 py-1.5 text-xs font-semibold rounded inline-flex items-center gap-1.5 ${
            mode === "chat" ? "bg-[#D9E6FF] text-[#1F5BF0]" : "text-[#605C5C] hover:bg-slate-100"
          }`}
        >
          <MessageSquare className="w-3.5 h-3.5" strokeWidth={1.75} />
          Conversational Input
        </button>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        {missingFields.length > 0 && (
          <div className="p-3 bg-amber-50 border border-amber-200 rounded-[2px] text-xs text-amber-900 flex flex-wrap items-center gap-2">
            <span className="font-semibold">Detected Missing / Required Parameters:</span>
            {missingFields.map((mf) => (
              <code key={mf} className="px-1.5 py-0.5 bg-white border border-amber-300 rounded-[2px] font-mono text-amber-900">
                {mf}
              </code>
            ))}
            <span className="text-amber-800">— pre-filled in the template below; replace placeholder values before saving.</span>
          </div>
        )}
        {mode === "form" ? (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {Object.entries(properties).map(([key, def]) => {
              const isHighlighted =
                missingFields.includes(key) || (key === "body_json" && missingFields.length > 0);
              return (
                <div key={key} className={key === "body_json" ? "md:col-span-2" : ""}>
                  <label className="block text-sm font-medium text-[#2B2828] mb-1">
                    {def.title || key}
                    {pending.form_schema?.required?.includes(key) && (
                      <span className="text-[#2563EB] ml-1">*</span>
                    )}
                  </label>
                  {def.enum ? (
                    <select
                      className={`gp-input ${isHighlighted ? "border-amber-500 bg-amber-50/40" : ""}`}
                      value={formValues[key] || ""}
                      onChange={(e) => setFormValues((prev) => ({ ...prev, [key]: e.target.value }))}
                    >
                      {def.enum.map((opt) => (
                        <option key={opt} value={opt}>
                          {def.option_labels?.[opt] || opt}
                        </option>
                      ))}
                    </select>
                  ) : key === "body_json" ? (
                    <textarea
                      rows={5}
                      className={`gp-input font-mono text-xs ${isHighlighted ? "border-amber-500 bg-amber-50/40" : ""}`}
                      value={formValues[key] || ""}
                      onChange={(e) => setFormValues((prev) => ({ ...prev, [key]: e.target.value }))}
                    />
                  ) : (
                    <input
                      type={def.format === "password" ? "password" : "text"}
                      className={`gp-input ${isHighlighted ? "border-amber-500 bg-amber-50/40" : ""}`}
                      value={formValues[key] || ""}
                      onChange={(e) => setFormValues((prev) => ({ ...prev, [key]: e.target.value }))}
                      placeholder={`Enter ${def.title || key}`}
                    />
                  )}
                </div>
              );
            })}
          </div>
        ) : (
          <div>
            <label className="block text-sm font-medium text-[#2B2828] mb-1">
              Provide missing details naturally
            </label>
            <textarea
              rows={3}
              className="gp-input"
              value={chatText}
              onChange={(e) => setChatText(e.target.value)}
              placeholder="e.g., Use Bearer token mock-secret-token-2026"
            />
          </div>
        )}

        {error && (
          <div className="p-3 bg-[#FEF2F2] border border-[#FECACA] text-[#B91C1C] text-sm rounded">
            {error}
          </div>
        )}
        {statusMsg && (
          <div className="p-3 bg-[#D1FAE5] text-[#059669] text-sm rounded font-medium">
            {statusMsg}
          </div>
        )}

        <div className="flex justify-end">
          <button type="submit" disabled={submitting} className="gp-btn-primary">
            {submitting
              ? "Applying & Resuming..."
              : isExecutionApproval
              ? "Confirm & Continue Assessment"
              : "Save & Resume Workflow"}
            <ArrowRight className="w-4 h-4" strokeWidth={1.75} />
          </button>
        </div>
      </form>
    </div>
  );
}
