import { useState } from "react";
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  AlertTriangle,
  Loader2,
  Play,
  ShieldCheck,
} from "lucide-react";
import type {
  AutoCalibrateResult,
  CalibrationStepEvent,
} from "../api/client";
import type { ConnectorFieldKey, ConnectorFormValues } from "../utils/urlUtils";

export interface CalibrationDiffState {
  result: AutoCalibrateResult;
  currentValues: ConnectorFormValues;
  verifiedValues: ConnectorFormValues;
  conflicts: ConnectorFieldKey[];
}

interface CalibrationTracePanelProps {
  calibrating: boolean;
  progressSteps: CalibrationStepEvent[];
  result: AutoCalibrateResult | null;
  diffState: CalibrationDiffState | null;
  onApplyVerified: () => void;
  onFillEmptyOnly: () => void;
  onCancelDiff: () => void;
  onResumeAutoConfigure: () => void;
}

const FIELD_LABELS: Record<ConnectorFieldKey, string> = {
  connectorType: "Access Connector Protocol",
  baseUrl: "Base URL",
  chatEndpoint: "Chat Endpoint",
  authType: "Authentication Mode",
  sessionMode: "Thread / Session Strategy",
  streamMode: "Response Stream Mode",
  textPath: "Response Text JSONPath",
  requestBodyText: "Request Body JSON Template",
};

export function CalibrationTracePanel({
  calibrating,
  progressSteps,
  result,
  diffState,
  onApplyVerified,
  onFillEmptyOnly,
  onCancelDiff,
  onResumeAutoConfigure,
}: CalibrationTracePanelProps) {
  const [traceExpanded, setTraceExpanded] = useState(true);

  if (!calibrating && !result && !diffState) {
    return null;
  }

  return (
    <div className="space-y-3">
      {/* Live Backend Progress */}
      {calibrating && (
        <div className="p-3.5 bg-[#F7FAFF] border border-[#1F5BF0]/40 rounded-[2px] space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold text-[#1F5BF0]">
            <Loader2 className="w-4 h-4 animate-spin" />
            <span>Calibration Agent Running Closed-Loop Verification...</span>
          </div>
          {progressSteps.length > 0 && (
            <ol className="space-y-1 pl-1">
              {progressSteps.map((st, idx) => (
                <li key={`${st.step_index}-${idx}`} className="text-xs text-[#2B2828] flex items-start gap-2">
                  <span className="font-mono text-[11px] px-1.5 py-0.2 bg-[#D9E6FF] text-[#1F5BF0] rounded-[2px] shrink-0">
                    {st.step_index}. {st.step_label}
                  </span>
                  {st.detail && <span className="text-[#5C6B7A] truncate">{st.detail}</span>}
                </li>
              ))}
            </ol>
          )}
        </div>
      )}

      {/* Manual Edit Protection Configuration Diff */}
      {diffState && (
        <div
          data-testid="calibration-diff-panel"
          className="p-4 bg-[#EEF3FE] border border-[#1F5BF0] rounded-[2px] space-y-3"
        >
          <div className="flex items-start justify-between gap-2">
            <div>
              <h4 className="text-sm font-bold text-[#0B1B29]">
                Verified Configuration Diff — Manual Edits Protected
              </h4>
              <p className="text-xs text-[#5C6B7A] mt-0.5">
                Calibration verified a live response, but the highlighted fields below were manually edited. Choose how
                to merge the verified settings:
              </p>
            </div>
          </div>

          <div className="space-y-2 max-h-56 overflow-y-auto">
            {diffState.conflicts.map((fieldKey) => (
              <div key={fieldKey} className="bg-white border border-[#CED9E5] rounded-[2px] p-2.5 text-xs">
                <div className="font-semibold text-[#0B1B29] mb-1">{FIELD_LABELS[fieldKey]}</div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                  <div>
                    <span className="text-[11px] text-[#5C6B7A] block">Current (Manual)</span>
                    <pre className="mt-0.5 p-1.5 bg-[#F8FAFC] border border-slate-200 font-mono text-[11px] overflow-x-auto whitespace-pre-wrap">
                      {diffState.currentValues[fieldKey] || "(empty)"}
                    </pre>
                  </div>
                  <div>
                    <span className="text-[11px] text-[#059669] block">Verified (Calibrated)</span>
                    <pre className="mt-0.5 p-1.5 bg-[#ECFDF5] border border-[#A7F3D0] font-mono text-[11px] overflow-x-auto whitespace-pre-wrap">
                      {diffState.verifiedValues[fieldKey] || "(empty)"}
                    </pre>
                  </div>
                </div>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center justify-end gap-2">
            <button
              type="button"
              onClick={onCancelDiff}
              className="px-3 py-1.5 text-xs border border-[#CED9E5] bg-white text-[#2B2828] rounded-[2px] hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={onFillEmptyOnly}
              className="px-3 py-1.5 text-xs border border-[#1F5BF0] text-[#1F5BF0] bg-white rounded-[2px] hover:bg-[#1F5BF0]/5"
            >
              Fill Empty Only
            </button>
            <button
              type="button"
              onClick={onApplyVerified}
              className="px-3 py-1.5 text-xs font-semibold bg-[#1F5BF0] text-white rounded-[2px] hover:bg-[#1848C5]"
            >
              Apply Verified Config
            </button>
          </div>
        </div>
      )}

      {/* Collapsible Calibration Trace */}
      {result && (
        <div
          data-testid="calibration-trace-panel"
          className={`border rounded-[2px] overflow-hidden ${
            result.verified
              ? "border-[#A7F3D0] bg-[#ECFDF5]/60"
              : "border-amber-300 bg-amber-50/70"
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 bg-white/80 border-b border-slate-200/70">
            <button
              type="button"
              onClick={() => setTraceExpanded((v) => !v)}
              className="inline-flex items-center gap-2 text-xs font-bold text-[#0B1B29]"
            >
              {traceExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
              {result.verified ? (
                <CheckCircle2 className="w-4 h-4 text-[#059669]" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-amber-600" />
              )}
              <span>
                {result.verified
                  ? `Verified in ${result.attempts_used} attempt${result.attempts_used === 1 ? "" : "s"}`
                  : `Calibration ${result.status === "needs_user_input" ? "Paused — User Input Needed" : "Failed"} (${result.attempts_used} attempt${result.attempts_used === 1 ? "" : "s"})`}
              </span>
              {result.sample_reply && (
                <span className="font-normal text-[#059669] bg-[#D1FAE5] px-2 py-0.5 rounded-[2px]">
                  Sample reply: {result.sample_reply.slice(0, 60)}
                </span>
              )}
            </button>

            <div className="flex items-center gap-2">
              {result.stateful_turn2_verified && (
                <span className="inline-flex items-center gap-1 text-[11px] font-medium text-[#059669]">
                  <ShieldCheck className="w-3 h-3" />
                  Multi-turn session verified
                </span>
              )}
              {!result.verified && (
                <button
                  type="button"
                  onClick={onResumeAutoConfigure}
                  className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-semibold bg-[#1F5BF0] text-white rounded-[2px] hover:bg-[#1848C5]"
                >
                  <Play className="w-3 h-3" />
                  Resume Auto-Configure
                </button>
              )}
            </div>
          </div>

          {traceExpanded && (
            <div className="p-3.5 space-y-2 text-xs">
              {!result.verified && result.needs_input_reason && (
                <div className="p-2 bg-white border border-amber-200 rounded-[2px] text-amber-900">
                  <strong>Action Needed:</strong> {result.needs_input_reason}
                </div>
              )}

              <div className="space-y-1.5">
                {result.trace.map((entry) => (
                  <div
                    key={`${entry.attempt}-${entry.endpoint}`}
                    className="p-2 bg-white border border-slate-200 rounded-[2px] flex flex-col gap-0.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-[#0B1B29]">
                        Attempt {entry.attempt}: {entry.endpoint} →{" "}
                        <span
                          className={
                            entry.http_status && entry.http_status >= 200 && entry.http_status < 300
                              ? "text-[#059669]"
                              : "text-[#B91C1C]"
                          }
                        >
                          {entry.http_status ?? entry.outcome}
                        </span>
                      </span>
                      <span className="text-[11px] text-[#5C6B7A]">
                        stream: {entry.stream_mode} • session: {entry.session_mode}
                        {entry.latency_ms ? ` • ${entry.latency_ms}ms` : ""}
                      </span>
                    </div>
                    <div className="text-[#5C6B7A]">{entry.diagnosis}</div>
                    {entry.repair_applied && (
                      <div className="text-[#1F5BF0] font-medium">Repair: {entry.repair_applied}</div>
                    )}
                    {entry.extracted_reply && (
                      <div className="text-[#059669] font-mono text-[11px]">
                        Sample reply: {entry.extracted_reply}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
