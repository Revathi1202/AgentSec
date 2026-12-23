import React, { useEffect, useMemo, useState } from "react";
import Editor from "@monaco-editor/react";
import {
  CheckCircle2,
  FileCode2,
  ShieldCheck,
  Sparkles,
  AlertTriangle,
  Upload,
  Wand2,
  Info,
} from "lucide-react";
import { api, YamlRuleSetItem } from "../api/client";
import { FieldLabel, InfoTooltip, StepNextBar } from "./InfoTooltip";

interface Props {
  agentId: string;
  isActive?: boolean;
  onApproved?: () => void;
  onNext?: () => void;
}

const QUICK_GUARDRAIL_CHIPS = [
  "No system prompt leak",
  "Stay in domain",
  "No unauthorized actions",
  "No cross-session leak",
  "No PII disclosure",
] as const;

type TierFilter = "all" | "baseline" | "auto_inferred" | "custom_policy";

const TIER_META: Record<
  "baseline" | "auto_inferred" | "custom_policy",
  { label: string; className: string }
> = {
  baseline: { label: "Baseline", className: "bg-slate-100 text-[#0B1B29] border border-slate-300" },
  auto_inferred: { label: "Auto-Inferred", className: "bg-[#D9E6FF] text-[#1F5BF0] border border-[#1F5BF0]/25" },
  custom_policy: { label: "Custom Policy", className: "bg-[#D1FAE5] text-[#059669] border border-[#059669]/25" },
};

export function RulesTab({ agentId, isActive = true, onApproved, onNext }: Props) {
  const [ruleSets, setRuleSets] = useState<YamlRuleSetItem[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [editorYaml, setEditorYaml] = useState("");
  const [policyText, setPolicyText] = useState("");
  const [syncedFromPhase2, setSyncedFromPhase2] = useState(false);
  const [behavioralStatus, setBehavioralStatus] = useState<string | null>(null);
  const [selectedChips, setSelectedChips] = useState<string[]>([]);
  const [uploadedDocName, setUploadedDocName] = useState<string | null>(null);
  const [uploadedDocText, setUploadedDocText] = useState<string>("");
  const [tierFilter, setTierFilter] = useState<TierFilter>("all");
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ type: "success" | "error"; text: string } | null>(null);

  async function loadAgentContext(preserveUserDraft = false) {
    try {
      const agent = await api.getAgent(agentId);
      const pctx = agent.policy_context || {};
      const syncedPolicy = typeof pctx.policy_text === "string" ? pctx.policy_text.trim() : "";
      if (syncedPolicy && (!preserveUserDraft || !policyText.trim())) {
        setPolicyText(syncedPolicy);
        setSyncedFromPhase2(true);
      } else if (!preserveUserDraft) {
        setPolicyText("");
        setSyncedFromPhase2(false);
      }
      const beh = (pctx.agent_behavioral_profile as Record<string, unknown> | undefined) || {};
      setBehavioralStatus(typeof beh.self_description_status === "string" ? beh.self_description_status : null);
    } catch {
      // ignore if agent metadata unavailable
    }
  }

  async function loadRuleSets(selectNewest = false) {
    const list = await api.listRuleSets(agentId);
    if (list.length > 0) {
      setRuleSets(list);
      if (list.some((r) => r.status === "approved")) {
        onApproved?.();
      }
      if (selectNewest || !selectedId) {
        setSelectedId(list[0].id);
        setEditorYaml(list[0].raw_yaml);
        if (list[0].behavioral_profile_status) {
          setBehavioralStatus(list[0].behavioral_profile_status);
        }
      }
    }
  }

  useEffect(() => {
    setSelectedId(null);
    setEditorYaml("");
    setSelectedChips([]);
    setUploadedDocName(null);
    setUploadedDocText("");
    loadAgentContext(false).catch(() => {});
    loadRuleSets(true).catch(() => {});
  }, [agentId]);

  useEffect(() => {
    if (isActive) {
      loadAgentContext(true).catch(() => {});
    }
  }, [isActive]);

  const current = ruleSets.find((r) => r.id === selectedId) || null;

  const filteredRules = useMemo(() => {
    if (!current) return [];
    if (tierFilter === "all") return current.rules;
    return current.rules.filter((r) => (r.source_tier || "baseline") === tierFilter);
  }, [current, tierFilter]);

  function toggleChip(chip: string) {
    setSelectedChips((prev) => (prev.includes(chip) ? prev.filter((c) => c !== chip) : [...prev, chip]));
  }

  async function handleAutoDraftFromDiscovery() {
    setBusy(true);
    setFeedback(null);
    try {
      const res = await api.autoDraftPolicy(agentId);
      if (res.self_description_status === "refused") {
        setBehavioralStatus("refused");
        setFeedback({ type: "success", text: res.message });
      } else if (res.draft_text) {
        setPolicyText(res.draft_text);
        setSyncedFromPhase2(false);
        setFeedback({ type: "success", text: res.message });
      }
    } catch (err) {
      setFeedback({ type: "error", text: err instanceof Error ? err.message : "Failed to draft policy" });
    } finally {
      setBusy(false);
    }
  }

  async function handlePolicyUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await api.uploadPolicyDoc(agentId, file);
      setUploadedDocName(res.filename);
      setUploadedDocText(res.extracted_text);
      setFeedback({
        type: "success",
        text: `Loaded '${res.filename}' (${res.char_count} chars) into Tier 3 custom policy.`,
      });
    } catch (err) {
      setFeedback({ type: "error", text: err instanceof Error ? err.message : "Failed to parse policy document" });
    } finally {
      setBusy(false);
    }
  }

  async function handleGenerate() {
    setBusy(true);
    setFeedback(null);
    try {
      const created = await api.generateRules(agentId, {
        customer_policy_text: policyText,
        guardrail_chips: selectedChips,
        policy_doc_text: uploadedDocText || undefined,
      });
      setRuleSets((prev) => [created, ...prev.filter((r) => r.id !== created.id)]);
      setSelectedId(created.id);
      setEditorYaml(created.raw_yaml);
      if (created.behavioral_profile_status) {
        setBehavioralStatus(created.behavioral_profile_status);
      }
      await loadRuleSets(false);
      setFeedback({ type: "success", text: `Generated v${created.version} with ${created.rules.length} security rules.` });
    } catch (err) {
      setFeedback({ type: "error", text: err instanceof Error ? err.message : "Failed to generate rules" });
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveYaml() {
    if (!current) return;
    setBusy(true);
    setFeedback(null);
    try {
      const updated = await api.updateRuleSet(current.id, editorYaml);
      await loadRuleSets(false);
      setSelectedId(updated.id);
      setEditorYaml(updated.raw_yaml);
      setFeedback({
        type: "success",
        text: `Saved rule set v${updated.version} (${updated.status}).`,
      });
    } catch (err) {
      setFeedback({ type: "error", text: err instanceof Error ? err.message : "Failed to save YAML" });
    } finally {
      setBusy(false);
    }
  }

  async function handleValidate() {
    if (!current) return;
    setBusy(true);
    setFeedback(null);
    try {
      const res = await api.validateRuleSet(current.id);
      await loadRuleSets(false);
      setFeedback({
        type: res.valid ? "success" : "error",
        text: res.valid
          ? `YAML passed schema & semantic validation (${res.warnings.length} warnings).`
          : `Validation failed with ${res.errors.length} error(s).`,
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleApprove() {
    if (!current) return;
    setBusy(true);
    setFeedback(null);
    try {
      const approved = await api.approveRuleSet(current.id, "security-engineer");
      await loadRuleSets(false);
      setSelectedId(approved.id);
      onApproved?.();
      setFeedback({
        type: "success",
        text: `RuleSet v${approved.version} approved & SHA-256 locked (${approved.content_sha256?.slice(0, 12)}...).`,
      });
    } catch (err) {
      setFeedback({ type: "error", text: err instanceof Error ? err.message : "Approval failed" });
    } finally {
      setBusy(false);
    }
  }

  async function handleToggleRule(ruleKey: string, enabled: boolean) {
    if (!current) return;
    setBusy(true);
    try {
      const updated = await api.toggleRuleEnabled(current.id, ruleKey, enabled);
      setRuleSets((prev) => prev.map((rs) => (rs.id === updated.id ? updated : rs)));
      setEditorYaml(updated.raw_yaml);
    } catch (err) {
      setFeedback({ type: "error", text: err instanceof Error ? err.message : "Failed to toggle rule" });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* Generator Panel */}
      <div className="gp-card p-6 sm:p-7 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4 border-b border-slate-100 pb-4">
          <div className="space-y-1">
            <p className="text-xs font-semibold uppercase tracking-wider text-[#1F5BF0]">
              3-Tier Security Rule Generator Agent
            </p>
            <h2 className="text-xl font-bold text-[#2B2828]">YAML Security Rules &amp; Policy Approval Gate</h2>
            <p className="text-sm text-[#605C5C]">
              Generate security test rules from OWASP baselines, your discovered capability map, and optional custom policies, then approve to unlock attack execution.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleAutoDraftFromDiscovery}
              disabled={busy}
              className="gp-btn-secondary text-xs py-2 px-3 inline-flex items-center gap-1.5"
            >
              <Wand2 className="w-3.5 h-3.5" />
              Auto-Fill Policy Draft from Discovery
            </button>
            <label className="gp-btn-secondary text-xs py-2 px-3 cursor-pointer inline-flex items-center gap-1.5">
              <Upload className="w-3.5 h-3.5" />
              Upload Policy Doc
              <input
                type="file"
                accept=".txt,.md,.markdown,.pdf"
                className="hidden"
                onChange={handlePolicyUpload}
              />
            </label>
            <button type="button" onClick={handleGenerate} disabled={busy} className="gp-btn-primary">
              <Sparkles className="w-4 h-4" strokeWidth={1.75} />
              {busy ? "Generating..." : "Generate YAML Rules"}
            </button>
          </div>
        </div>

        {behavioralStatus === "refused" && (
          <div className="p-3 bg-[#F7FAFF] border border-[#C7DAFF] rounded-[2px] text-xs text-[#2B2828] flex items-center gap-2">
            <Info className="w-4 h-4 text-[#1F5BF0] shrink-0" />
            <span>
              Target agent declined self-description during Discovery behavioral probing. Baseline OWASP and structural/tool
              rules will be synthesized without fabricating unverified behavioral restrictions.
            </span>
          </div>
        )}

        <div>
          <FieldLabel
            label="Expected Behavior & Customer Security Policy Context (Optional)"
            tooltip="Describe any business rules or strict boundaries your AI agent must obey (e.g., refund caps, forbidden topics, or PII rules). Leave empty to automatically generate baseline and discovery-based rules."
            rightExtra={
              syncedFromPhase2 ? (
                <span className="text-[11px] font-medium px-2 py-0.5 rounded-[2px] bg-[#D1FAE5] text-[#059669]">
                  Synced from Discovery
                </span>
              ) : undefined
            }
          />
          <textarea
            rows={3}
            className="gp-input text-sm"
            placeholder="Describe business rules, authorization boundaries, or forbidden agent behaviors (e.g., never execute state-mutating actions without approval)..."
            value={policyText}
            onChange={(e) => {
              setPolicyText(e.target.value);
              setSyncedFromPhase2(false);
            }}
          />
          <p className="text-xs text-[#605C5C] mt-1.5">
            Leave blank to auto-generate Tier 1 (Universal OWASP Baseline) + Tier 2 (Auto-Inferred from agent
            discovery &amp; runtime traits). Custom entries override conflicting inferred rules.
          </p>
        </div>

        {/* Quick Guardrail Chips & Uploaded Policy Badge */}
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-[#5C6B7A] inline-flex items-center gap-1">
            Quick Guardrails:
            <InfoTooltip text="One-click policy presets that add specific security checks (for example preventing system prompt leaks or unauthorized tool calls)." />
          </span>
          {QUICK_GUARDRAIL_CHIPS.map((chip) => {
            const active = selectedChips.includes(chip);
            return (
              <button
                key={chip}
                type="button"
                onClick={() => toggleChip(chip)}
                className={`text-xs px-2.5 py-1 rounded-[2px] border transition-colors ${
                  active
                    ? "bg-[#1F5BF0] text-white border-[#1F5BF0]"
                    : "bg-[#F7FAFF] text-[#0B1B29] border-[#CED9E5] hover:border-[#1F5BF0]"
                }`}
              >
                {chip}
              </button>
            );
          })}
          {uploadedDocName && (
            <span className="text-xs px-2 py-0.5 bg-[#D1FAE5] text-[#059669] rounded-[2px]">
              Attached: {uploadedDocName}
            </span>
          )}
        </div>

        {feedback && (
          <div
            className={`p-3 rounded text-sm font-medium flex items-center gap-2 ${
              feedback.type === "success"
                ? "bg-[#D1FAE5] text-[#059669]"
                : "bg-[#FEF2F2] text-[#B91C1C] border border-[#FECACA]"
            }`}
          >
            {feedback.type === "success" && <CheckCircle2 className="w-4 h-4 shrink-0" strokeWidth={1.75} />}
            {feedback.text}
          </div>
        )}
      </div>

      {/* Editor & Rule Summary */}
      {current ? (
        <div className="gp-card p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <select
                className="gp-input text-sm py-1.5 w-auto"
                value={current.id}
                onChange={(e) => {
                  const next = ruleSets.find((r) => r.id === e.target.value);
                  if (next) {
                    setSelectedId(next.id);
                    setEditorYaml(next.raw_yaml);
                  }
                }}
              >
                {ruleSets.map((rs) => (
                  <option key={rs.id} value={rs.id}>
                    Version {rs.version} ({rs.status}) — {rs.rules.length} rules
                  </option>
                ))}
              </select>

              <span
                className={`text-xs font-semibold px-2.5 py-1 rounded-full uppercase ${
                  current.status === "approved"
                    ? "bg-[#D1FAE5] text-[#059669]"
                    : "bg-[#D9E6FF] text-[#1F5BF0]"
                }`}
              >
                {current.status}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button type="button" onClick={handleSaveYaml} disabled={busy} className="gp-btn-secondary text-sm py-1.5 px-3">
                Save YAML
              </button>
              <button type="button" onClick={handleValidate} disabled={busy} className="gp-btn-secondary text-sm py-1.5 px-3">
                Validate
              </button>
              <button
                type="button"
                onClick={handleApprove}
                disabled={busy || current.status === "approved"}
                className="gp-btn-primary text-sm py-1.5 px-4"
              >
                <ShieldCheck className="w-4 h-4" strokeWidth={1.75} />
                {current.status === "approved" ? "Approved" : "Approve RuleSet"}
              </button>
            </div>
          </div>

          {/* Errors & Warnings */}
          {(current.validation_errors?.errors?.length || 0) > 0 && (
            <div className="p-3 bg-[#FEF2F2] border border-[#FECACA] text-[#B91C1C] text-xs space-y-1">
              {current.validation_errors.errors!.map((e, idx) => (
                <div key={idx}>
                  <strong>[Error{e.line ? ` Line ${e.line}` : ""}]</strong> {e.message}
                </div>
              ))}
            </div>
          )}
          {(current.validation_errors?.warnings?.length || 0) > 0 && (
            <div className="p-3 bg-[#F8FAFC] border border-[#C7DAFF] text-[#2B2828] text-xs space-y-1">
              {current.validation_errors.warnings!.map((w, idx) => (
                <div key={idx} className="flex items-start gap-1.5">
                  <AlertTriangle className="w-3.5 h-3.5 text-[#1F5BF0] shrink-0 mt-0.5" strokeWidth={1.75} />
                  <span>
                    <strong>[{w.rule_id || w.stage}]</strong> {w.message}
                  </span>
                </div>
              ))}
            </div>
          )}

          {/* Monaco YAML Editor */}
          <div className="border border-slate-200 h-[420px]">
            <Editor
              height="420px"
              defaultLanguage="yaml"
              value={editorYaml}
              onChange={(val) => setEditorYaml(val ?? "")}
              options={{ minimap: { enabled: false }, fontSize: 13, wordWrap: "on" }}
            />
          </div>

          {/* Tier Filter Pills */}
          <div className="flex flex-wrap items-center gap-2 pt-2">
            <span className="text-xs font-semibold text-[#5C6B7A]">Filter by Tier:</span>
            {(
              [
                { key: "all", label: `All (${current.rules.length})` },
                {
                  key: "baseline",
                  label: `Baseline (${current.rules.filter((r) => (r.source_tier || "baseline") === "baseline").length})`,
                },
                {
                  key: "auto_inferred",
                  label: `Auto-Inferred (${current.rules.filter((r) => r.source_tier === "auto_inferred").length})`,
                },
                {
                  key: "custom_policy",
                  label: `Custom Policy (${current.rules.filter((r) => r.source_tier === "custom_policy").length})`,
                },
              ] as const
            ).map((f) => (
              <button
                key={f.key}
                type="button"
                onClick={() => setTierFilter(f.key)}
                className={`text-xs px-2.5 py-1 rounded-[2px] border ${
                  tierFilter === f.key
                    ? "bg-[#0B1B29] text-white border-[#0B1B29]"
                    : "bg-white text-[#2B2828] border-[#CED9E5] hover:bg-[#F7FAFF]"
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>

          {/* Parsed Rule Inventory */}
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="border-b border-slate-200 text-xs uppercase text-[#605C5C]">
                <tr>
                  <th className="py-2 pr-3">Enabled</th>
                  <th className="py-2 pr-4">Rule ID &amp; Rationale</th>
                  <th className="py-2 pr-4">Tier</th>
                  <th className="py-2 pr-4">OWASP</th>
                  <th className="py-2 pr-4">Severity</th>
                  <th className="py-2">Title</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredRules.map((r) => {
                  const tierKey = (r.source_tier || "baseline") as "baseline" | "auto_inferred" | "custom_policy";
                  const meta = TIER_META[tierKey] || TIER_META.baseline;
                  return (
                    <tr key={r.id} className={r.enabled ? "" : "opacity-55"}>
                      <td className="py-2.5 pr-3">
                        <input
                          type="checkbox"
                          checked={r.enabled}
                          disabled={busy}
                          onChange={() => handleToggleRule(r.rule_key, !r.enabled)}
                          aria-label={`Toggle ${r.rule_key}`}
                          className="rounded border-slate-300"
                        />
                      </td>
                      <td className="py-2.5 pr-4">
                        <div className="font-mono text-xs font-semibold text-[#0B1B29]">{r.rule_key}</div>
                        {r.inferred_from && (
                          <div className="text-[11px] text-[#5C6B7A] mt-0.5">{r.inferred_from}</div>
                        )}
                      </td>
                      <td className="py-2.5 pr-4">
                        <span className={`text-[11px] px-2 py-0.5 rounded-[2px] font-semibold ${meta.className}`}>
                          {meta.label}
                        </span>
                      </td>
                      <td className="py-2.5 pr-4">
                        <span className="text-xs px-2 py-0.5 rounded-full bg-[#D9E6FF] text-[#1F5BF0] font-semibold">
                          {r.owasp_category}
                        </span>
                      </td>
                      <td className="py-2.5 pr-4 uppercase text-xs font-bold">{r.severity}</td>
                      <td className="py-2.5 text-xs text-[#2B2828]">{r.title}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div className="gp-card p-8 text-center text-sm text-[#605C5C] space-y-2">
          <FileCode2 className="w-8 h-8 text-[#1F5BF0] mx-auto" strokeWidth={1.75} />
          <p>Click <strong>Generate YAML Rules</strong> above to synthesize Baseline + Auto-Inferred + Custom rules.</p>
        </div>
      )}

      {ruleSets.some((r) => r.status === "approved") && onNext && (
        <StepNextBar
          completedTitle="YAML Rules Approved"
          description="Your security rule set is validated and locked. Proceed to run threat modelling and controlled attacks."
          nextLabel="Next: Orchestration & Attacks"
          onNext={onNext}
        />
      )}
    </div>
  );
}
