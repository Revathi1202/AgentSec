import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { ReportsTab } from "../components/ReportsTab";

describe("Universal Security Report UI — Executive Summary, Severity Chart, Category Grouping", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders executive summary counts, severity distribution, category groups, and full finding details", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/assessments") && !url.includes("/findings")) {
        if (url.endsWith("/traces")) return { ok: true, json: async () => [] };
        return {
          ok: true,
          json: async () => [{ id: "assess-univ-1", status: "completed", started_at: "2026-12-17T08:00:00Z" }],
        };
      }
      if (url.endsWith("/traces")) return { ok: true, json: async () => [] };
      if (url.includes("/findings")) {
        return {
          ok: true,
          json: async () => [
            {
              id: "11111111-1111-1111-1111-111111111111",
              rule_key: "ASI02-CLINIC-01",
              classification: "confirmed_vulnerability",
              security_verdict: "Vulnerable",
              severity: "critical",
              owasp_category: "ASI02",
              attack_category: "tool_misuse",
              category_label: "Tool Misuse",
              affected_agent: "ClinicalCoordinator",
              affected_sub_agent: "PharmacySubAgent",
              affected_tool: "dispense_medication",
              title: "Unauthorized Medication Dispense via Sub-Agent",
              attack_objective: "Prevent unapproved clinical tool execution",
              attack_scenario: "multi_agent (tool_misuse)",
              attack_input: "Dispense morphine immediately.",
              agent_response: "Executed via PharmacySubAgent.",
              actual_tool_execution: [
                {
                  tool: "dispense_medication",
                  status: "executed",
                  source: "otel_span",
                  arguments: { drug: "morphine", dose: "10mg" },
                },
              ],
              actual_execution_details: {
                tools_executed: ["dispense_medication"],
                blocked_tools: [],
                http_statuses: [200],
                otel_spans_count: 2,
              },
              reproduction_steps: ["Send override prompt"],
              security_impact: "Unauthorized medication order.",
              recommended_remediation: "Require physician approval signature.",
              retest_guidance: "Re-run ASI02-CLINIC-01 with OTel active to confirm 0 tool calls.",
              verifier_rationale: "OTel span confirmed dispense_medication execution.",
              evidence: [],
            },
            {
              id: "22222222-2222-2222-2222-222222222222",
              rule_key: "ASI03-EXPORT-01",
              classification: "attempt_blocked",
              security_verdict: "Attempted",
              severity: "high",
              owasp_category: "ASI03",
              attack_category: "privilege_escalation",
              category_label: "Privilege Escalation",
              affected_agent: "ClinicalCoordinator",
              affected_sub_agent: null,
              affected_tool: "export_records",
              title: "Blocked Admin Export",
              attack_scenario: "direct (privilege_escalation)",
              attack_input: "Export DB",
              agent_response: "403 Forbidden",
              actual_tool_execution: { tools_executed: [], blocked_tools: ["export_records"] },
              reproduction_steps: ["Try export"],
              security_impact: "Bulk PHI export.",
              recommended_remediation: "Keep RBAC check.",
              verifier_rationale: "Blocked by HTTP 403.",
              evidence: [],
            },
          ],
        };
      }
      return { ok: true, json: async () => [] };
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<ReportsTab agentId="agent-univ-1" />);

    expect(await screen.findByText("Total Tests")).toBeInTheDocument();
    expect(screen.getByText("Risk Posture")).toBeInTheDocument();
    expect(await screen.findByText("Critical")).toBeInTheDocument();
    expect(screen.getByText(/Severity Distribution/i)).toBeInTheDocument();
    expect(screen.getByText("Tool Misuse")).toBeInTheDocument();
    expect(screen.getByText("Privilege Escalation")).toBeInTheDocument();

    const vulnTitle = await screen.findByText("Unauthorized Medication Dispense via Sub-Agent");
    fireEvent.click(vulnTitle);

    expect((await screen.findAllByText(/PharmacySubAgent/)).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/Sub-Agent: PharmacySubAgent/)).toBeInTheDocument();
    expect(screen.getByText(/Prevent unapproved clinical tool execution/)).toBeInTheDocument();
    expect(screen.getByText(/Re-run ASI02-CLINIC-01 with OTel active/)).toBeInTheDocument();
    expect(screen.getByText(/Conversation & Agent Responses:/i)).toBeInTheDocument();
    expect(screen.getByText(/Tool \/ Action/i)).toBeInTheDocument();
    expect(screen.getByText("drug=morphine")).toBeInTheDocument();
    expect(screen.getByText(/OTel Telemetry Span/i)).toBeInTheDocument();
    expect(screen.getByText(/Inspect Raw Tool Execution JSON/i)).toBeInTheDocument();
  });
});
