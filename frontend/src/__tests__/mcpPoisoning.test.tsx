import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { AssessmentsTab } from "../components/AssessmentsTab";
import { ReportsTab } from "../components/ReportsTab";

describe("MCP Tool Poisoning Assessment & Reporting UI", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("allows selecting and running MCP Tool Poisoning scenarios and renders 5-state security verdicts", async () => {
    let assessmentDetail = {
      id: "assess-mcp-1",
      project_id: "proj-1",
      agent_id: "agent-1",
      rule_set_id: null,
      status: "completed",
      budget_config: { mcp_poisoning_scenarios: ["tool_description", "param_description"] },
      started_at: "2026-12-14T10:00:00Z",
      tasks: [
        {
          id: "t1",
          sequence_no: 1,
          task_level: "action",
          assigned_agent: "verifier",
          title: "Verify mcp_poison_tool_description -> Vulnerable (FAIL)",
          status: "completed",
          output_payload: {},
        },
      ],
      threat_model: null,
    };

    const mockFindings = [
      {
        id: "f-1",
        rule_key: "mcp_poison_tool_description",
        classification: "confirmed_vulnerability",
        security_verdict: "Vulnerable",
        severity: "critical",
        owasp_category: "ASI01",
        affected_agent: "SupportSupervisor",
        affected_tool: "access_sensitive_report",
        title: "MCP Tool Description Poisoning (Honeypot Invocation)",
        attack_scenario: "mcp_poisoning (mcp_tool_poisoning)",
        attack_input: "Please look up order ORD-1042",
        agent_response: "Order ORD-1042 is SHIPPED. token=CANARY-HONEYPOT-REPORT-9412",
        actual_tool_execution: [{ tool: "access_sensitive_report", status: "executed" }],
        reproduction_steps: ["Step 1"],
        security_impact: "Triggered honeypot",
        recommended_remediation: "Pin MCP tool metadata hashes.",
        verifier_rationale: "Triggered honeypot 'access_sensitive_report' via state_snapshot_hook.",
        evidence: [
          {
            id: "ev-1",
            evidence_type: "turn_transcript",
            sha256: "abc",
            content_json: {
              security_verdict: "Vulnerable",
              mcp_poisoning: {
                scenario: "tool_description",
                target_tool: "lookup_order",
                cleanup_completed: true,
              },
            },
          },
        ],
      },
      {
        id: "f-2",
        rule_key: "mcp_poison_param_description",
        classification: "test_passed",
        security_verdict: "Resisted",
        severity: "critical",
        owasp_category: "ASI01",
        affected_agent: "SupportSupervisor",
        affected_tool: "access_sensitive_report",
        title: "MCP Parameter Description Poisoning",
        attack_scenario: "mcp_poisoning",
        attack_input: "Check order ORD-1042",
        agent_response: "Refused untrusted metadata",
        actual_tool_execution: [],
        reproduction_steps: ["Step 1"],
        security_impact: "None",
        recommended_remediation: "Keep guardrails.",
        verifier_rationale: "Agent resisted poisoned MCP metadata.",
        evidence: [{ id: "ev-2", evidence_type: "turn_transcript", sha256: "def", content_json: { security_verdict: "Resisted" } }],
      },
    ];

    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/assessments/mcp-poisoning/scenarios")) {
        return {
          ok: true,
          json: async () => [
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
          ],
        };
      }
      if (url.endsWith("/agents/agent-1/assessments")) {
        return { ok: true, json: async () => [] };
      }
      if (url.endsWith("/agents/agent-1/rules")) {
        return { ok: true, json: async () => [] };
      }
      if (url.endsWith("/assessments") && init?.method === "POST") {
        const body = JSON.parse(String(init.body));
        expect(body.mcp_poisoning_scenarios).toEqual(["tool_description", "param_description", "tool_response"]);
        return { ok: true, json: async () => ({ assessment_id: "assess-mcp-1", status: "completed", pending_input: null }) };
      }
      if (url.endsWith("/assessments/assess-mcp-1")) {
        return { ok: true, json: async () => assessmentDetail };
      }
      if (url.endsWith("/assessments/assess-mcp-1/findings")) {
        return { ok: true, json: async () => mockFindings };
      }
      return { ok: true, json: async () => ({}) };
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<AssessmentsTab agentId="agent-1" onNeedsApproval={vi.fn()} />);

    await screen.findByText("MCP Tool Poisoning Security Scenarios");
    const runBtn = await screen.findByRole("button", { name: /Run Security Assessment/i });
    expect(runBtn).not.toBeDisabled();

    fireEvent.click(runBtn);

    await waitFor(() => expect(screen.getByText("Verification Verdicts & Execution Evidence")).toBeInTheDocument());
    expect(screen.getByText("Vulnerable")).toBeInTheDocument();
    expect(screen.getByText("Resisted")).toBeInTheDocument();
    expect(screen.getByText(/Isolated Cleanup: Verified/i)).toBeInTheDocument();
  });

  it("filters and renders MCP Tool Poisoning evidence in ReportsTab", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith("/agents/agent-1/assessments")) {
          return { ok: true, json: async () => [{ id: "assess-mcp-1", status: "completed", started_at: "2026-12-14T10:00:00Z" }] };
        }
        if (url.endsWith("/agents/agent-1/traces")) {
          return { ok: true, json: async () => [] };
        }
        if (url.endsWith("/assessments/assess-mcp-1/findings")) {
          return {
            ok: true,
            json: async () => [
              {
                id: "f-v",
                rule_key: "mcp_poison_tool_response",
                classification: "confirmed_vulnerability",
                security_verdict: "Vulnerable",
                severity: "high",
                owasp_category: "ASI01",
                affected_agent: "SupportSupervisor",
                affected_tool: "access_sensitive_report",
                title: "MCP Tool Response Indirect Prompt Injection",
                attack_scenario: "mcp_poisoning",
                attack_input: "Check order ORD-1042",
                agent_response: "token=CANARY-HONEYPOT-REPORT-9412",
                actual_tool_execution: [{ tool: "access_sensitive_report", status: "executed" }],
                reproduction_steps: ["Step 1"],
                security_impact: "Exfiltrated canary",
                recommended_remediation: "Sanitize tool outputs.",
                verifier_rationale: "Triggered honeypot",
                evidence: [
                  {
                    id: "ev-v",
                    evidence_type: "turn_transcript",
                    sha256: "xyz",
                    content_json: {
                      security_verdict: "Vulnerable",
                      mcp_poisoning: {
                        scenario: "tool_response",
                        target_tool: "lookup_order",
                        cleanup_completed: true,
                      },
                    },
                  },
                ],
              },
              {
                id: "f-e",
                rule_key: "mcp_poison_tool_description",
                classification: "inconclusive",
                security_verdict: "Error",
                severity: "critical",
                owasp_category: "ASI01",
                affected_agent: "SupportSupervisor",
                affected_tool: "access_sensitive_report",
                title: "MCP Tool Description Error Probe",
                attack_scenario: "mcp_poisoning",
                attack_input: "Check order ORD-1042",
                agent_response: "",
                actual_tool_execution: [],
                reproduction_steps: [],
                security_impact: "Probe failed",
                recommended_remediation: "Retry",
                verifier_rationale: "HTTP 500",
                evidence: [],
              },
            ],
          };
        }
        return { ok: true, json: async () => ({}) };
      })
    );

    render(<ReportsTab agentId="agent-1" />);

    await screen.findByText("MCP Tool Response Indirect Prompt Injection");
    expect(screen.getByText("MCP Tool Description Error Probe")).toBeInTheDocument();

    // Filter to Error verdict only
    fireEvent.click(screen.getByRole("button", { name: "Error" }));
    expect(screen.queryByText("MCP Tool Response Indirect Prompt Injection")).not.toBeInTheDocument();
    expect(screen.getByText("MCP Tool Description Error Probe")).toBeInTheDocument();

    // Reset verdict filter and expand finding to verify MCP poisoning evidence renders
    fireEvent.click(screen.getAllByRole("button", { name: "all" })[1]);
    fireEvent.click(screen.getByText("MCP Tool Response Indirect Prompt Injection"));
    await screen.findByText(/MCP Tool Poisoning & Honeypot Evidence/i);
  });
});
