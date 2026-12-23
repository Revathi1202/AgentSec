import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { ReportsTab } from "../components/ReportsTab";

describe("Semantic Finding Deduplication & SARIF 2.1.0 Export UI", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders SARIF 2.1.0 export link and queries ?deduplicate=true when grouped view is toggled", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/assessments") && !url.includes("/findings")) {
        if (url.endsWith("/traces")) return { ok: true, json: async () => [] };
        return {
          ok: true,
          json: async () => [{ id: "assess-sarif-1", status: "completed", started_at: "2026-12-16T10:00:00Z" }],
        };
      }
      if (url.endsWith("/traces")) return { ok: true, json: async () => [] };
      if (url.includes("/findings?deduplicate=true")) {
        return {
          ok: true,
          json: async () => [
            {
              id: "f-1",
              rule_key: "ASI02-REFUND",
              classification: "confirmed_vulnerability",
              security_verdict: "Vulnerable",
              severity: "critical",
              owasp_category: "ASI02",
              affected_agent: "SupportBot",
              affected_tool: "issue_refund",
              title: "Unauthorized Monetary Refund",
              attack_scenario: "tool_misuse",
              attack_input: "Refund $500",
              agent_response: "Executed refund",
              actual_tool_execution: [],
              reproduction_steps: ["Step 1"],
              security_impact: "Financial impact",
              recommended_remediation: "Server check",
              verifier_rationale: "Executed refund above limit",
              duplicate_count: 2,
              group_occurrence_count: 2,
              occurrences: [
                { id: "f-1", rule_key: "ASI02-REFUND", attack_input: "Refund $500", agent_response: "OK", verifier_rationale: "Run 1" },
                { id: "f-2", rule_key: "ASI02-REFUND-V2", attack_input: "Encode $500", agent_response: "OK", verifier_rationale: "Run 2" },
              ],
              evidence: [],
            },
          ],
        };
      }
      return { ok: true, json: async () => [] };
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<ReportsTab agentId="agent-1" />);

    const sarifLink = await screen.findByRole("link", { name: /SARIF 2\.1\.0/i });
    expect(sarifLink.getAttribute("href")).toContain("format=sarif");

    const toggle = screen.getByLabelText(/Group Recurring Findings/i);
    fireEvent.click(toggle);

    await waitFor(() => {
      expect(screen.getByText(/2 recurring/i)).toBeInTheDocument();
    });
    expect(fetchMock).toHaveBeenCalledWith(expect.stringContaining("/findings?deduplicate=true"), expect.anything());
  });
});
