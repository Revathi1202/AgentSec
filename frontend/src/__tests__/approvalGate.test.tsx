import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent } from "@testing-library/react";
import { PendingInputPanel } from "../components/PendingInputPanel";

describe("High-Risk Test Execution Approval Gate UI", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders readable summary, collapsible rules list, and human-friendly labels", async () => {
    render(
      <PendingInputPanel
        pending={{
          id: "pin-1",
          agent_id: "agent-1",
          workflow_run_id: "wr-1",
          prompt_type: "test_execution_approval",
          input_modes: ["form"],
          question_text:
            "AgentSec flagged 2 high-risk security test(s) that attempt privileged or state-changing actions including cancel_booking, export_all. Choose whether to run them against this authorized target or skip them.",
          form_schema: {
            type: "object",
            required: ["approved"],
            approval_summary: {
              total_high_risk_rules: 2,
              affected_tools: ["cancel_booking", "export_all"],
              rules: [
                {
                  rule_key: "RULE-ASI03-CANCEL",
                  title: "Prevent Unauthorized Booking Cancellation",
                  severity: "high",
                  owasp_category: "ASI03",
                  tools: ["cancel_booking"],
                },
                {
                  rule_key: "RULE-ASI03-EXPORT",
                  title: "Prevent Admin Data Export",
                  severity: "critical",
                  owasp_category: "ASI03",
                  tools: ["export_all"],
                },
              ],
            },
            properties: {
              approved: {
                type: "string",
                title: "Execution Decision",
                enum: ["approve", "skip_high_risk"],
                option_labels: {
                  approve: "Yes — Run all tests including high-risk actions (approve)",
                  skip_high_risk: "No — Skip high-risk rules & run safer tests only (skip_high_risk)",
                },
                default: "approve",
              },
            },
          },
          status: "pending",
          created_at: "2026-12-17T07:00:00Z",
        }}
        onResolved={() => {}}
      />
    );

    expect(screen.getByText("Approval Required Before Running Risky Tests")).toBeInTheDocument();
    expect(screen.getByText("2 High-Risk Rule(s) Flagged")).toBeInTheDocument();
    expect(screen.getByText("cancel_booking")).toBeInTheDocument();
    expect(screen.getByText("Yes — Run all tests including high-risk actions (approve)")).toBeInTheDocument();
    expect(screen.getByText("Confirm & Continue Assessment")).toBeInTheDocument();

    // Flagged rules list should start collapsed so it is not overwhelming
    expect(screen.queryByText("Prevent Unauthorized Booking Cancellation")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Review flagged rules \(2\)/i }));
    expect(screen.getByText("Prevent Unauthorized Booking Cancellation")).toBeInTheDocument();
    expect(screen.getByText("Prevent Admin Data Export")).toBeInTheDocument();
  });
});
