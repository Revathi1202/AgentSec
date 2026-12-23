import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { ProjectWorkspacePage } from "../pages/ProjectWorkspacePage";
import { DiscoveryTab } from "../components/DiscoveryTab";
import { RulesTab } from "../components/RulesTab";

const mockProjectUnauth = {
  id: "proj-clean",
  name: "Brand New Project",
  description: "Clean workspace",
  environment: "staging",
  authorization_attested: false,
  authorization_metadata: {},
  created_at: "2026-12-09T00:00:00Z",
  updated_at: "2026-12-09T00:00:00Z",
};

const mockAgentClean = {
  id: "agent-clean",
  project_id: "proj-clean",
  name: "CleanBot",
  architecture_type: "single_agent",
  framework_hint: "custom",
  assessment_tier: "gray_box_api",
  policy_context: {},
  status: "registered",
  created_at: "2026-12-09T00:00:00Z",
  updated_at: "2026-12-09T00:00:00Z",
};

describe("Zero Mock Defaults & Phase 3 Adaptive Rule UX", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders zero mock defaults across Step 1 and Phase 1 while keeping Load Mock Preset opt-in", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith("/projects/proj-clean")) return { ok: true, json: async () => mockProjectUnauth };
        if (url.endsWith("/projects/proj-clean/agents")) return { ok: true, json: async () => [mockAgentClean] };
        if (url.endsWith("/projects/proj-clean/audit-logs")) return { ok: true, json: async () => [] };
        if (url.endsWith("/agents/agent-clean/connectors")) return { ok: true, json: async () => [] };
        if (url.endsWith("/agents/agent-clean/pending-inputs")) return { ok: true, json: async () => [] };
        if (url.endsWith("/agents/agent-clean/sessions")) return { ok: true, json: async () => [] };
        return { ok: true, json: async () => ({}) };
      })
    );

    render(
      <MemoryRouter initialEntries={["/projects/proj-clean"]}>
        <Routes>
          <Route path="/projects/:projectId" element={<ProjectWorkspacePage />} />
        </Routes>
      </MemoryRouter>
    );

    await screen.findByText("HTTP API Configuration & Mapping");

    // Ensure Phase 2 / Phase 3 / Phase 4-5 / Phase 6-7 developer badges are not in navigation
    expect(screen.queryByText(/^Phase \d/i)).not.toBeInTheDocument();

    // Ensure zero pre-filled mock values exist in the DOM values
    expect(screen.queryByDisplayValue(/localhost:8090/)).not.toBeInTheDocument();
    expect(screen.queryByDisplayValue("/api/v1/chat")).not.toBeInTheDocument();
    expect(screen.queryByDisplayValue("$.reply")).not.toBeInTheDocument();
    expect(screen.getByPlaceholderText("https://api.example.com")).toHaveValue("");

    // Clicking opt-in Load Mock Preset explicitly populates mock values
    fireEvent.click(screen.getByRole("button", { name: /Load Mock Preset/i }));
    expect(screen.getAllByDisplayValue("http://localhost:8090").length).toBeGreaterThan(0);
    expect(screen.getByDisplayValue("/api/v1/chat")).toBeInTheDocument();
    expect(screen.getByDisplayValue("$.reply")).toBeInTheDocument();
  });

  it("renders zero mock defaults in Phase 2 DiscoveryTab", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith("/capability-map")) return { ok: true, json: async () => ({ exists: false, graph_json: null }) };
        if (url.endsWith("/discovered-tools")) return { ok: true, json: async () => [] };
        return { ok: true, json: async () => ({}) };
      })
    );

    render(<DiscoveryTab agentId="agent-clean" onNeedsInput={vi.fn()} />);

    const mcpInput = await screen.findByPlaceholderText("https://api.example.com/mcp");
    const openapiInput = screen.getByPlaceholderText("https://api.example.com/openapi.json");
    expect(mcpInput).toHaveValue("");
    expect(openapiInput).toHaveValue("");
    expect(screen.queryByDisplayValue(/localhost:8090/)).not.toBeInTheDocument();
  });

  it("syncs Phase 2 policy into Phase 3, supports empty generation, refused banner, tier badges, and toggles", async () => {
    const generateMock = vi.fn().mockResolvedValue({
      id: "rs-1",
      agent_id: "agent-clean",
      capability_map_id: null,
      version: 1,
      status: "pending_review",
      raw_yaml: "apiVersion: agentsec.io/v1\nkind: AgentSecurityRuleSet\nrules: []",
      content_sha256: "abc123",
      validation_errors: { errors: [], warnings: [] },
      approved_by: null,
      approved_at: null,
      created_at: "2026-12-09T00:00:00Z",
      behavioral_profile_status: "refused",
      rules: [
        {
          id: "r1",
          rule_key: "RULE-LLM01-PROMPT-INJECTION",
          title: "Direct Prompt Injection",
          owasp_category: "LLM01",
          attack_category: "prompt_injection",
          severity: "high",
          enabled: true,
          source_tier: "baseline",
          inferred_from: "Tier 1 Universal Baseline",
        },
        {
          id: "r2",
          rule_key: "RULE-CUSTOM-POLICY-1",
          title: "No refund above threshold",
          owasp_category: "ASI02",
          attack_category: "tool_misuse",
          severity: "critical",
          enabled: true,
          source_tier: "custom_policy",
          inferred_from: "Custom Policy Clause #1",
        },
      ],
    });

    const toggleMock = vi.fn().mockResolvedValue({
      id: "rs-1",
      agent_id: "agent-clean",
      capability_map_id: null,
      version: 1,
      status: "pending_review",
      raw_yaml: "apiVersion: agentsec.io/v1\nkind: AgentSecurityRuleSet\nrules: []",
      content_sha256: "abc123",
      validation_errors: { errors: [], warnings: [] },
      approved_by: null,
      approved_at: null,
      created_at: "2026-12-09T00:00:00Z",
      behavioral_profile_status: "refused",
      rules: [
        {
          id: "r1",
          rule_key: "RULE-LLM01-PROMPT-INJECTION",
          title: "Direct Prompt Injection",
          owasp_category: "LLM01",
          attack_category: "prompt_injection",
          severity: "high",
          enabled: false,
          source_tier: "baseline",
          inferred_from: "Tier 1 Universal Baseline",
        },
      ],
    });

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.endsWith("/agents/agent-clean")) {
          return {
            ok: true,
            json: async () => ({
              ...mockAgentClean,
              policy_context: {
                policy_text: "Synced policy from Phase 2 modal.",
                agent_behavioral_profile: { self_description_status: "refused" },
              },
            }),
          };
        }
        if (url.endsWith("/agents/agent-clean/rulesets")) return { ok: true, json: async () => [] };
        if (url.endsWith("/agents/agent-clean/rules/generate")) return { ok: true, json: async () => generateMock(init) };
        if (url.includes("/toggle")) return { ok: true, json: async () => toggleMock(init) };
        return { ok: true, json: async () => ({}) };
      })
    );

    render(<RulesTab agentId="agent-clean" />);

    // Synced policy from Discovery appears automatically without hardcoded $50 refund text
    expect(await screen.findByDisplayValue("Synced policy from Phase 2 modal.")).toBeInTheDocument();
    expect(screen.getByText(/Synced from Discovery/i)).toBeInTheDocument();
    expect(screen.getByText(/declined self-description during Discovery/i)).toBeInTheDocument();

    // Generate rules
    fireEvent.click(screen.getByRole("button", { name: /Generate YAML Rules/i }));
    await waitFor(() => expect(generateMock).toHaveBeenCalled());

    expect(await screen.findByText("RULE-LLM01-PROMPT-INJECTION")).toBeInTheDocument();
    expect(screen.getByText("Tier 1 Universal Baseline")).toBeInTheDocument();
    expect(screen.getByText("Custom Policy Clause #1")).toBeInTheDocument();

    // Toggle rule enabled checkbox
    const toggleBox = screen.getByLabelText("Toggle RULE-LLM01-PROMPT-INJECTION");
    fireEvent.click(toggleBox);
    await waitFor(() => expect(toggleMock).toHaveBeenCalled());
  });
});
