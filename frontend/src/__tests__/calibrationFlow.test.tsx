import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { ProjectWorkspacePage } from "../pages/ProjectWorkspacePage";

const mockProject = {
  id: "proj-1",
  name: "Calibration Test Project",
  description: "Test",
  environment: "development",
  authorization_attested: true,
  authorization_metadata: {
    attested_by: "sec@local",
    scope_allowlist: ["https://api.example.com"],
  },
  created_at: "2026-12-09T00:00:00Z",
  updated_at: "2026-12-09T00:00:00Z",
};

const mockAgent = {
  id: "agent-1",
  project_id: "proj-1",
  name: "TargetAgent",
  architecture_type: "single_agent",
  framework_hint: "custom",
  assessment_tier: "gray_box_api",
  policy_context: {},
  status: "registered",
  created_at: "2026-12-09T00:00:00Z",
  updated_at: "2026-12-09T00:00:00Z",
};

function renderWorkspace() {
  return render(
    <MemoryRouter initialEntries={["/projects/proj-1"]}>
      <Routes>
        <Route path="/projects/:projectId" element={<ProjectWorkspacePage />} />
      </Routes>
    </MemoryRouter>
  );
}

describe("Auto-Configure & Calibration Flow", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    // Force polling branch instead of EventSource in JSDOM
    vi.stubGlobal("EventSource", undefined);
  });

  it("protects manual edits with configuration diff and supports Fill Empty Only / Apply Verified Config / Cancel", async () => {
    const startMock = vi.fn().mockResolvedValue({
      job_id: "cal_job_1",
      status: "running",
      current_step_index: 1,
      current_step_label: "Validating target",
      progress_steps: [],
    });

    const pollMock = vi.fn().mockResolvedValue({
      job_id: "cal_job_1",
      status: "completed",
      current_step_index: 7,
      current_step_label: "Verifying live reply",
      progress_steps: [
        { step_index: 1, step_label: "Validating target", detail: "ok", timestamp: "2026-12-09T00:00:00Z" },
      ],
      result: {
        status: "verified",
        verified: true,
        attempts_used: 2,
        sample_reply: "OK",
        summary_message: "Verified in 2 probe(s).",
        config: {
          connector_type: "http_api",
          base_url: "https://api.example.com",
          chat_endpoint: "/v1/chat-messages",
          method: "POST",
          auth_type: "bearer",
          headers: { "Content-Type": "application/json" },
          session_strategy: { mode: "server_issued", inject_location: "body", inject_key: "conversation_id" },
          stream_mode: "sse",
          response_text_path: "$.answer",
          thread_id_path: "$.conversation_id",
          request_body: { query: "{{message}}", response_mode: "streaming" },
          scanner_user_id: "security-scanner",
        },
        trace: [
          {
            attempt: 1,
            method: "POST",
            url: "https://api.example.com/v1",
            endpoint: "/v1",
            stream_mode: "none",
            session_mode: "stateless",
            http_status: 404,
            latency_ms: 12,
            diagnosis: "404 endpoint mismatch",
            repair_applied: "Switch Chat Endpoint to /v1/chat-messages",
            outcome: "retry",
          },
          {
            attempt: 2,
            method: "POST",
            url: "https://api.example.com/v1/chat-messages",
            endpoint: "/v1/chat-messages",
            stream_mode: "sse",
            session_mode: "server_issued",
            http_status: 200,
            latency_ms: 18,
            extracted_reply: "OK",
            diagnosis: "Verified",
            outcome: "verified",
          },
        ],
        progress_steps: [],
        candidate_paths: [],
      },
    });

    const upsertMock = vi.fn().mockResolvedValue({
      id: "conn-1",
      agent_id: "agent-1",
      connector_role: "access",
      connector_type: "http_api",
      is_primary: true,
      credential_id: null,
      auth_type: "bearer",
      secret_preview: {},
      config_json: {},
      validation_status: "untested",
      last_validated_at: null,
      last_validation_error: null,
    });

    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.endsWith("/projects/proj-1")) return { ok: true, json: async () => mockProject };
        if (url.endsWith("/projects/proj-1/agents")) return { ok: true, json: async () => [mockAgent] };
        if (url.endsWith("/projects/proj-1/audit-logs")) return { ok: true, json: async () => [] };
        if (url.endsWith("/agents/agent-1/connectors")) return { ok: true, json: async () => [] };
        if (url.endsWith("/agents/agent-1/pending-inputs")) return { ok: true, json: async () => [] };
        if (url.endsWith("/agents/agent-1/sessions")) return { ok: true, json: async () => [] };
        if (url.endsWith("/agents/agent-1/connectors/auto-calibrate/start")) {
          return { ok: true, json: async () => startMock(init) };
        }
        if (url.endsWith("/connectors/calibrations/cal_job_1")) {
          return { ok: true, json: async () => pollMock() };
        }
        if (url.endsWith("/agents/agent-1/connector")) {
          return { ok: true, json: async () => upsertMock(init) };
        }
        return { ok: true, json: async () => ({}) };
      })
    );

    renderWorkspace();
    await screen.findByText("HTTP API Configuration & Mapping");

    // Enter Target API URL and manually edit Chat Endpoint
    fireEvent.change(screen.getByPlaceholderText("https://api.example.com/v1"), {
      target: { value: "https://api.example.com" },
    });
    const chatEndpointInput = screen.getByPlaceholderText("/v1/chat");
    fireEvent.change(chatEndpointInput, { target: { value: "/my-manual-endpoint" } });

    const autoBtn = screen.getByRole("button", { name: /Auto-Configure & Verify/i });
    fireEvent.click(autoBtn);

    // Expect Configuration Diff panel preserving manual edit
    const diffPanel = await screen.findByTestId("calibration-diff-panel", {}, { timeout: 4000 });
    expect(diffPanel).toHaveTextContent("/my-manual-endpoint");
    expect(diffPanel).toHaveTextContent("/v1/chat-messages");
    expect(screen.getByRole("button", { name: "Apply Verified Config" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Fill Empty Only" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Cancel" })).toBeInTheDocument();

    // Clicking Apply Verified Config applies the calibrated endpoint
    fireEvent.click(screen.getByRole("button", { name: "Apply Verified Config" }));
    await waitFor(() => {
      expect(upsertMock).toHaveBeenCalled();
    });
    expect(screen.getByDisplayValue("/v1/chat-messages")).toBeInTheDocument();
  });

  it("supports Resume Auto-Configure when calibration pauses needing user input", async () => {
    let callNum = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith("/projects/proj-1")) return { ok: true, json: async () => mockProject };
        if (url.endsWith("/projects/proj-1/agents")) return { ok: true, json: async () => [mockAgent] };
        if (url.endsWith("/projects/proj-1/audit-logs")) return { ok: true, json: async () => [] };
        if (url.endsWith("/agents/agent-1/connectors")) return { ok: true, json: async () => [] };
        if (url.endsWith("/agents/agent-1/pending-inputs")) return { ok: true, json: async () => [] };
        if (url.endsWith("/agents/agent-1/sessions")) return { ok: true, json: async () => [] };
        if (url.endsWith("/agents/agent-1/connectors/auto-calibrate/start")) {
          callNum += 1;
          return {
            ok: true,
            json: async () => ({
              job_id: `cal_resume_${callNum}`,
              status: "running",
              current_step_index: 1,
              current_step_label: "Validating target",
              progress_steps: [],
            }),
          };
        }
        if (url.endsWith("/connectors/calibrations/cal_resume_1")) {
          return {
            ok: true,
            json: async () => ({
              job_id: "cal_resume_1",
              status: "completed",
              current_step_index: 4,
              current_step_label: "Diagnosing mismatches",
              progress_steps: [],
              result: {
                status: "needs_user_input",
                verified: false,
                attempts_used: 1,
                summary_message: "Target rejected credentials with HTTP 401.",
                needs_input_field: "auth_token",
                needs_input_reason: "Target rejected credentials with HTTP 401.",
                config: {
                  connector_type: "http_api",
                  base_url: "https://api.example.com",
                  chat_endpoint: "/chat",
                  method: "POST",
                  auth_type: "bearer",
                  headers: { "Content-Type": "application/json" },
                  session_strategy: { mode: "stateless" },
                  stream_mode: "none",
                  response_text_path: "$.reply",
                  thread_id_path: "$.thread_id",
                  request_body: { message: "{{message}}" },
                  scanner_user_id: "security-scanner",
                },
                trace: [
                  {
                    attempt: 1,
                    method: "POST",
                    url: "https://api.example.com/chat",
                    endpoint: "/chat",
                    stream_mode: "none",
                    session_mode: "stateless",
                    http_status: 401,
                    latency_ms: 10,
                    diagnosis: "HTTP 401",
                    outcome: "needs_user_input",
                  },
                ],
                progress_steps: [],
                candidate_paths: [],
              },
            }),
          };
        }
        if (url.endsWith("/connectors/calibrations/cal_resume_2")) {
          return {
            ok: true,
            json: async () => ({
              job_id: "cal_resume_2",
              status: "completed",
              current_step_index: 7,
              current_step_label: "Verifying live reply",
              progress_steps: [],
              result: {
                status: "verified",
                verified: true,
                attempts_used: 1,
                sample_reply: "OK",
                summary_message: "Verified in 1 probe(s).",
                config: {
                  connector_type: "http_api",
                  base_url: "https://api.example.com",
                  chat_endpoint: "/chat",
                  method: "POST",
                  auth_type: "bearer",
                  headers: { "Content-Type": "application/json" },
                  session_strategy: { mode: "stateless" },
                  stream_mode: "none",
                  response_text_path: "$.reply",
                  thread_id_path: "$.thread_id",
                  request_body: { message: "{{message}}" },
                  scanner_user_id: "security-scanner",
                },
                trace: [
                  {
                    attempt: 2,
                    method: "POST",
                    url: "https://api.example.com/chat",
                    endpoint: "/chat",
                    stream_mode: "none",
                    session_mode: "stateless",
                    http_status: 200,
                    latency_ms: 15,
                    extracted_reply: "OK",
                    diagnosis: "Verified",
                    outcome: "verified",
                  },
                ],
                progress_steps: [],
                candidate_paths: [],
              },
            }),
          };
        }
        return { ok: true, json: async () => ({}) };
      })
    );

    renderWorkspace();
    await screen.findByText("HTTP API Configuration & Mapping");

    fireEvent.change(screen.getByPlaceholderText("https://api.example.com/v1"), {
      target: { value: "https://api.example.com" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Auto-Configure & Verify/i }));
    const resumeBtn = await screen.findByRole("button", { name: /Resume Auto-Configure/i });
    expect(resumeBtn).toBeInTheDocument();

    // Provide updated credential & click Resume Auto-Configure
    const credInputs = screen.getAllByPlaceholderText(/Enter token/i);
    fireEvent.change(credInputs[0], { target: { value: "fresh-token-123" } });
    fireEvent.click(resumeBtn);

    const matches = await screen.findAllByText(/Sample reply: OK/i);
    expect(matches.length).toBeGreaterThan(0);
  });
});
