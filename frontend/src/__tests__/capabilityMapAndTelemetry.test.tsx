import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { DiscoveryTab } from "../components/DiscoveryTab";
import { ReportsTab } from "../components/ReportsTab";

describe("Capability Map Layout, Auto-Detect Discovery & Telemetry UI", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    if (typeof globalThis.ResizeObserver === "undefined") {
      globalThis.ResizeObserver = class ResizeObserver {
        observe() {}
        unobserve() {}
        disconnect() {}
      };
    }
  });

  it("auto-detects endpoints, renders hierarchical Capability Map with hub grouping, and filters nodes", async () => {
    const openapiNodes = Array.from({ length: 10 }, (_, idx) => ({
      id: `tool:openapi:op_${idx}`,
      kind: "openapi_op",
      label: `booking_operation_${idx}`,
      sensitivity_tags: idx === 0 ? ["financial", "state_mutating"] : ["read_only"],
      source: "openapi",
      confidence: 0.95,
    }));

    const capMap = {
      exists: true,
      id: "cm-1",
      version: 1,
      graph_json: {
        schema_version: "1.0",
        topology_type: "orchestrator_subagents",
        assessment_tier_achieved: "protocol_policy",
        nodes: [
          { id: "agent:travel", kind: "agent", label: "TravelSupervisor", role: "orchestrator", source: "user_declared", confidence: 1 },
          { id: "agent:sub:hotel", kind: "agent", label: "HotelSubAgent", role: "sub_agent", source: "otel_trace", confidence: 0.98 },
          { id: "mcp:travel-mcp", kind: "mcp_server", label: "travel-mcp", source: "mcp", confidence: 1 },
          { id: "tool:mcp:search_hotels", kind: "tool", label: "search_hotels", sensitivity_tags: ["read_only"], source: "mcp", confidence: 1 },
          { id: "tool:mcp:create_booking", kind: "tool", label: "create_booking", sensitivity_tags: ["financial", "state_mutating"], source: "mcp", confidence: 1 },
          ...openapiNodes,
        ],
        edges: [],
        trust_boundaries: [{ name: "TravelSupervisor -> create_booking", risk: "Financial mutation" }],
        gaps: [],
      },
    };

    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/discover/auto-detect")) {
        return {
          ok: true,
          json: async () => ({
            mcp_endpoint: "http://localhost:8091/mcp",
            openapi_url: "http://localhost:8091/openapi.json",
            mcp_tools_count: 2,
            openapi_operations_count: 10,
            notes: ["Auto-detected OpenAPI (10 ops) and MCP (2 tools)."],
            auth_errors: [],
          }),
        };
      }
      if (url.endsWith("/capability-map")) return { ok: true, json: async () => capMap };
      if (url.endsWith("/discovered-tools")) return { ok: true, json: async () => [] };
      if (url.endsWith("/telemetry/status")) {
        return {
          ok: true,
          json: async () => ({
            agent_id: "agent-1",
            status: "Awaiting Traces",
            trace_count: 0,
            span_count: 0,
            last_trace_at: null,
            service_names: [],
            configured_service_name: "travel-svc",
            collector_url: "",
            mode: "otlp_http",
            enabled: true,
            error_detail: null,
            otlp_ingest_url: "/v1/agents/agent-1/traces",
            otlp_shared_url: "/v1/traces",
            sdk_webhook_url: "/api/v1/telemetry/sdk-event",
          }),
        };
      }
      return { ok: true, json: async () => ({}) };
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<DiscoveryTab agentId="agent-1" onNeedsInput={vi.fn()} />);

    await waitFor(() => {
      expect(screen.getByPlaceholderText("https://api.example.com/mcp")).toHaveValue("http://localhost:8091/mcp");
      expect(screen.getByPlaceholderText("https://api.example.com/openapi.json")).toHaveValue("http://localhost:8091/openapi.json");
    });

    // Synthetic OpenAPI hub groups 10 endpoints cleanly rather than fanning 10 wires out of root agent
    expect(await screen.findByText(/OpenAPI REST API \(10 endpoints\)/i)).toBeInTheDocument();
    expect(screen.getByText(/Telemetry: Awaiting Traces/i)).toBeInTheDocument();

    // Filter pills work without crash
    fireEvent.click(screen.getByRole("button", { name: "High-Risk Only" }));
    expect(screen.getByText("create_booking")).toBeInTheDocument();
  });

  it("renders truthful 5-state Telemetry Status panel and saves telemetry config in ReportsTab", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes("/assessments")) return { ok: true, json: async () => [] };
      if (url.endsWith("/traces")) return { ok: true, json: async () => [] };
      if (url.endsWith("/telemetry/status")) {
        return {
          ok: true,
          json: async () => ({
            agent_id: "agent-1",
            status: "Awaiting Traces",
            trace_count: 0,
            span_count: 0,
            last_trace_at: null,
            service_names: [],
            configured_service_name: "",
            collector_url: "",
            mode: "otlp_http",
            enabled: true,
            error_detail: null,
            otlp_ingest_url: "/v1/agents/agent-1/traces",
            otlp_shared_url: "/v1/traces",
            sdk_webhook_url: "/api/v1/telemetry/sdk-event",
          }),
        };
      }
      if (url.endsWith("/telemetry/config") && init?.method === "PUT") {
        return {
          ok: true,
          json: async () => ({
            agent_id: "agent-1",
            status: "Error",
            trace_count: 0,
            span_count: 0,
            last_trace_at: null,
            service_names: [],
            configured_service_name: "travel-svc",
            collector_url: "http://bad-collector:4318",
            mode: "otlp_collector",
            enabled: true,
            error_detail: "Telemetry collector check failed: connection refused",
            otlp_ingest_url: "/v1/agents/agent-1/traces",
            otlp_shared_url: "/v1/traces",
            sdk_webhook_url: "/api/v1/telemetry/sdk-event",
          }),
        };
      }
      return { ok: true, json: async () => [] };
    });
    vi.stubGlobal("fetch", fetchMock);

    render(<ReportsTab agentId="agent-1" />);

    expect(await screen.findByTestId("telemetry-status-badge")).toHaveTextContent("Awaiting Traces");
    fireEvent.click(screen.getByRole("button", { name: /Configure Telemetry/i }));
    fireEvent.click(screen.getByRole("button", { name: /Save Telemetry Config/i }));

    await waitFor(() => {
      expect(screen.getByTestId("telemetry-status-badge")).toHaveTextContent("Error");
      expect(screen.getByText(/connection refused/i)).toBeInTheDocument();
    });
  });
});
