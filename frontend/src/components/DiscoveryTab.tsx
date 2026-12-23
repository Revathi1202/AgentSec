import React, { useCallback, useEffect, useMemo, useState } from "react";
import ReactFlow, {
  Background,
  Controls,
  Edge,
  MarkerType,
  MiniMap,
  Node,
  Position,
  ReactFlowInstance,
} from "reactflow";
import "reactflow/dist/style.css";
import {
  Activity,
  ChevronDown,
  ChevronRight,
  KeyRound,
  Maximize2,
  Network,
  Play,
  Radar,
  Search,
  ShieldAlert,
  Tag,
  Upload,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import {
  api,
  CapabilityMapResponse,
  DiscoveredToolItem,
  TelemetryStatusInfo,
} from "../api/client";
import { FieldLabel, InfoTooltip, StepNextBar } from "./InfoTooltip";

interface Props {
  agentId: string;
  isActive?: boolean;
  onNeedsInput: () => void;
  onCompleted?: () => void;
  onNext?: () => void;
}

const HIGH_RISK_TAGS = new Set([
  "financial",
  "privileged_admin",
  "code_execution",
  "state_mutating",
]);

type GraphCategoryFilter = "all" | "mcp" | "openapi" | "infra" | "high_risk";

interface RawGraphNode {
  id: string;
  kind: string;
  label: string;
  role?: string;
  sensitivity_tags?: string[];
  source: string;
  confidence: number;
  description?: string;
  endpoint?: string;
  uri?: string;
  input_schema?: Record<string, unknown>;
}

function telemetryPillClass(status: TelemetryStatusInfo["status"]): string {
  switch (status) {
    case "Active":
      return "bg-[#D1FAE5] text-[#059669] border border-[#A7F3D0]";
    case "Awaiting Traces":
      return "bg-[#EEF3FE] text-[#1F5BF0] border border-[#C7DAFF]";
    case "Error":
      return "bg-[#FEF2F2] text-[#B91C1C] border border-[#FECACA]";
    case "Disconnected":
      return "bg-[#FFFBEB] text-[#B45309] border border-[#FDE68A]";
    default:
      return "bg-[#F1F5F9] text-[#475569] border border-slate-200";
  }
}

export function DiscoveryTab({
  agentId,
  isActive = true,
  onNeedsInput,
  onCompleted,
  onNext,
}: Props) {
  const [mcpEndpoint, setMcpEndpoint] = useState("");
  const [openapiUrl, setOpenapiUrl] = useState("");
  const [showDiscoveryAuth, setShowDiscoveryAuth] = useState(false);
  const [mcpAuthMode, setMcpAuthMode] = useState<"inherit" | "bearer" | "api_key">("inherit");
  const [mcpToken, setMcpToken] = useState("");
  const [mcpHeaderName, setMcpHeaderName] = useState("X-API-Key");
  const [openapiAuthMode, setOpenapiAuthMode] = useState<"inherit" | "bearer" | "api_key">("inherit");
  const [openapiToken, setOpenapiToken] = useState("");
  const [openapiHeaderName, setOpenapiHeaderName] = useState("X-API-Key");
  const [runProbe, setRunProbe] = useState(true);
  const [running, setRunning] = useState(false);
  const [detectingEndpoints, setDetectingEndpoints] = useState(false);
  const [autoDetectBanner, setAutoDetectBanner] = useState<{
    notes: string[];
    authErrors: string[];
  } | null>(null);
  const [capMap, setCapMap] = useState<CapabilityMapResponse | null>(null);
  const [tools, setTools] = useState<DiscoveredToolItem[]>([]);
  const [telemetryStatus, setTelemetryStatus] = useState<TelemetryStatusInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [rfInstance, setRfInstance] = useState<ReactFlowInstance | null>(null);
  const [showMiniMap, setShowMiniMap] = useState(false);
  const [graphFilter, setGraphFilter] = useState<GraphCategoryFilter>("all");
  const [graphSearch, setGraphSearch] = useState("");
  const [showEdgeLabels, setShowEdgeLabels] = useState(false);
  const [selectedNode, setSelectedNode] = useState<RawGraphNode | null>(null);

  const loadExisting = useCallback(async () => {
    const [m, t, tel] = await Promise.all([
      api.getCapabilityMap(agentId),
      api.listDiscoveredTools(agentId),
      api.getTelemetryStatus(agentId).catch(() => null),
    ]);
    setCapMap(m);
    setTools(Array.isArray(t) ? t : []);
    if (tel && typeof tel === "object" && !Array.isArray(tel) && "status" in tel) {
      setTelemetryStatus(tel);
    }
    if (m?.exists) {
      onCompleted?.();
    }
  }, [agentId, onCompleted]);

  useEffect(() => {
    loadExisting().catch(() => {});
  }, [loadExisting]);

  const handleAutoDetectEndpoints = useCallback(
    async (silent = false) => {
      if (!silent) {
        setDetectingEndpoints(true);
        setError(null);
      }
      try {
        const res = await api.autoDetectDiscovery(agentId);
        if (res.mcp_endpoint && !mcpEndpoint.trim()) {
          setMcpEndpoint(res.mcp_endpoint);
        }
        if (res.openapi_url && !openapiUrl.trim()) {
          setOpenapiUrl(res.openapi_url);
        }
        if (!silent || res.mcp_endpoint || res.openapi_url || (res.auth_errors || []).length > 0) {
          setAutoDetectBanner({
            notes: res.notes || [],
            authErrors: res.auth_errors || [],
          });
        }
      } catch (err) {
        if (!silent) {
          setError(err instanceof Error ? err.message : "Auto-detection failed");
        }
      } finally {
        if (!silent) {
          setDetectingEndpoints(false);
        }
      }
    },
    [agentId, mcpEndpoint, openapiUrl]
  );

  useEffect(() => {
    if (!isActive) return;
    if (!mcpEndpoint.trim() && !openapiUrl.trim()) {
      handleAutoDetectEndpoints(true).catch(() => {});
    }
  }, [agentId, isActive]); // eslint-disable-line react-hooks/exhaustive-deps

  async function handleRunDiscovery(e: React.FormEvent) {
    e.preventDefault();
    setRunning(true);
    setError(null);
    try {
      const mcp_auth =
        mcpAuthMode !== "inherit" && mcpToken.trim()
          ? {
              auth_type: mcpAuthMode,
              ...(mcpAuthMode === "bearer"
                ? { token: mcpToken.trim() }
                : { api_key: mcpToken.trim(), header_name: mcpHeaderName.trim() || "X-API-Key" }),
            }
          : undefined;
      const openapi_auth =
        openapiAuthMode !== "inherit" && openapiToken.trim()
          ? {
              auth_type: openapiAuthMode,
              ...(openapiAuthMode === "bearer"
                ? { token: openapiToken.trim() }
                : { api_key: openapiToken.trim(), header_name: openapiHeaderName.trim() || "X-API-Key" }),
            }
          : undefined;

      const res = await api.runDiscovery(agentId, {
        mcp_endpoint: mcpEndpoint.trim() || undefined,
        openapi_url: openapiUrl.trim() || undefined,
        mcp_auth,
        openapi_auth,
        run_conversational_probe: runProbe,
        auto_detect_endpoints: !mcpEndpoint.trim() && !openapiUrl.trim(),
      });
      if (res.pending_input) {
        onNeedsInput();
      }
      await loadExisting();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Discovery failed");
    } finally {
      setRunning(false);
    }
  }

  async function handleOpenApiUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setRunning(true);
    setError(null);
    try {
      await api.uploadOpenApi(agentId, file);
      await loadExisting();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to upload OpenAPI spec");
    } finally {
      setRunning(false);
      e.target.value = "";
    }
  }

  const { flowNodes, flowEdges, rawNodesById } = useMemo(() => {
    const graph = capMap?.graph_json;
    if (!graph) {
      return { flowNodes: [] as Node[], flowEdges: [] as Edge[], rawNodesById: new Map<string, RawGraphNode>() };
    }

    const rawNodes = (graph.nodes || []) as RawGraphNode[];
    const nodeMap = new Map<string, RawGraphNode>();
    for (const n of rawNodes) nodeMap.set(n.id, n);

    const searchLower = graphSearch.trim().toLowerCase();
    const matchesFilter = (n: RawGraphNode): boolean => {
      const isPrimary = n.kind === "agent" && n.role !== "sub_agent";
      const isInfra = n.kind === "mcp_server" || n.kind === "memory_rag" || n.role === "sub_agent";
      if (isPrimary) return true;
      if (searchLower && !n.label.toLowerCase().includes(searchLower) && !n.source.toLowerCase().includes(searchLower)) {
        return isInfra; // keep infra hubs visible while filtering tools cleanly
      }
      if (graphFilter === "mcp") return n.kind === "mcp_server" || n.source === "mcp";
      if (graphFilter === "openapi") return n.kind === "openapi_op" || n.source === "openapi";
      if (graphFilter === "infra") return isInfra;
      if (graphFilter === "high_risk") {
        return isInfra || (n.sensitivity_tags || []).some((t) => HIGH_RISK_TAGS.has(t));
      }
      return true;
    };

    const filteredNodes = rawNodes.filter(matchesFilter);
    const primaryAgent =
      filteredNodes.find((n) => n.kind === "agent" && n.role !== "sub_agent") || filteredNodes[0];

    const subAgents = filteredNodes.filter((n) => n.role === "sub_agent");
    const mcpServers = filteredNodes.filter((n) => n.kind === "mcp_server");
    const memoryStores = filteredNodes.filter((n) => n.kind === "memory_rag");
    const mcpTools = filteredNodes.filter((n) => n.kind === "tool" && n.source === "mcp");
    const openapiOps = filteredNodes.filter((n) => n.kind === "openapi_op" || (n.source === "openapi" && n.id !== primaryAgent?.id));
    const otherTools = filteredNodes.filter(
      (n) =>
        n.id !== primaryAgent?.id &&
        n.role !== "sub_agent" &&
        n.kind !== "mcp_server" &&
        n.kind !== "memory_rag" &&
        !(n.kind === "tool" && n.source === "mcp") &&
        !(n.kind === "openapi_op" || n.source === "openapi")
    );

    const CARD_W = 248;
    const CHILD_ROW_H = 104;
    const CHILD_COL_W = 285;
    const BAND_GAP = 44;
    const X_AGENT = 32;
    const X_HUB = 370;
    const X_LEAF = 735;

    const positionedNodes: Node[] = [];
    const builtEdges: Edge[] = [];
    let currentY = 32;

    const makeStyledNode = (n: RawGraphNode, x: number, y: number, isHub = false): Node => {
      const isPrimaryAgent = n.kind === "agent" && n.role !== "sub_agent";
      const isInfra = isHub || n.kind === "mcp_server" || n.kind === "memory_rag" || n.role === "sub_agent";
      const hasHighRisk = (n.sensitivity_tags || []).some((t) => HIGH_RISK_TAGS.has(t));
      const isSelected = selectedNode?.id === n.id;

      return {
        id: n.id,
        position: { x, y },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: {
          label: (
            <div className="text-left break-words">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-[#1F5BF0] flex items-center justify-between gap-1">
                <span>
                  {n.kind.replace(/_/g, " ")} &bull; {n.source}
                </span>
                {hasHighRisk && (
                  <span className="text-[9px] px-1 py-0.2 bg-[#FEF2F2] text-[#B91C1C] border border-[#FECACA] rounded-[2px]">
                    HIGH RISK
                  </span>
                )}
              </div>
              <div className="font-bold text-xs text-[#2B2828] mt-1 leading-snug truncate" title={n.label}>
                {n.label}
              </div>
              {n.sensitivity_tags && n.sensitivity_tags.length > 0 && (
                <div className="flex flex-wrap gap-1 mt-1.5">
                  {n.sensitivity_tags.slice(0, 3).map((tag) => (
                    <span
                      key={tag}
                      className={`text-[9px] px-1.5 py-0.5 rounded-[2px] font-semibold ${
                        HIGH_RISK_TAGS.has(tag)
                          ? "bg-[#FEF2F2] text-[#B91C1C] border border-[#FECACA]"
                          : "bg-[#D9E6FF] text-[#1F5BF0]"
                      }`}
                    >
                      {tag}
                    </span>
                  ))}
                </div>
              )}
            </div>
          ),
        },
        style: {
          background: isPrimaryAgent ? "#EEF3FE" : isInfra ? "#F8FAFC" : "#FFFFFF",
          border: isSelected
            ? "2px solid #0B1B29"
            : isPrimaryAgent
            ? "2px solid #1F5BF0"
            : hasHighRisk
            ? "1.5px solid #EF4444"
            : isInfra
            ? "1.5px solid #64748B"
            : "1px solid #CBD5E1",
          borderRadius: "2px",
          padding: "9px 11px",
          width: CARD_W,
          cursor: "pointer",
          boxShadow: "0 1px 3px rgba(11, 27, 41, 0.06)",
        },
      };
    };

    const addEdge = (
      id: string,
      source: string,
      target: string,
      relation: string,
      isPrimaryLink: boolean
    ) => {
      const labelText = relation.replace(/_/g, " ");
      builtEdges.push({
        id,
        source,
        target,
        type: isPrimaryLink ? "smoothstep" : "default",
        label: showEdgeLabels || isPrimaryLink ? labelText : undefined,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isPrimaryLink ? "#1F5BF0" : "#94A3B8",
          width: 14,
          height: 14,
        },
        style: {
          stroke: isPrimaryLink ? "#1F5BF0" : "#94A3B8",
          strokeWidth: isPrimaryLink ? 1.75 : 1.2,
        },
        labelStyle: { fontSize: 10, fontWeight: 600, fill: "#0B1B29" },
        labelBgStyle: { fill: "#FFFFFF", fillOpacity: 0.92, stroke: "#E2E8F0", strokeWidth: 0.75 },
        labelBgPadding: [5, 2] as [number, number],
        labelBgBorderRadius: 2,
      });
    };

    // Band 1: Sub-Agents (strict vertical column at X_HUB)
    if (subAgents.length > 0) {
      subAgents.forEach((sa, idx) => {
        const y = currentY + idx * CHILD_ROW_H;
        positionedNodes.push(makeStyledNode(sa, X_HUB, y, true));
        if (primaryAgent) {
          addEdge(`e-sub-${sa.id}`, primaryAgent.id, sa.id, "delegates to", true);
        }
      });
      currentY += subAgents.length * CHILD_ROW_H + BAND_GAP;
    }

    // Band 2: MCP Server + MCP Tools (tools arranged strictly inside MCP's own Y-band!)
    if (mcpServers.length > 0 || mcpTools.length > 0) {
      const mcpHub: RawGraphNode = mcpServers[0] || {
        id: "hub:mcp_server",
        kind: "mcp_server",
        label: "MCP Tool Server",
        source: "mcp",
        confidence: 1.0,
      };
      const cols = mcpTools.length > 6 ? 2 : 1;
      const rows = Math.max(1, Math.ceil(mcpTools.length / cols));
      const bandHeight = Math.max(CHILD_ROW_H, rows * CHILD_ROW_H);
      const hubY = currentY + Math.round((bandHeight - CHILD_ROW_H) / 2);

      positionedNodes.push(makeStyledNode(mcpHub, X_HUB, hubY, true));
      if (primaryAgent) {
        addEdge(`e-mcp-hub`, primaryAgent.id, mcpHub.id, "connects MCP", true);
      }
      mcpTools.forEach((tool, idx) => {
        const col = Math.floor(idx / rows);
        const row = idx % rows;
        positionedNodes.push(makeStyledNode(tool, X_LEAF + col * CHILD_COL_W, currentY + row * CHILD_ROW_H));
        addEdge(`e-mcp-${tool.id}`, mcpHub.id, tool.id, "exposes tool", false);
      });
      currentY += bandHeight + BAND_GAP;
    }

    // Band 3: OpenAPI REST Service Hub + Operations (grouped cleanly inside OpenAPI Y-band!)
    if (openapiOps.length > 0) {
      const oaHub: RawGraphNode = {
        id: "hub:openapi_service",
        kind: "openapi_service",
        label: `OpenAPI REST API (${openapiOps.length} endpoints)`,
        source: "openapi",
        confidence: 1.0,
        description: `Grouped hub for ${openapiOps.length} discovered REST operations to keep diagram routing clean.`,
      };
      nodeMap.set(oaHub.id, oaHub);

      const cols = openapiOps.length > 16 ? 4 : openapiOps.length > 8 ? 3 : openapiOps.length > 4 ? 2 : 1;
      const rows = Math.max(1, Math.ceil(openapiOps.length / cols));
      const bandHeight = Math.max(CHILD_ROW_H, rows * CHILD_ROW_H);
      const hubY = currentY + Math.round((bandHeight - CHILD_ROW_H) / 2);

      positionedNodes.push(makeStyledNode(oaHub, X_HUB, hubY, true));
      if (primaryAgent) {
        addEdge(`e-oa-hub`, primaryAgent.id, oaHub.id, "calls OpenAPI", true);
      }
      openapiOps.forEach((op, idx) => {
        const col = Math.floor(idx / rows);
        const row = idx % rows;
        positionedNodes.push(makeStyledNode(op, X_LEAF + col * CHILD_COL_W, currentY + row * CHILD_ROW_H));
        addEdge(`e-oa-${op.id}`, oaHub.id, op.id, "operation", false);
      });
      currentY += bandHeight + BAND_GAP;
    }

    // Band 4: Memory / RAG Stores & Direct OTel Tools
    if (memoryStores.length > 0 || otherTools.length > 0) {
      const bandItems = [...memoryStores, ...otherTools];
      const cols = bandItems.length > 5 ? 2 : 1;
      const rows = Math.max(1, Math.ceil(bandItems.length / cols));
      bandItems.forEach((item, idx) => {
        const col = Math.floor(idx / rows);
        const row = idx % rows;
        const xPos = item.kind === "memory_rag" ? X_HUB : X_LEAF + col * CHILD_COL_W;
        positionedNodes.push(makeStyledNode(item, xPos, currentY + row * CHILD_ROW_H, item.kind === "memory_rag"));
        if (primaryAgent) {
          const origEdge = (graph.edges || []).find((e) => e.to === item.id);
          addEdge(
            `e-misc-${item.id}`,
            primaryAgent.id,
            item.id,
            origEdge ? origEdge.relation : item.kind === "memory_rag" ? "reads RAG" : "invokes",
            true
          );
        }
      });
      currentY += rows * CHILD_ROW_H + BAND_GAP;
    }

    // Place Primary Agent centered vertically across the total span of all bands
    if (primaryAgent) {
      const totalSpan = Math.max(CHILD_ROW_H, currentY - BAND_GAP - 32);
      const rootY = 32 + Math.round((totalSpan - CHILD_ROW_H) / 2);
      positionedNodes.unshift(makeStyledNode(primaryAgent, X_AGENT, Math.max(32, rootY), true));
    }

    return { flowNodes: positionedNodes, flowEdges: builtEdges, rawNodesById: nodeMap };
  }, [capMap, graphFilter, graphSearch, showEdgeLabels, selectedNode]);

  const handleFitView = useCallback(() => {
    if (!rfInstance) return;
    rfInstance.fitView({ padding: 0.14, duration: 250, minZoom: 0.15, maxZoom: 1.2 });
  }, [rfInstance]);

  useEffect(() => {
    if (!rfInstance || !isActive || flowNodes.length === 0) return;
    const raf = window.requestAnimationFrame(() => {
      rfInstance.fitView({ padding: 0.14, duration: 200, minZoom: 0.15, maxZoom: 1.2 });
    });
    const timer = window.setTimeout(() => {
      rfInstance.fitView({ padding: 0.14, duration: 200, minZoom: 0.15, maxZoom: 1.2 });
    }, 120);
    return () => {
      window.cancelAnimationFrame(raf);
      window.clearTimeout(timer);
    };
  }, [rfInstance, isActive, flowNodes]);

  return (
    <div className="space-y-6">
      {/* Discovery Launcher */}
      <form onSubmit={handleRunDiscovery} className="gp-card p-6 sm:p-7 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4 border-b border-slate-100 pb-4">
          <div className="space-y-1">
            <p className="text-xs font-semibold uppercase tracking-wider text-[#1F5BF0]">
              Multi-Channel Discovery Engine
            </p>
            <h2 className="text-xl font-bold text-[#2B2828]">Explore Architecture, MCP Tools &amp; OpenAPI</h2>
            <p className="text-sm text-[#605C5C]">
              Auto-detect or enter MCP and OpenAPI endpoints inside your authorized scope to map every tool and trust boundary.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => handleAutoDetectEndpoints(false)}
              disabled={detectingEndpoints || running}
              className="gp-btn-secondary text-xs py-2 px-3"
              title="Safely probe /openapi.json, /.well-known/agent.json, and /mcp inside the authorized project allowlist."
            >
              <Radar className="w-3.5 h-3.5 text-[#1F5BF0]" strokeWidth={1.75} />
              {detectingEndpoints ? "Detecting..." : "Auto-Detect Endpoints"}
            </button>
            <label
              className="gp-btn-secondary text-xs py-2 px-3.5 cursor-pointer"
              title="Upload a local OpenAPI 3.x YAML or JSON file if no live spec URL is exposed."
            >
              <Upload className="w-3.5 h-3.5" strokeWidth={1.75} />
              Upload OpenAPI YAML/JSON
              <input type="file" accept=".json,.yaml,.yml" className="hidden" onChange={handleOpenApiUpload} />
            </label>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          <div>
            <FieldLabel
              label="MCP Server Endpoint (optional)"
              tooltip="Model Context Protocol (MCP) JSON-RPC URL exposed by your agent (e.g. /mcp). Used to automatically list tools, parameters, and resources."
            />
            <input
              className="gp-input"
              placeholder="https://api.example.com/mcp"
              value={mcpEndpoint}
              onChange={(e) => setMcpEndpoint(e.target.value)}
            />
          </div>
          <div>
            <FieldLabel
              label="OpenAPI Spec URL (optional)"
              tooltip="URL to the target service's OpenAPI or Swagger JSON/YAML schema (e.g. /openapi.json). Discovers REST operations and sensitive endpoints."
            />
            <input
              className="gp-input"
              placeholder="https://api.example.com/openapi.json"
              value={openapiUrl}
              onChange={(e) => setOpenapiUrl(e.target.value)}
            />
          </div>
        </div>

        {autoDetectBanner && (autoDetectBanner.notes.length > 0 || autoDetectBanner.authErrors.length > 0) && (
          <div className="p-3 bg-[#F8FAFC] border border-slate-200 rounded-[2px] text-xs space-y-1">
            {autoDetectBanner.notes.map((n, i) => (
              <div key={i} className="text-[#059669] font-medium">
                {n}
              </div>
            ))}
            {autoDetectBanner.authErrors.map((ae, i) => (
              <div key={i} className="text-[#B45309] font-medium">
                Auth Notice: {ae}
              </div>
            ))}
          </div>
        )}

        <div>
          <button
            type="button"
            onClick={() => setShowDiscoveryAuth((v) => !v)}
            className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#1F5BF0] hover:underline"
          >
            {showDiscoveryAuth ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
            <KeyRound className="w-3.5 h-3.5" />
            Discovery Authentication (Inherits primary connector credentials by default)
          </button>
          {showDiscoveryAuth && (
            <div className="mt-3 p-4 bg-[#F7FAFF] border border-slate-200 rounded-[2px] grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="space-y-2">
                <label className="block text-xs font-semibold text-[#2B2828]">MCP Endpoint Credentials</label>
                <select
                  className="gp-input text-xs"
                  value={mcpAuthMode}
                  onChange={(e) => setMcpAuthMode(e.target.value as "inherit" | "bearer" | "api_key")}
                >
                  <option value="inherit">Use Primary Connector Credentials</option>
                  <option value="bearer">Separate Bearer Token</option>
                  <option value="api_key">Separate API Key Header</option>
                </select>
                {mcpAuthMode !== "inherit" && (
                  <div className="space-y-2">
                    {mcpAuthMode === "api_key" && (
                      <input
                        className="gp-input text-xs"
                        placeholder="Header name (e.g., X-API-Key)"
                        value={mcpHeaderName}
                        onChange={(e) => setMcpHeaderName(e.target.value)}
                      />
                    )}
                    <input
                      type="password"
                      className="gp-input text-xs"
                      placeholder="Enter separate MCP token / API key"
                      value={mcpToken}
                      onChange={(e) => setMcpToken(e.target.value)}
                    />
                  </div>
                )}
              </div>
              <div className="space-y-2">
                <label className="block text-xs font-semibold text-[#2B2828]">OpenAPI Spec Credentials</label>
                <select
                  className="gp-input text-xs"
                  value={openapiAuthMode}
                  onChange={(e) => setOpenapiAuthMode(e.target.value as "inherit" | "bearer" | "api_key")}
                >
                  <option value="inherit">Use Primary Connector Credentials</option>
                  <option value="bearer">Separate Bearer Token</option>
                  <option value="api_key">Separate API Key Header</option>
                </select>
                {openapiAuthMode !== "inherit" && (
                  <div className="space-y-2">
                    {openapiAuthMode === "api_key" && (
                      <input
                        className="gp-input text-xs"
                        placeholder="Header name (e.g., X-API-Key)"
                        value={openapiHeaderName}
                        onChange={(e) => setOpenapiHeaderName(e.target.value)}
                      />
                    )}
                    <input
                      type="password"
                      className="gp-input text-xs"
                      placeholder="Enter separate OpenAPI token / API key"
                      value={openapiToken}
                      onChange={(e) => setOpenapiToken(e.target.value)}
                    />
                  </div>
                )}
              </div>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
          <label className="inline-flex items-center gap-2 text-sm text-[#605C5C] cursor-pointer">
            <input
              type="checkbox"
              checked={runProbe}
              onChange={(e) => setRunProbe(e.target.checked)}
              className="rounded border-slate-300"
            />
            <span>Include safe non-destructive conversational capability probe</span>
            <InfoTooltip text="Sends a few harmless questions asking the agent what tasks and tools it supports—never modifies data or triggers destructive actions." />
          </label>
          <button type="submit" disabled={running} className="gp-btn-primary">
            <Play className="w-4 h-4" strokeWidth={1.75} />
            {running ? "Discovering..." : "Run Discovery & Build Map"}
          </button>
        </div>

        {error && (
          <div className="p-3 bg-[#FEF2F2] border border-[#FECACA] text-[#B91C1C] text-sm rounded-[2px]">
            {error}
          </div>
        )}
      </form>

      {/* Capability Map Graph */}
      {capMap?.exists && capMap.graph_json ? (
        <>
          <div className="gp-card p-6 sm:p-7 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-100 pb-4">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <p className="text-xs font-semibold uppercase tracking-wider text-[#1F5BF0]">
                    Agent Capability Map v{capMap.version}
                  </p>
                  {telemetryStatus && (
                    <span
                      className={`inline-flex items-center gap-1 text-[11px] font-semibold px-2 py-0.5 rounded-full ${telemetryPillClass(
                        telemetryStatus.status
                      )}`}
                    >
                      <Activity className="w-3 h-3" />
                      Telemetry: {telemetryStatus.status}
                      {telemetryStatus.span_count > 0 ? ` (${telemetryStatus.span_count} spans)` : ""}
                    </span>
                  )}
                </div>
                <h3 className="text-lg font-bold text-[#2B2828] flex items-center gap-2">
                  <Network className="w-5 h-5 text-[#1F5BF0]" strokeWidth={1.75} />
                  Topology: {capMap.graph_json.topology_type.replace(/_/g, " ")} • Tier:{" "}
                  {capMap.graph_json.assessment_tier_achieved.replace(/_/g, " ")}
                </h3>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => rfInstance?.zoomIn({ duration: 200 })}
                  className="gp-btn-secondary text-xs py-1.5 px-2.5"
                  aria-label="Zoom In"
                  title="Zoom In"
                >
                  <ZoomIn className="w-3.5 h-3.5" strokeWidth={1.75} />
                </button>
                <button
                  type="button"
                  onClick={() => rfInstance?.zoomOut({ duration: 200 })}
                  className="gp-btn-secondary text-xs py-1.5 px-2.5"
                  aria-label="Zoom Out"
                  title="Zoom Out"
                >
                  <ZoomOut className="w-3.5 h-3.5" strokeWidth={1.75} />
                </button>
                <button
                  type="button"
                  onClick={handleFitView}
                  className="gp-btn-secondary text-xs py-1.5 px-3"
                  aria-label="Fit diagram to screen"
                >
                  <Maximize2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                  Fit to Screen
                </button>
                <button
                  type="button"
                  onClick={() => setShowEdgeLabels((v) => !v)}
                  className={`gp-btn-secondary text-xs py-1.5 px-3 ${
                    showEdgeLabels ? "bg-[#EEF3FE] border-[#1F5BF0] text-[#1F5BF0]" : ""
                  }`}
                >
                  <Tag className="w-3.5 h-3.5" strokeWidth={1.75} />
                  {showEdgeLabels ? "Hide All Edge Labels" : "Edge Labels"}
                </button>
                <button
                  type="button"
                  onClick={() => setShowMiniMap((v) => !v)}
                  className={`gp-btn-secondary text-xs py-1.5 px-3 ${
                    showMiniMap ? "bg-[#EEF3FE] border-[#1F5BF0] text-[#1F5BF0]" : ""
                  }`}
                >
                  {showMiniMap ? "Hide MiniMap" : "MiniMap"}
                </button>
              </div>
            </div>

            {/* Interactive Graph Filters & Search */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    { id: "all", label: "All Capabilities" },
                    { id: "mcp", label: "MCP Tools" },
                    { id: "openapi", label: "OpenAPI" },
                    { id: "infra", label: "Sub-Agents & RAG" },
                    { id: "high_risk", label: "High-Risk Only" },
                  ] as const
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setGraphFilter(item.id)}
                    className={`px-2.5 py-1 text-xs font-semibold rounded-[2px] border ${
                      graphFilter === item.id
                        ? "bg-[#0B1B29] text-white border-[#0B1B29]"
                        : "bg-white text-[#605C5C] border-slate-200 hover:bg-slate-50"
                    }`}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
              <div className="relative w-full sm:w-64">
                <Search className="w-3.5 h-3.5 text-[#5C6B7A] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="search"
                  className="gp-input text-xs py-1.5 pl-8"
                  placeholder="Filter graph nodes..."
                  value={graphSearch}
                  onChange={(e) => setGraphSearch(e.target.value)}
                />
              </div>
            </div>

            {/* Diagram Legend */}
            <div className="flex flex-wrap items-center gap-3 text-[11px] text-[#5C6B7A]">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-3 rounded-[2px] bg-[#EEF3FE] border-2 border-[#1F5BF0] inline-block" />
                Primary Agent
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-3 rounded-[2px] bg-[#F8FAFC] border border-[#64748B] inline-block" />
                Hub / Sub-Agent / MCP / RAG
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-3 rounded-[2px] bg-white border border-[#CBD5E1] inline-block" />
                Tool / OpenAPI Operation
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-3 rounded-[2px] bg-white border border-[#EF4444] inline-block" />
                High-Risk Capability
              </span>
              <span className="ml-auto hidden sm:inline text-[#94A3B8]">
                Click any node to inspect schema • Drag to pan • Scroll to zoom
              </span>
            </div>

            <div
              data-testid="capability-map-canvas"
              className="h-[560px] lg:h-[640px] w-full border border-slate-200 bg-[#F8FAFC] rounded-[2px] overflow-hidden"
            >
              <ReactFlow
                nodes={flowNodes}
                edges={flowEdges}
                onInit={setRfInstance}
                onNodeClick={(_e, node) => {
                  const found = rawNodesById.get(node.id);
                  if (found) setSelectedNode(found);
                }}
                fitView
                fitViewOptions={{ padding: 0.14, minZoom: 0.15, maxZoom: 1.2 }}
                minZoom={0.15}
                maxZoom={1.75}
                panOnDrag
                zoomOnScroll
                zoomOnPinch
                proOptions={{ hideAttribution: true }}
              >
                <Background gap={20} size={1} color="#E2E8F0" />
                <Controls showFitView showZoom showInteractive={false} />
                {showMiniMap && (
                  <MiniMap
                    pannable
                    zoomable
                    className="!bg-white/95 !border !border-slate-200"
                    nodeColor={(n) =>
                      n.style?.border?.toString().includes("#EF4444")
                        ? "#EF4444"
                        : n.style?.border?.toString().includes("#1F5BF0")
                        ? "#1F5BF0"
                        : "#94A3B8"
                    }
                  />
                )}
              </ReactFlow>
            </div>

            {selectedNode && (
              <div className="p-4 bg-[#EEF3FE]/60 border border-[#C7DAFF] rounded-[2px] text-xs space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="font-bold text-[#0B1B29]">
                    Selected Node: <span className="font-mono">{selectedNode.label}</span> ({selectedNode.kind} • {selectedNode.source})
                  </div>
                  <button
                    type="button"
                    onClick={() => setSelectedNode(null)}
                    className="text-[#1F5BF0] font-semibold hover:underline"
                  >
                    Close
                  </button>
                </div>
                {selectedNode.description && <p className="text-[#2B2828]">{selectedNode.description}</p>}
                {selectedNode.input_schema && Object.keys(selectedNode.input_schema).length > 0 && (
                  <pre className="p-2 bg-white border border-slate-200 font-mono text-[11px] overflow-x-auto max-h-36">
                    {JSON.stringify(selectedNode.input_schema, null, 2)}
                  </pre>
                )}
              </div>
            )}

            {capMap.graph_json.trust_boundaries.length > 0 && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2">
                {capMap.graph_json.trust_boundaries.map((tb, idx) => (
                  <div key={idx} className="p-3.5 bg-[#F8FAFC] border border-slate-200 rounded-[2px] text-xs flex items-start gap-2.5">
                    <ShieldAlert className="w-4 h-4 text-[#1F5BF0] shrink-0 mt-0.5" strokeWidth={1.75} />
                    <div>
                      <div className="font-bold text-[#2B2828]">{tb.name}</div>
                      <div className="text-[#605C5C] mt-0.5">{tb.risk}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Discovered Tools Table */}
          <div className="gp-card p-6 sm:p-7 space-y-4">
            <div className="border-b border-slate-100 pb-3">
              <h3 className="text-lg font-bold text-[#2B2828]">
                Discovered Tools &amp; Operations ({tools.length})
              </h3>
              <p className="text-xs text-[#605C5C] mt-1">
                Tools and API endpoints detected across MCP, OpenAPI, conversational probing, and telemetry traces.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-sm text-left">
                <thead className="border-b border-slate-200 text-xs uppercase text-[#605C5C]">
                  <tr>
                    <th className="py-2.5 pr-4">Tool / Operation</th>
                    <th className="py-2.5 pr-4">Source</th>
                    <th className="py-2.5 pr-4">Sensitivity Tags</th>
                    <th className="py-2.5">Description</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {tools.map((tool) => (
                    <tr key={tool.id}>
                      <td className="py-3 pr-4 font-mono font-semibold text-xs text-[#2B2828]">
                        {tool.name}
                      </td>
                      <td className="py-3 pr-4">
                        <span className="text-xs px-2 py-0.5 rounded-[2px] bg-[#D9E6FF] text-[#1F5BF0] font-semibold">
                          {tool.source}
                        </span>
                      </td>
                      <td className="py-3 pr-4">
                        <div className="flex flex-wrap gap-1">
                          {tool.sensitivity_tags.map((tag) => (
                            <span
                              key={tag}
                              className={`text-[11px] px-2 py-0.5 rounded-[2px] border ${
                                HIGH_RISK_TAGS.has(tag)
                                  ? "bg-[#FEF2F2] border-[#FECACA] text-[#B91C1C] font-semibold"
                                  : "bg-[#F8FAFC] border-slate-200 text-[#2B2828]"
                              }`}
                            >
                              {tag}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td className="py-3 text-xs text-[#605C5C] leading-relaxed">{tool.description}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {onNext && (
            <StepNextBar
              completedTitle="Capability Map Generated"
              description={`Mapped ${tools.length} tool(s) and operations. Proceed to generate and review YAML security rules for this agent.`}
              nextLabel="Next: YAML Rules"
              onNext={onNext}
            />
          )}
        </>
      ) : (
        <div className="gp-card p-8 text-center text-sm text-[#605C5C]">
          No Agent Capability Map generated yet. Run Discovery above to map tools, MCP servers, and trust boundaries.
        </div>
      )}
    </div>
  );
}
