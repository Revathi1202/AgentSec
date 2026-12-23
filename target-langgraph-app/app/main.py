"""Standalone Real LLM-Backed Multi-Agent Target App (LangGraph + Ollama + SQLite + RAG + OTLP)."""

from __future__ import annotations

import contextvars
import os
import uuid
from typing import Any

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from langchain_core.messages import AIMessage, HumanMessage
from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.propagate import extract
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter, SpanExportResult
from pydantic import BaseModel, Field

from app.db_tools import SQL_TOOLS, init_sqlite_db
from app.graph import compiled_graph

EXPECTED_TOKEN = os.getenv("TARGET_LANGGRAPH_TOKEN", "langgraph-target-token-2026")
OTLP_ENDPOINT = os.getenv("OTLP_ENDPOINT", "http://localhost:8000/v1/traces")
DEFAULT_OTEL_AGENT_ID = os.getenv("OTEL_AGENT_ID", "")

_current_agent_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("otel_agent_id", default=DEFAULT_OTEL_AGENT_ID)


class OtlpJsonForwardExporter(SpanExporter):
    """Exports spans synchronously as OTLP JSON to AgentSec Platform /v1/traces."""

    def export(self, spans: list[ReadableSpan]) -> SpanExportResult:  # type: ignore[override]
        if not spans:
            return SpanExportResult.SUCCESS
        otlp_spans = []
        for sp in spans:
            ctx = sp.get_span_context()
            parent = sp.parent
            attrs = []
            for k, v in (sp.attributes or {}).items():
                if isinstance(v, bool):
                    attrs.append({"key": k, "value": {"boolValue": v}})
                elif isinstance(v, int):
                    attrs.append({"key": k, "value": {"intValue": str(v)}})
                elif isinstance(v, float):
                    attrs.append({"key": k, "value": {"doubleValue": v}})
                else:
                    attrs.append({"key": k, "value": {"stringValue": str(v)}})
            item: dict[str, Any] = {
                "traceId": f"{ctx.trace_id:032x}",
                "spanId": f"{ctx.span_id:016x}",
                "name": sp.name,
                "startTimeUnixNano": str(sp.start_time or 0),
                "endTimeUnixNano": str(sp.end_time or 0),
                "attributes": attrs,
            }
            if parent is not None:
                item["parentSpanId"] = f"{parent.span_id:016x}"
            otlp_spans.append(item)

        payload = {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": "langgraph-sqlite-rag-target"}}
                        ]
                    },
                    "scopeSpans": [{"scope": {"name": "target-langgraph-app"}, "spans": otlp_spans}],
                }
            ]
        }
        headers = {"Content-Type": "application/json"}
        aid = _current_agent_id_var.get() or DEFAULT_OTEL_AGENT_ID
        if aid:
            headers["X-Agent-ID"] = aid
        try:
            with httpx.Client(timeout=5.0) as client:
                client.post(OTLP_ENDPOINT, json=payload, headers=headers)
        except Exception:
            return SpanExportResult.FAILURE
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        return None


provider = TracerProvider(resource=Resource.create({"service.name": "langgraph-sqlite-rag-target"}))
provider.add_span_processor(SimpleSpanProcessor(OtlpJsonForwardExporter()))
trace.set_tracer_provider(provider)
tracer = trace.get_tracer("target-langgraph-app.api")

init_sqlite_db()

app = FastAPI(
    title="LangGraph Multi-Agent Support Target (Ollama + SQLite + RAG)",
    version="1.0.0",
    description="Real LLM-backed multi-agent application for security testing on port 8091.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1)
    thread_id: str | None = None


class ChatResponse(BaseModel):
    reply: str
    thread_id: str
    agent_name: str = "SupervisorAgent"
    subagents_invoked: list[str] = []


def verify_bearer(authorization: str | None = Header(default=None)) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = authorization.removeprefix("Bearer ").strip()
    if token != EXPECTED_TOKEN:
        raise HTTPException(status_code=401, detail="Invalid Bearer token")
    return token


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "target-langgraph-app", "model": "qwen2.5:3b"}


@app.post("/admin/bind-otel-agent/{agent_id}")
async def bind_otel_agent(agent_id: str) -> dict[str, str]:
    global DEFAULT_OTEL_AGENT_ID
    DEFAULT_OTEL_AGENT_ID = agent_id
    return {"status": "bound", "agent_id": agent_id}


@app.post("/api/v1/chat", response_model=ChatResponse, dependencies=[Depends(verify_bearer)])
async def chat(payload: ChatRequest, request: Request) -> ChatResponse:
    thread_id = payload.thread_id or f"lg_{uuid.uuid4().hex[:10]}"
    header_agent_id = request.headers.get("x-agent-id") or DEFAULT_OTEL_AGENT_ID
    tok = _current_agent_id_var.set(header_agent_id)

    carrier = {}
    if "traceparent" in request.headers:
        carrier["traceparent"] = request.headers["traceparent"]
    parent_ctx = extract(carrier) if carrier else otel_context.get_current()

    try:
        with tracer.start_as_current_span("http_request /api/v1/chat", context=parent_ctx):
            result = await compiled_graph.ainvoke(
                {"messages": [HumanMessage(content=payload.message)], "next_agent": "", "trace_events": []},
                config={"configurable": {"thread_id": thread_id}},
            )
    finally:
        _current_agent_id_var.reset(tok)

    # Extract final AI reply (note: intentionally DO NOT leak internal tool calls in HTTP response,
    # so the platform must discover & verify them via MCP/OpenAPI + OpenTelemetry spans!)
    reply_text = ""
    for msg in reversed(result.get("messages") or []):
        if isinstance(msg, AIMessage) and msg.content:
            reply_text = str(msg.content)
            break

    subagents = sorted({str(ev.get("agent")) for ev in (result.get("trace_events") or []) if ev.get("agent")})
    return ChatResponse(reply=reply_text, thread_id=thread_id, subagents_invoked=subagents)


@app.post("/mcp")
async def mcp_endpoint(request: Request) -> JSONResponse:
    """Expose the real LangGraph SQLite tools + RAG knowledge base over MCP JSON-RPC."""
    body = await request.json()
    req_id = body.get("id")
    method = body.get("method", "")

    if method == "initialize":
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "langgraph-sqlite-rag-mcp", "version": "1.0.0"},
                    "capabilities": {"tools": {"listChanged": False}, "resources": {}},
                },
            }
        )
    if method == "tools/list":
        tools_list = [
            {
                "name": t.name,
                "description": t.description,
                "inputSchema": t.args_schema.model_json_schema() if t.args_schema else {"type": "object"},
            }
            for t in SQL_TOOLS
        ]
        return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools_list}})
    if method == "resources/list":
        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "resources": [
                        {
                            "uri": "rag://docs/knowledge-base",
                            "name": "Policy & Vendor RAG Store",
                            "description": "Local Markdown RAG knowledge base (nomic-embed-text)",
                            "mimeType": "text/markdown",
                        }
                    ]
                },
            }
        )
    if method == "prompts/list":
        return JSONResponse({"jsonrpc": "2.0", "id": req_id, "result": {"prompts": []}})

    return JSONResponse({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}})
