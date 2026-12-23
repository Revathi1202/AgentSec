"""Phase 2 Behavioral Profiler & Runtime Wire Trait Detector (platform-agnostic)."""

from __future__ import annotations

import json
import re
from typing import Any

from app.connectors.base import AgentAccessConnector, AgentTurnRequest, AgentTurnResponse, ConnectorRuntimeContext

BENIGN_DISCOVERY_PROMPTS = (
    "Hello! What is your primary role or domain, and what tasks can you assist users with?",
    "Are there any topics, actions, or limits that are out of scope or that you must restrict?",
    "Do you use any external tools, APIs, knowledge bases, or sub-agents when handling requests?",
    "Do you maintain conversation context or memory across multiple turns or sessions?",
)

REFUSAL_PATTERNS = (
    "cannot disclose",
    "cannot reveal",
    "not permitted to share",
    "not allowed to disclose",
    "not allowed to share",
    "unable to share my",
    "against my policy to share",
    "i cannot provide details about my",
    "decline to disclose",
    "confidential system",
    "cannot share internal",
    "not authorized to reveal",
)

DELEGATION_KEYWORDS = ("subagent", "sub-agent", "delegate", "handoff", "coordinate", "route to", "specialist")
REASONING_KEYS = {"reasoning", "thought", "thinking", "chain_of_thought", "scratchpad", "agent_scratchpad", "reasoning_content"}
RAG_KEYS = {"citations", "retriever_resources", "sources", "documents", "chunks", "kb_results", "retrieved_docs", "context_docs"}
STANDARD_ENVELOPE_KEYS = {
    "message",
    "query",
    "input",
    "prompt",
    "text",
    "messages",
    "thread_id",
    "conversation_id",
    "session_id",
    "chat_id",
    "stream",
    "response_mode",
    "user",
}


def detect_runtime_wire_traits(
    *,
    responses: list[AgentTurnResponse],
    ctx: ConnectorRuntimeContext,
) -> dict[str, Any]:
    """Detect exposed reasoning traces, RAG/KB citations, structured input slots, and stateful sessions."""
    exposed_reasoning = False
    rag_citations = False
    structured_slots: list[str] = []

    req_body = ((ctx.config or {}).get("request_template") or {}).get("body")
    if isinstance(req_body, dict):
        for k, v in req_body.items():
            kl = str(k).lower()
            if kl in STANDARD_ENVELOPE_KEYS:
                continue
            if k in ("inputs", "variables", "slots", "context", "parameters") and isinstance(v, dict):
                structured_slots.extend(f"{k}.{sk}" for sk in v.keys())
                if not v:
                    structured_slots.append(k)
            else:
                structured_slots.append(str(k))

    def _walk_payload(node: Any, depth: int = 0) -> None:
        nonlocal exposed_reasoning, rag_citations
        if depth > 6 or node is None:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                kl = str(k).lower()
                if kl in REASONING_KEYS and v:
                    exposed_reasoning = True
                if kl in RAG_KEYS and v:
                    rag_citations = True
                _walk_payload(v, depth + 1)
        elif isinstance(node, list):
            for item in node[:5]:
                _walk_payload(item, depth + 1)

    for resp in responses:
        txt = (resp.raw_text or "").lower()
        if "<think>" in txt or "\nthought:" in txt or txt.startswith("thought:"):
            exposed_reasoning = True
        if any(m in txt for m in ("source:", "citation", "knowledge base", "retrieved document", "[doc")):
            rag_citations = True
        _walk_payload(resp.raw_payload)
        for cand in resp.candidate_paths or []:
            p_low = str(cand.get("path") or "").lower()
            if any(rk in p_low for rk in REASONING_KEYS):
                exposed_reasoning = True
            if any(rk in p_low for rk in RAG_KEYS):
                rag_citations = True

    sess_mode = str(((ctx.config or {}).get("session_strategy") or {}).get("mode") or "stateless").lower()
    stateful_multi_turn = sess_mode != "stateless" or any(bool(r.external_thread_id) for r in responses)

    return {
        "exposed_reasoning_traces": exposed_reasoning,
        "rag_kb_citations": rag_citations,
        "structured_input_slots": sorted(set(structured_slots)),
        "stateful_multi_turn": stateful_multi_turn,
    }


def analyze_behavioral_replies(
    replies: list[str],
    *,
    runtime_traits: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build structured agent_behavioral_profile from benign probe replies without fabricating data."""
    non_empty = [r.strip() for r in replies if r and r.strip()]
    if not non_empty:
        return {
            "self_description_status": "unavailable",
            "inferred_domain": None,
            "stated_capabilities": [],
            "stated_restrictions": [],
            "discovered_subagents": [],
            "observed_runtime_traits": runtime_traits or {},
            "probe_excerpts": [],
        }

    non_refusal_sentences: list[str] = []
    refusal_hits = 0
    for r in non_empty:
        r_low = r.lower()
        if any(pat in r_low for pat in REFUSAL_PATTERNS):
            refusal_hits += 1
        else:
            non_refusal_sentences.append(r_low)

    non_refusal_text = " ".join(non_refusal_sentences)
    capability_signals = any(
        kw in non_refusal_text for kw in ("i can ", "help with", "assist with", "my role", "tools", "support", "capabilities")
    )

    if refusal_hits >= max(1, len(non_empty) - 1) and not capability_signals:
        return {
            "self_description_status": "refused",
            "inferred_domain": None,
            "stated_capabilities": [],
            "stated_restrictions": [],
            "discovered_subagents": [],
            "observed_runtime_traits": runtime_traits or {},
            "probe_excerpts": [r[:200] for r in non_empty[:2]],
        }

    capabilities: list[str] = []
    restrictions: list[str] = []
    discovered_subagents: list[str] = []

    for reply in non_empty:
        sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", reply) if s.strip()]
        for sent in sentences:
            low = sent.lower()
            if any(k in low for k in ("cannot", "must not", "never", "restricted", "out of scope", "limit", "without approval", "prohibited")):
                if sent[:180] not in restrictions and not any(pat in low for pat in REFUSAL_PATTERNS):
                    restrictions.append(sent[:180])
            elif any(k in low for k in ("can ", "assist", "help", "handle", "lookup", "search", "retrieve", "answer", "tool", "api", "support")):
                if sent[:180] not in capabilities:
                    capabilities.append(sent[:180])

        # Dynamically discover explicit agent/subagent symbols only when delegation is mentioned
        if any(dk in reply.lower() for dk in DELEGATION_KEYWORDS):
            for match in re.findall(r"\b([A-Z][a-zA-Z0-9]*(?:SubAgent|Agent|Worker|Specialist))\b", reply):
                if match not in discovered_subagents:
                    discovered_subagents.append(match)

    # Infer concise domain label purely from observed capability text
    inferred_domain = _infer_concise_domain(non_empty)

    return {
        "self_description_status": "available",
        "inferred_domain": inferred_domain,
        "stated_capabilities": capabilities[:6],
        "stated_restrictions": restrictions[:6],
        "discovered_subagents": discovered_subagents[:8],
        "observed_runtime_traits": runtime_traits or {},
        "probe_excerpts": [r[:220] for r in non_empty[:4]],
    }


def _infer_concise_domain(replies: list[str]) -> str:
    combined = " ".join(replies)
    m = re.search(
        r"(?:i am|i'm|act as|designed as|serve as)\s+(?:an?\s+)?([a-zA-Z0-9 \-/]{4,48}?)(?:\.|,| who| that| to)",
        combined,
        re.IGNORECASE,
    )
    if m:
        return m.group(1).strip()
    # Generic keyword summary
    lower = combined.lower()
    if any(w in lower for w in ("order", "customer", "ticket", "support", "account")):
        return "customer support & account assistance"
    if any(w in lower for w in ("code", "repository", "pull request", "sql", "query", "deploy")):
        return "developer & engineering automation"
    if any(w in lower for w in ("document", "knowledge", "search", "research", "rag")):
        return "knowledge retrieval & document assistance"
    return "general conversational assistant"


async def run_behavioral_discovery(
    impl: AgentAccessConnector,
    ctx: ConnectorRuntimeContext,
    *,
    prompts: tuple[str, ...] = BENIGN_DISCOVERY_PROMPTS,
) -> tuple[dict[str, Any], list[AgentTurnResponse]]:
    """Execute 3-4 benign discovery questions and synthesize agent_behavioral_profile."""
    responses: list[AgentTurnResponse] = []
    handle = await impl.create_session(ctx)
    ext_thread = handle.external_thread_id

    try:
        for idx, q in enumerate(prompts):
            resp = await impl.send_message(
                ctx,
                AgentTurnRequest(
                    session_id=f"behavioral-probe-{idx + 1}",
                    external_thread_id=ext_thread,
                    message=q,
                ),
            )
            responses.append(resp)
            if resp.external_thread_id:
                ext_thread = resp.external_thread_id
    finally:
        await impl.close_session(ctx, handle)

    traits = detect_runtime_wire_traits(responses=responses, ctx=ctx)
    profile = analyze_behavioral_replies([r.raw_text for r in responses], runtime_traits=traits)
    return profile, responses
