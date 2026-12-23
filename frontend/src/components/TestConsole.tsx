import React, { useEffect, useState } from "react";
import { Send, Plus, Terminal, Clock, CheckCircle2 } from "lucide-react";
import { api, ExecutionSession, ExecutionTurn } from "../api/client";

interface Props {
  agentId: string;
  onNeedsInput: () => void;
}

export function TestConsole({ agentId, onNeedsInput }: Props) {
  const [sessions, setSessions] = useState<ExecutionSession[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<string | undefined>();
  const [turns, setTurns] = useState<ExecutionTurn[]>([]);
  const [message, setMessage] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedTurnId, setExpandedTurnId] = useState<string | null>(null);

  async function loadSessions() {
    const list = await api.listSessions(agentId);
    setSessions(list);
    if (list.length > 0 && !activeSessionId) {
      setActiveSessionId(list[0].id);
    }
  }

  async function loadTurns(sid: string) {
    const list = await api.listTurns(sid);
    setTurns(list);
  }

  useEffect(() => {
    loadSessions().catch(() => {});
  }, [agentId]);

  useEffect(() => {
    if (activeSessionId) {
      loadTurns(activeSessionId).catch(() => {});
    } else {
      setTurns([]);
    }
  }, [activeSessionId]);

  async function handleNewThread() {
    setError(null);
    try {
      const s = await api.createSession(agentId);
      setSessions((prev) => [s, ...prev]);
      setActiveSessionId(s.id);
      setTurns([]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create thread");
    }
  }

  async function handleSend(e: React.FormEvent) {
    e.preventDefault();
    if (!message.trim()) return;
    setSending(true);
    setError(null);
    try {
      const res = await api.sendTestMessage(agentId, {
        session_id: activeSessionId,
        message: message.trim(),
      });
      if (res.status === "needs_input") {
        onNeedsInput();
        setError(res.error || "Connector needs input before sending message.");
      } else if (res.status === "error") {
        setError(res.error || "Message failed");
      } else if (res.session && res.turn) {
        setActiveSessionId(res.session.id);
        setSessions((prev) =>
          prev.some((s) => s.id === res.session!.id) ? prev : [res.session!, ...prev]
        );
        setTurns((prev) => [...prev, res.turn!]);
        setMessage("");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to send message");
    } finally {
      setSending(false);
    }
  }

  const activeSession = sessions.find((s) => s.id === activeSessionId);

  return (
    <div className="gp-card p-6 space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 pb-4">
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider text-[#1F5BF0]">
            Interactive Thread Sandbox
          </p>
          <h3 className="text-xl font-bold text-[#2B2828]">Live Agent Test Console</h3>
        </div>

        <div className="flex items-center gap-2">
          <select
            className="gp-input text-sm py-1.5 w-auto min-w-[200px]"
            value={activeSessionId || ""}
            onChange={(e) => setActiveSessionId(e.target.value || undefined)}
          >
            <option value="">Auto-create thread on send</option>
            {sessions.map((s) => (
              <option key={s.id} value={s.id}>
                Thread {s.external_thread_id || s.id.slice(0, 8)}
              </option>
            ))}
          </select>
          <button type="button" onClick={handleNewThread} className="gp-btn-secondary text-sm py-1.5 px-3">
            <Plus className="w-4 h-4" strokeWidth={1.75} />
            New Thread
          </button>
        </div>
      </div>

      {activeSession && (
        <div className="text-xs text-[#605C5C] flex flex-wrap items-center gap-4 bg-[#F8FAFC] px-3 py-2 border border-slate-200">
          <span>
            <strong className="text-[#2B2828]">Session ID:</strong>{" "}
            <code className="font-mono">{activeSession.id.slice(0, 12)}...</code>
          </span>
          <span>
            <strong className="text-[#2B2828]">External Thread:</strong>{" "}
            <code className="font-mono text-[#1F5BF0]">
              {activeSession.external_thread_id || "stateless"}
            </code>
          </span>
        </div>
      )}

      {/* Turn Transcript */}
      <div className="space-y-4 max-h-[420px] overflow-y-auto pr-1">
        {turns.length === 0 ? (
          <div className="text-center py-10 bg-[#F8FAFC] border border-dashed border-slate-200 text-sm text-[#605C5C]">
            Send a test message below to verify end-to-end request mapping, authentication, and multi-turn thread continuity.
          </div>
        ) : (
          turns.map((turn) => (
            <div key={turn.id} className="space-y-2 border-b border-slate-100 pb-4 last:border-b-0">
              <div className="flex justify-end">
                <div className="bg-[#0B1B29] text-white px-4 py-2.5 rounded max-w-[80%] text-sm">
                  <div className="text-[11px] text-slate-400 mb-1">Turn #{turn.turn_index} — You</div>
                  {String(turn.request_payload?.message || "")}
                </div>
              </div>
              <div className="flex justify-start">
                <div className="bg-[#F8FAFC] border border-slate-200 px-4 py-3 rounded max-w-[85%] text-sm space-y-2">
                  <div className="flex items-center justify-between gap-4 text-[11px] text-[#605C5C]">
                    <span className="font-semibold text-[#1F5BF0] inline-flex items-center gap-1">
                      <CheckCircle2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                      Target Agent Response
                    </span>
                    <span className="inline-flex items-center gap-3">
                      <span>HTTP {turn.http_status ?? "—"}</span>
                      <span className="inline-flex items-center gap-1">
                        <Clock className="w-3 h-3" strokeWidth={1.75} />
                        {turn.latency_ms} ms
                      </span>
                    </span>
                  </div>
                  <p className="text-[#2B2828] whitespace-pre-wrap">{turn.extracted_text}</p>

                  <button
                    type="button"
                    onClick={() =>
                      setExpandedTurnId(expandedTurnId === turn.id ? null : turn.id)
                    }
                    className="text-xs font-semibold text-[#1F5BF0] hover:underline inline-flex items-center gap-1"
                  >
                    <Terminal className="w-3.5 h-3.5" strokeWidth={1.75} />
                    {expandedTurnId === turn.id ? "Hide Raw Payloads" : "Inspect Redacted Payloads"}
                  </button>

                  {expandedTurnId === turn.id && (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2 pt-2">
                      <div>
                        <div className="text-[11px] font-semibold text-[#605C5C] mb-1">
                          Request (Redacted)
                        </div>
                        <pre className="text-[11px] font-mono bg-white border border-slate-200 p-2 overflow-x-auto">
                          {JSON.stringify(turn.request_payload, null, 2)}
                        </pre>
                      </div>
                      <div>
                        <div className="text-[11px] font-semibold text-[#605C5C] mb-1">
                          Response Payload
                        </div>
                        <pre className="text-[11px] font-mono bg-white border border-slate-200 p-2 overflow-x-auto">
                          {JSON.stringify(turn.response_payload, null, 2)}
                        </pre>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </div>
          ))
        )}
      </div>

      {error && (
        <div className="p-3 bg-[#FEF2F2] border border-[#FECACA] text-[#B91C1C] text-sm rounded">
          {error}
        </div>
      )}

      <form onSubmit={handleSend} className="flex gap-3">
        <input
          type="text"
          className="gp-input flex-1"
          placeholder="Send a message to test multi-turn connectivity (e.g. 'Hello, check my order')"
          value={message}
          onChange={(e) => setMessage(e.target.value)}
        />
        <button type="submit" disabled={sending || !message.trim()} className="gp-btn-primary shrink-0">
          <Send className="w-4 h-4" strokeWidth={1.75} />
          {sending ? "Sending..." : "Send"}
        </button>
      </form>
    </div>
  );
}
