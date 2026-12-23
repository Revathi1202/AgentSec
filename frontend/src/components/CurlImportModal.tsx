import { useState } from "react";
import { Terminal, X, Sparkles, AlertTriangle } from "lucide-react";
import { api, type DiscoveredConnectorSuggestion } from "../api/client";

interface CurlImportModalProps {
  open: boolean;
  onClose: () => void;
  onApply: (suggestion: DiscoveredConnectorSuggestion) => void;
}

export function CurlImportModal({ open, onClose, onApply }: CurlImportModalProps) {
  const [curlText, setCurlText] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [preview, setPreview] = useState<DiscoveredConnectorSuggestion | null>(null);

  if (!open) return null;

  async function handleParse() {
    if (!curlText.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.parseCurl(curlText);
      setPreview(res);
    } catch (err) {
      setError((err as Error).message || "Failed to parse cURL command.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#0B1B29]/40 p-4">
      <div className="w-full max-w-2xl bg-white border border-[#CED9E5] rounded-[2px] shadow-xl overflow-hidden">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-[#CED9E5] bg-[#F7FAFF]">
          <div className="flex items-center gap-2 text-[#0B1B29] font-medium text-sm">
            <Terminal className="w-4 h-4 text-[#1F5BF0]" />
            Import Connector from cURL / Sample Request
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close cURL importer"
            className="text-[#5C6B7A] hover:text-[#0B1B29] p-1"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          <p className="text-xs text-[#5C6B7A]">
            Paste any <code className="px-1 bg-[#F7FAFF] border border-[#CED9E5]">curl</code> command from API
            documentation or Chrome DevTools. URL, headers, auth mode, streaming flags, and request JSON will be
            extracted automatically with the sample prompt replaced by <code className="px-1 bg-[#F7FAFF]">{"{{message}}"}</code>.
          </p>

          <textarea
            rows={6}
            value={curlText}
            onChange={(e) => {
              setCurlText(e.target.value);
              setPreview(null);
            }}
            placeholder={`curl -X POST 'https://api.example.com/v1/chat-messages' \\\n  -H 'Authorization: Bearer YOUR_TOKEN' \\\n  -H 'Content-Type: application/json' \\\n  -d '{"query": "Hello", "response_mode": "streaming"}'`}
            className="w-full font-mono text-xs p-3 border border-[#CED9E5] rounded-[2px] bg-[#F7FAFF] focus:outline-none focus:border-[#1F5BF0]"
          />

          {error && (
            <div className="flex items-center gap-2 p-2.5 text-xs text-red-700 bg-red-50 border border-red-200 rounded-[2px]">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {preview && (
            <div className="p-3 bg-[#F7FAFF] border border-[#CED9E5] rounded-[2px] space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-medium text-[#0B1B29]">Detected Configuration Preview</span>
                <span className="px-2 py-0.5 text-[11px] font-medium bg-[#1F5BF0]/10 text-[#1F5BF0] rounded-[2px]">
                  Auth: {preview.auth_type} | Stream: {preview.stream_mode}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-2 text-[#2B2828]">
                <div>
                  <span className="text-[#5C6B7A]">Base URL:</span>{" "}
                  <span className="font-mono">{preview.base_url || "—"}</span>
                </div>
                <div>
                  <span className="text-[#5C6B7A]">Endpoint:</span>{" "}
                  <span className="font-mono">{preview.chat_endpoint || "/"}</span>
                </div>
              </div>
              {preview.request_body && (
                <pre className="p-2 bg-white border border-[#CED9E5] rounded-[2px] font-mono text-[11px] overflow-x-auto">
                  {JSON.stringify(preview.request_body, null, 2)}
                </pre>
              )}
              {preview.notes.length > 0 && (
                <div className="text-[11px] text-[#5C6B7A]">{preview.notes.join(" ")}</div>
              )}
            </div>
          )}
        </div>

        <div className="flex items-center justify-end gap-2 px-5 py-3 border-t border-[#CED9E5] bg-[#F7FAFF]">
          <button
            type="button"
            onClick={onClose}
            className="px-3 py-1.5 text-xs border border-[#CED9E5] bg-white text-[#2B2828] rounded-[2px] hover:bg-[#F7FAFF]"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={handleParse}
            disabled={loading || !curlText.trim()}
            className="px-3 py-1.5 text-xs border border-[#1F5BF0] text-[#1F5BF0] bg-white rounded-[2px] hover:bg-[#1F5BF0]/5 disabled:opacity-50"
          >
            {loading ? "Parsing..." : "Parse cURL"}
          </button>
          {preview && (
            <button
              type="button"
              onClick={() => {
                onApply(preview);
                onClose();
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium bg-[#1F5BF0] text-white rounded-[2px] hover:bg-[#1848C5]"
            >
              <Sparkles className="w-3.5 h-3.5" />
              Apply to Connector
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
