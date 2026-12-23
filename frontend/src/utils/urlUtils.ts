/**
 * Universal URL splitting, WebSocket protocol detection, overlap-free path joining,
 * and non-destructive dirty-field merge helpers.
 */

export interface SplitUrlResult {
  baseUrl: string;
  chatEndpoint: string;
  suggestedProtocol: "websocket" | null;
  didSplit: boolean;
}

export function splitTargetUrl(rawUrl: string): SplitUrlResult {
  const cleaned = rawUrl.trim();
  if (!cleaned) {
    return { baseUrl: "", chatEndpoint: "", suggestedProtocol: null, didSplit: false };
  }

  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    return {
      baseUrl: cleaned.replace(/\/+$/, ""),
      chatEndpoint: "",
      suggestedProtocol: null,
      didSplit: false,
    };
  }

  const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
  const suggestedProtocol: "websocket" | null =
    scheme === "ws" || scheme === "wss" ? "websocket" : null;

  const baseUrl = `${scheme}://${parsed.host}`;
  let path = parsed.pathname || "";
  if (path === "/") {
    path = "";
  }
  const endpoint = parsed.search ? `${path || "/"}${parsed.search}` : path;

  return {
    baseUrl,
    chatEndpoint: endpoint,
    suggestedProtocol,
    didSplit: endpoint.length > 0 || suggestedProtocol !== null,
  };
}

export function joinTargetUrl(baseUrl: string, endpoint?: string | null): string {
  const baseClean = (baseUrl || "").trim().replace(/\/+$/, "");
  const epClean = (endpoint || "").trim();

  if (!epClean) {
    return baseClean;
  }
  if (/^(https?|wss?):\/\//i.test(epClean)) {
    return epClean;
  }
  if (!baseClean) {
    return epClean.startsWith("/") ? epClean : `/${epClean}`;
  }

  let parsedBase: URL;
  try {
    parsedBase = new URL(baseClean);
  } catch {
    const normalizedEp = epClean.startsWith("/") ? epClean : `/${epClean}`;
    return `${baseClean}${normalizedEp}`;
  }

  const baseOrigin = `${parsedBase.protocol}//${parsedBase.host}`;
  const qIndex = epClean.indexOf("?");
  const epPath = qIndex >= 0 ? epClean.slice(0, qIndex) : epClean;
  const epQuery = qIndex >= 0 ? epClean.slice(qIndex) : "";

  const baseSegments = parsedBase.pathname.split("/").filter(Boolean);
  const epSegments = epPath.split("/").filter(Boolean);

  const maxOverlap = Math.min(baseSegments.length, epSegments.length);
  let overlap = 0;
  for (let k = maxOverlap; k > 0; k--) {
    const baseSuffix = baseSegments.slice(-k);
    const epPrefix = epSegments.slice(0, k);
    if (baseSuffix.every((seg, idx) => seg === epPrefix[idx])) {
      overlap = k;
      break;
    }
  }

  const mergedSegments = [...baseSegments, ...epSegments.slice(overlap)];
  const mergedPath = mergedSegments.length > 0 ? `/${mergedSegments.join("/")}` : "";
  return `${baseOrigin}${mergedPath}${epQuery}`;
}

export type ConnectorFieldKey =
  | "connectorType"
  | "baseUrl"
  | "chatEndpoint"
  | "authType"
  | "sessionMode"
  | "textPath"
  | "streamMode"
  | "requestBodyText";

export interface ConnectorFormValues {
  connectorType: string;
  baseUrl: string;
  chatEndpoint: string;
  authType: string;
  sessionMode: string;
  textPath: string;
  streamMode: string;
  requestBodyText: string;
}

export function computeSuggestionMerge(
  current: ConnectorFormValues,
  incoming: Partial<ConnectorFormValues>,
  dirty: Partial<Record<ConnectorFieldKey, boolean>>,
  mode: "empty_or_clean" | "overwrite_all"
): { next: ConnectorFormValues; conflicts: ConnectorFieldKey[] } {
  const next: ConnectorFormValues = { ...current };
  const conflicts: ConnectorFieldKey[] = [];

  (Object.keys(incoming) as ConnectorFieldKey[]).forEach((key) => {
    const incomingVal = incoming[key];
    if (incomingVal === undefined || incomingVal === "") {
      return;
    }
    const isDirty = Boolean(dirty[key]);
    const isEmpty = !current[key] || current[key].trim() === "";
    if (mode === "overwrite_all" || !isDirty || isEmpty) {
      next[key] = incomingVal;
    } else if (current[key] !== incomingVal) {
      conflicts.push(key);
    }
  });

  return { next, conflicts };
}
