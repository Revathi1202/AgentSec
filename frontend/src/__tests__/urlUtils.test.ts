import { describe, expect, it } from "vitest";
import {
  computeSuggestionMerge,
  joinTargetUrl,
  splitTargetUrl,
  type ConnectorFormValues,
} from "../utils/urlUtils";

describe("urlUtils", () => {
  it("splits full URLs into baseUrl and chatEndpoint", () => {
    const res = splitTargetUrl("https://host.example.com/v1/chat");
    expect(res.baseUrl).toBe("https://host.example.com");
    expect(res.chatEndpoint).toBe("/v1/chat");
    expect(res.suggestedProtocol).toBeNull();
    expect(res.didSplit).toBe(true);
  });

  it("detects ws:// and wss:// URLs and suggests websocket protocol", () => {
    const res = splitTargetUrl("wss://agent.internal:8443/ws/agent?v=2");
    expect(res.baseUrl).toBe("wss://agent.internal:8443");
    expect(res.chatEndpoint).toBe("/ws/agent?v=2");
    expect(res.suggestedProtocol).toBe("websocket");
  });

  it("joins baseUrl and endpoint without duplicating overlapping prefixes", () => {
    expect(joinTargetUrl("https://api.example.com/v1", "/v1/chat")).toBe(
      "https://api.example.com/v1/chat"
    );
    expect(joinTargetUrl("https://api.example.com/api/v1/", "api/v1/invoke")).toBe(
      "https://api.example.com/api/v1/invoke"
    );
    expect(joinTargetUrl("https://api.example.com", "/chat")).toBe(
      "https://api.example.com/chat"
    );
  });

  it("preserves manually edited fields during non-destructive auto-fill merge", () => {
    const current: ConnectorFormValues = {
      connectorType: "http_api",
      baseUrl: "https://api.example.com",
      chatEndpoint: "/custom/my-chat",
      authType: "bearer",
      sessionMode: "client_generated_uuid",
      textPath: "",
      streamMode: "none",
      requestBodyText: '{"message":"{{message}}"}',
    };

    const incoming: Partial<ConnectorFormValues> = {
      chatEndpoint: "/v1/chat",
      textPath: "$.answer",
      streamMode: "sse",
    };

    const dirtyResult = computeSuggestionMerge(
      current,
      incoming,
      { chatEndpoint: true },
      "empty_or_clean"
    );

    expect(dirtyResult.next.chatEndpoint).toBe("/custom/my-chat");
    expect(dirtyResult.next.textPath).toBe("$.answer");
    expect(dirtyResult.next.streamMode).toBe("sse");
    expect(dirtyResult.conflicts).toEqual(["chatEndpoint"]);

    const overwriteResult = computeSuggestionMerge(
      current,
      incoming,
      { chatEndpoint: true },
      "overwrite_all"
    );
    expect(overwriteResult.next.chatEndpoint).toBe("/v1/chat");
    expect(overwriteResult.conflicts).toEqual([]);
  });
});
