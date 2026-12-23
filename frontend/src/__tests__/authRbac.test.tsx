import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { App } from "../App";

describe("Authentication & RBAC Session UI", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    window.localStorage.clear();
  });

  it("renders Sign In gate, authenticates user with role badge, and supports Sign Out", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.endsWith("/auth/login") && init?.method === "POST") {
          return {
            ok: true,
            json: async () => ({
              access_token: "jwt-test-token",
              user: {
                id: "u1",
                email: "tester@agentsec.local",
                full_name: "Security Tester",
                role: "tester",
              },
            }),
          };
        }
        if (url.endsWith("/auth/logout") && init?.method === "POST") {
          return { ok: true, json: async () => ({ status: "logged_out" }) };
        }
        if (url.includes("/projects")) {
          return { ok: true, json: async () => [] };
        }
        return { ok: true, json: async () => ({}) };
      })
    );

    render(<App />);

    await screen.findByText("Sign In to AgentSec");
    fireEvent.click(screen.getByRole("button", { name: "Tester" }));
    fireEvent.click(screen.getByRole("button", { name: "Sign In" }));

    await waitFor(() => expect(screen.getByText("tester@agentsec.local")).toBeInTheDocument());
    expect(screen.getByText("tester")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Sign Out/i }));
    await screen.findByText("Sign In to AgentSec");
  });
});
