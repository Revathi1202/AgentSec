import { describe, it, expect, vi, beforeEach } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { ProjectsPage } from "../pages/ProjectsPage";

const sampleProjects = [
  {
    id: "p-support",
    name: "SupportHub",
    description: "Support agent workspace",
    environment: "dev",
    authorization_attested: true,
    authorization_metadata: { attested_by: "qa", scope_allowlist: ["http://localhost:8090"] },
    created_at: "2026-12-09T00:00:00Z",
    updated_at: "2026-12-09T00:00:00Z",
  },
  {
    id: "p-langgraph",
    name: "LangGraph 8091 Walkthrough",
    description: "LangGraph multi-agent demo",
    environment: "dev",
    authorization_attested: true,
    authorization_metadata: { attested_by: "qa", scope_allowlist: ["http://localhost:8091"] },
    created_at: "2026-12-09T00:00:00Z",
    updated_at: "2026-12-09T00:00:00Z",
  },
];

describe("ProjectsPage", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders GenAI Protos security testing projects heading and empty state", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        status: 200,
        json: async () => [],
      })
    );

    render(
      <MemoryRouter>
        <ProjectsPage />
      </MemoryRouter>
    );

    expect(await screen.findByText("Security Testing Projects")).toBeInTheDocument();
    expect(await screen.findByText("No Projects Yet")).toBeInTheDocument();
  });

  it("searches projects by title and updates displayed project list", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("q=LangGraph")) {
        return { ok: true, status: 200, json: async () => [sampleProjects[1]] };
      }
      return { ok: true, status: 200, json: async () => sampleProjects };
    });
    vi.stubGlobal("fetch", fetchMock);

    render(
      <MemoryRouter>
        <ProjectsPage />
      </MemoryRouter>
    );

    expect(await screen.findByText("SupportHub")).toBeInTheDocument();
    expect(screen.getByText("LangGraph 8091 Walkthrough")).toBeInTheDocument();

    const searchInput = screen.getByLabelText("Search projects by title");
    fireEvent.change(searchInput, { target: { value: "LangGraph" } });
    fireEvent.click(screen.getByRole("button", { name: /^Search$/i }));

    await waitFor(() => {
      expect(screen.queryByText("SupportHub")).not.toBeInTheDocument();
      expect(screen.getByText("LangGraph 8091 Walkthrough")).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /Clear search/i }));
    expect(await screen.findByText("SupportHub")).toBeInTheDocument();
  });
});
