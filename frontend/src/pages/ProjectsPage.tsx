import React, { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  ArrowRight,
  Cpu,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-react";
import { api, Project } from "../api/client";
import { FieldLabel } from "../components/InfoTooltip";

export function ProjectsPage() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [loading, setLoading] = useState(true);
  const [searchInput, setSearchInput] = useState("");
  const [appliedQuery, setAppliedQuery] = useState("");
  const [showCreate, setShowCreate] = useState(false);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [environment, setEnvironment] = useState("staging");
  const [creating, setCreating] = useState(false);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function load(query?: string) {
    setLoading(true);
    try {
      setProjects(await api.listProjects(query));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load projects");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  const visibleProjects = useMemo(() => {
    const q = searchInput.trim().toLowerCase();
    if (!q) return projects;
    return projects.filter((p) => p.name.toLowerCase().includes(q));
  }, [projects, searchInput]);

  async function handleSearchSubmit(e: React.FormEvent) {
    e.preventDefault();
    const trimmed = searchInput.trim();
    setAppliedQuery(trimmed);
    await load(trimmed || undefined);
  }

  async function handleClearSearch() {
    setSearchInput("");
    setAppliedQuery("");
    await load();
  }

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim()) return;
    setCreating(true);
    setError(null);
    try {
      await api.createProject({
        name: name.trim(),
        description: description.trim() || undefined,
        environment,
      });
      setName("");
      setDescription("");
      setShowCreate(false);
      setSearchInput("");
      setAppliedQuery("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create project");
    } finally {
      setCreating(false);
    }
  }

  async function handleDelete(projectId: string) {
    setDeletingId(projectId);
    setError(null);
    try {
      await api.deleteProject(projectId);
      setConfirmDeleteId(null);
      await load(appliedQuery || undefined);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to remove project");
    } finally {
      setDeletingId(null);
    }
  }

  return (
    <div className="space-y-8">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-5">
        <div className="space-y-2">
          <p className="text-xs font-semibold uppercase tracking-wider text-[#1F5BF0]">
            Authorized Target Workspaces
          </p>
          <h1 className="text-3xl md:text-4xl font-bold tracking-tight text-[#2B2828]">
            Security Testing Projects
          </h1>
          <p className="text-base text-[#605C5C] max-w-2xl leading-relaxed">
            Create a workspace for each AI agent system you want to test. Connect your endpoint, map tools, review
            security rules, and run controlled safety checks.
          </p>
        </div>

        <button
          type="button"
          onClick={() => setShowCreate((v) => !v)}
          className="gp-btn-primary shrink-0"
        >
          <Plus className="w-4 h-4" strokeWidth={1.75} />
          New Project
        </button>
      </div>

      {error && (
        <div className="p-4 bg-[#FEF2F2] border border-[#FECACA] text-[#B91C1C] text-sm rounded-[2px]">
          {error}
        </div>
      )}

      {showCreate && (
        <form onSubmit={handleCreate} className="gp-card p-6 sm:p-7 space-y-5">
          <div className="border-b border-slate-100 pb-4 space-y-1">
            <h2 className="text-xl font-bold text-[#2B2828]">Create Security Testing Project</h2>
            <p className="text-sm text-[#605C5C]">
              A project groups an AI agent&apos;s connection settings, authorization scope, discovered tools, and test reports.
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            <div>
              <FieldLabel
                label="Project Name"
                required
                tooltip="A clear display title for the AI application or agent you are testing (for example, 'Customer Support Bot')."
              />
              <input
                type="text"
                className="gp-input"
                placeholder="e.g., Support Copilot Staging"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
              />
            </div>
            <div>
              <FieldLabel
                label="Target Environment"
                tooltip="Indicates where the target agent is hosted. Use Development for local testing, Staging/Pre-Prod for test environments, or Authorized Production only with explicit approval."
              />
              <select
                className="gp-input"
                value={environment}
                onChange={(e) => setEnvironment(e.target.value)}
              >
                <option value="dev">Development (Localhost)</option>
                <option value="staging">Staging</option>
                <option value="preprod">Pre-Production</option>
                <option value="prod_authorized">Authorized Production</option>
              </select>
            </div>
            <div className="md:col-span-2">
              <FieldLabel
                label="Description"
                tooltip="Optional summary of what this agent does, which team owns it, and what behavior should be tested."
              />
              <input
                type="text"
                className="gp-input"
                placeholder="Scope summary and target system notes"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </div>
          </div>
          <div className="flex justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={() => setShowCreate(false)}
              className="gp-btn-secondary"
            >
              Cancel
            </button>
            <button type="submit" disabled={creating} className="gp-btn-primary">
              {creating ? "Creating..." : "Create Project"}
              <ArrowRight className="w-4 h-4" strokeWidth={1.75} />
            </button>
          </div>
        </form>
      )}

      {/* Search & Toolbar */}
      <form
        onSubmit={handleSearchSubmit}
        className="gp-card p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
      >
        <div className="relative flex-1 flex items-center gap-2">
          <div className="relative flex-1">
            <Search
              className="w-4 h-4 text-[#5C6B7A] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
              strokeWidth={1.75}
            />
            <input
              type="search"
              aria-label="Search projects by title"
              placeholder="Search projects by title (e.g., SupportHub, LangGraph)..."
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              className="gp-input pl-10 py-2.5 text-sm"
            />
          </div>
          <button type="submit" className="gp-btn-secondary py-2.5 px-4 text-sm shrink-0">
            <Search className="w-4 h-4" strokeWidth={1.75} />
            Search
          </button>
          {(searchInput || appliedQuery) && (
            <button
              type="button"
              onClick={handleClearSearch}
              className="gp-btn-secondary py-2.5 px-3 text-sm shrink-0"
              aria-label="Clear search"
            >
              <X className="w-4 h-4" strokeWidth={1.75} />
              Clear
            </button>
          )}
        </div>
        <div className="text-xs font-medium text-[#5C6B7A] shrink-0 sm:pl-2">
          Showing <strong className="text-[#2B2828]">{visibleProjects.length}</strong>{" "}
          {visibleProjects.length === 1 ? "project" : "projects"}
        </div>
      </form>

      {/* Projects Grid */}
      {loading ? (
        <div className="gp-card p-8 text-center text-[#605C5C]">Loading projects...</div>
      ) : visibleProjects.length === 0 ? (
        <div className="gp-card p-10 text-center space-y-4">
          <div className="w-16 h-16 rounded-[2px] bg-[#1F5BF0] text-white flex items-center justify-center mx-auto">
            <Cpu className="w-8 h-8" strokeWidth={1.75} />
          </div>
          {searchInput.trim() || appliedQuery ? (
            <>
              <h3 className="text-xl font-bold text-[#2B2828]">No Matching Projects</h3>
              <p className="text-sm text-[#605C5C] max-w-md mx-auto">
                No project titles matched &ldquo;{searchInput.trim() || appliedQuery}&rdquo;.
              </p>
              <button type="button" onClick={handleClearSearch} className="gp-btn-secondary">
                Clear Search
              </button>
            </>
          ) : (
            <>
              <h3 className="text-xl font-bold text-[#2B2828]">No Projects Yet</h3>
              <p className="text-sm text-[#605C5C] max-w-md mx-auto">
                Create your first project to connect an authorized AI agent and begin security testing.
              </p>
              <button type="button" onClick={() => setShowCreate(true)} className="gp-btn-primary">
                Create First Project
                <ArrowRight className="w-4 h-4" strokeWidth={1.75} />
              </button>
            </>
          )}
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {visibleProjects.map((proj) => (
            <div
              key={proj.id}
              className="gp-card gp-card-interactive p-6 flex flex-col justify-between gap-5 group"
            >
              <div className="space-y-3.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold bg-[#F8FAFC] text-[#1F5BF0] border border-[#E2E8F0] px-2.5 py-0.5 rounded-[2px] uppercase">
                    {proj.environment}
                  </span>
                  <div className="flex items-center gap-2">
                    {proj.authorization_attested ? (
                      <span className="inline-flex items-center gap-1 text-xs font-semibold bg-[#D1FAE5] text-[#059669] px-2.5 py-0.5 rounded-[2px]">
                        <ShieldCheck className="w-3.5 h-3.5" strokeWidth={1.75} />
                        Authorized
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-xs font-semibold bg-[#FEF2F2] text-[#B91C1C] px-2.5 py-0.5 rounded-[2px]">
                        <ShieldAlert className="w-3.5 h-3.5" strokeWidth={1.75} />
                        Needs Attestation
                      </span>
                    )}
                    {confirmDeleteId === proj.id ? (
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          disabled={deletingId === proj.id}
                          onClick={() => handleDelete(proj.id)}
                          className="text-[11px] font-semibold px-2 py-0.5 bg-[#B91C1C] text-white rounded-[2px]"
                        >
                          {deletingId === proj.id ? "..." : "Confirm"}
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteId(null)}
                          className="text-[11px] font-medium px-1.5 py-0.5 text-[#5C6B7A] hover:text-[#2B2828]"
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteId(proj.id)}
                        title={`Delete ${proj.name}`}
                        aria-label={`Delete ${proj.name}`}
                        className="p-1 text-[#94A3B8] hover:text-[#B91C1C] transition-colors"
                      >
                        <Trash2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                      </button>
                    )}
                  </div>
                </div>

                <Link to={`/projects/${proj.id}`} className="block space-y-1.5">
                  <h3 className="text-xl font-bold text-[#2B2828] group-hover:text-[#1F5BF0] transition-colors">
                    {proj.name}
                  </h3>
                  <p className="text-sm text-[#605C5C] line-clamp-2 leading-relaxed">
                    {proj.description || "Authorized AI agent security testing workspace."}
                  </p>
                </Link>
              </div>

              <Link
                to={`/projects/${proj.id}`}
                className="pt-3.5 border-t border-slate-100 flex items-center justify-between text-sm font-bold text-[#1F5BF0]"
              >
                <span>Open Workspace</span>
                <ArrowRight className="w-4 h-4 group-hover:translate-x-1 transition-transform" strokeWidth={1.75} />
              </Link>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
