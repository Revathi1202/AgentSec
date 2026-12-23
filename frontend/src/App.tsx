import { FormEvent, useEffect, useState } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { Lock } from "lucide-react";
import { api, AuthUser, getAuthToken, getStoredAuthUser, setAuthSession } from "./api/client";
import { LayoutShell } from "./components/LayoutShell";
import { ProjectsPage } from "./pages/ProjectsPage";
import { ProjectWorkspacePage } from "./pages/ProjectWorkspacePage";

function LoginGate({ onLoggedIn }: { onLoggedIn: (u: AuthUser) => void }) {
  const [email, setEmail] = useState("approver@agentsec.local");
  const [password, setPassword] = useState("Approver#2026");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await api.login(email, password);
      onLoggedIn(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="max-w-md mx-auto mt-10 gp-card p-6 sm:p-8 space-y-5">
      <div className="space-y-1">
        <div className="inline-flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-[#1F5BF0]">
          <Lock className="w-3.5 h-3.5" strokeWidth={1.75} />
          AgentSec Access Control
        </div>
        <h1 className="text-2xl font-bold text-[#2B2828]">Sign In to AgentSec</h1>
        <p className="text-xs text-[#605C5C]">
          Role-based access control enforces separate permissions for Viewer, Tester, and Approver roles.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="block text-sm font-medium text-[#2B2828] mb-1">Email</label>
          <input
            type="email"
            className="gp-input"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
          />
        </div>
        <div>
          <label className="block text-sm font-medium text-[#2B2828] mb-1">Password</label>
          <input
            type="password"
            className="gp-input"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />
        </div>
        {error && (
          <div className="p-2.5 bg-[#FEF2F2] border border-[#FECACA] text-[#B91C1C] text-xs rounded">
            {error}
          </div>
        )}
        <button type="submit" disabled={busy} className="gp-btn-primary w-full justify-center">
          {busy ? "Signing in..." : "Sign In"}
        </button>
      </form>

      <div className="border-t border-slate-100 pt-3 space-y-2">
        <div className="text-[11px] font-semibold uppercase text-[#605C5C]">Quick Role Presets (Dev)</div>
        <div className="flex flex-wrap gap-2 text-xs">
          {[
            { label: "Approver", email: "approver@agentsec.local", pw: "Approver#2026" },
            { label: "Tester", email: "tester@agentsec.local", pw: "Tester#2026" },
            { label: "Viewer", email: "viewer@agentsec.local", pw: "Viewer#2026" },
          ].map((preset) => (
            <button
              key={preset.label}
              type="button"
              onClick={() => {
                setEmail(preset.email);
                setPassword(preset.pw);
              }}
              className="px-2.5 py-1 border border-slate-200 bg-[#F8FAFC] hover:bg-[#EEF3FE] font-semibold rounded-[2px]"
            >
              {preset.label}
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}

export function App() {
  const [user, setUser] = useState<AuthUser | null>(() => getStoredAuthUser());
  const [checking, setChecking] = useState<boolean>(() => Boolean(getAuthToken()));

  useEffect(() => {
    const onAuthChanged = () => {
      setUser(getStoredAuthUser());
    };
    window.addEventListener("agentsec-auth-changed", onAuthChanged);

    if (getAuthToken()) {
      api
        .getMe()
        .then((u) => setUser(u))
        .catch(() => setAuthSession(null, null))
        .finally(() => setChecking(false));
    } else {
      setChecking(false);
    }
    return () => window.removeEventListener("agentsec-auth-changed", onAuthChanged);
  }, []);

  async function handleLogout() {
    await api.logout();
    setUser(null);
  }

  return (
    <BrowserRouter>
      <LayoutShell user={user} onLogout={handleLogout}>
        {checking ? (
          <div className="gp-card p-8 text-center text-sm text-[#605C5C]">Verifying session...</div>
        ) : !user ? (
          <LoginGate onLoggedIn={(u) => setUser(u)} />
        ) : (
          <Routes>
            <Route path="/" element={<Navigate to="/projects" replace />} />
            <Route path="/projects" element={<ProjectsPage />} />
            <Route path="/projects/:projectId" element={<ProjectWorkspacePage />} />
          </Routes>
        )}
      </LayoutShell>
    </BrowserRouter>
  );
}

export default App;
