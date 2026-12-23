import React from "react";
import { Link, useLocation } from "react-router-dom";
import { ShieldCheck, Layers, LogOut } from "lucide-react";
import { AuthUser } from "../api/client";

interface LayoutShellProps {
  children: React.ReactNode;
  user?: AuthUser | null;
  onLogout?: () => void;
}

export function LayoutShell({ children, user, onLogout }: LayoutShellProps) {
  const location = useLocation();

  return (
    <div className="min-h-screen flex flex-col bg-[#F7FAFF] text-[#2B2828]">
      {/* Sticky Navbar per Brand Guidelines: white 90% opacity, subtle shadow, 32px logo height */}
      <header className="sticky top-0 z-40 bg-white/90 backdrop-blur-md border-b border-slate-200 shadow-sm">
        <div className="max-w-[1280px] mx-auto px-4 md:px-8 py-2.5 flex items-center justify-between gap-4">
          <div className="flex items-center gap-6">
            <Link to="/projects" className="flex items-center gap-3 shrink-0">
              <img
                src="/brand/genai_protos_logo.png"
                alt="GenAI Protos"
                className="h-6 sm:h-7 md:h-8 w-auto"
              />
            </Link>
            <div className="hidden sm:flex items-center gap-2 pl-4 border-l border-slate-200">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#1F5BF0] bg-[#D4E3FF] px-2.5 py-1 rounded-full">
                <ShieldCheck className="w-3.5 h-3.5" strokeWidth={1.75} />
                AgentSec Platform
              </span>
            </div>
          </div>

          <nav className="flex items-center gap-3">
            <Link
              to="/projects"
              className={`px-3.5 py-2 text-sm font-semibold rounded transition-colors inline-flex items-center gap-1.5 ${
                location.pathname.startsWith("/projects") || location.pathname === "/"
                  ? "bg-[#0B1B29] text-white"
                  : "text-[#2B2828] hover:bg-[#E0ECFF]"
              }`}
            >
              <Layers className="w-4 h-4" strokeWidth={1.75} />
              Projects
            </Link>
            {user && (
              <div className="flex items-center gap-2 pl-2 border-l border-slate-200 text-xs">
                <span className="hidden md:inline font-medium text-[#2B2828]">{user.email}</span>
                <span className="px-2 py-0.5 font-bold uppercase rounded-full bg-[#EEF3FE] text-[#1F5BF0] border border-[#C7DAFF]">
                  {user.role}
                </span>
                {onLogout && (
                  <button
                    type="button"
                    onClick={onLogout}
                    className="px-2.5 py-1.5 border border-slate-200 bg-white hover:bg-slate-50 rounded text-[#605C5C] font-semibold inline-flex items-center gap-1"
                  >
                    <LogOut className="w-3.5 h-3.5" strokeWidth={1.75} />
                    Sign Out
                  </button>
                )}
              </div>
            )}
          </nav>
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-[1280px] w-full mx-auto px-4 md:px-8 py-8">
        {children}
      </main>

      {/* Navy Footer per Brand Guidelines */}
      <footer className="bg-[#0B1B29] text-slate-300 border-t border-white/10 mt-12">
        <div className="max-w-[1280px] mx-auto px-4 md:px-8 py-8 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
          <div className="flex flex-col gap-2">
            <img
              src="/brand/genai_protos_logo-white.png"
              alt="GenAI Protos"
              className="w-36 md:w-40 h-auto"
            />
            <p className="text-sm text-slate-400">
              Get started with AI. Experiment fast. Invest with clarity.
            </p>
          </div>
          <div className="text-xs text-slate-400 flex items-center gap-4">
            <span>AI Agent Security Testing Platform</span>
            <span className="h-3 w-px bg-white/20" />
            <span>Authorized Security Testing Only</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
