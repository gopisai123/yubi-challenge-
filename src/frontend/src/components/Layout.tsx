import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  Cpu,
  FileCheck2,
  Gauge,
  LayoutDashboard,
  Moon,
  PhoneCall,
  ShieldCheck,
  Sun,
} from "lucide-react";
import { api } from "@/api/client";
import { useAuth } from "@/auth/useAuth";
import type { HealthResponse } from "@/api/types";
import { cn } from "@/lib/utils";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/calls", label: "Call Monitoring", icon: PhoneCall },
  { to: "/engine", label: "Safety Audit Engine", icon: Cpu },
  { to: "/policies", label: "Policy Management", icon: FileCheck2 },
  { to: "/violations", label: "Violation Investigation", icon: AlertTriangle },
  { to: "/invariants", label: "Invariant Verification", icon: ShieldCheck },
  { to: "/benchmarks", label: "Performance Benchmarks", icon: Gauge },
];

export function Layout() {
  const [dark, setDark] = useState<boolean>(() => {
    if (typeof window === "undefined") return false;
    return window.localStorage.getItem("yubi-theme") === "dark";
  });
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [tokenInput, setTokenInput] = useState("");
  const [tokenError, setTokenError] = useState<string | null>(null);
  const { token, isAuthenticated, authenticate, disconnect } = useAuth();

  function saveToken(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const token = tokenInput.trim();
    if (token.length < 32) {
      setTokenError("The bearer token must contain at least 32 characters.");
      return;
    }
    authenticate(token);
    setTokenInput("");
    setTokenError(null);
  }

  useEffect(() => {
    const root = document.documentElement;
    if (dark) {
      root.classList.add("dark");
      window.localStorage.setItem("yubi-theme", "dark");
    } else {
      root.classList.remove("dark");
      window.localStorage.setItem("yubi-theme", "light");
    }
  }, [dark]);

  useEffect(() => {
    if (!token) {
      setHealth(null);
      return;
    }
    let active = true;
    api
      .getHealth()
      .then((res) => {
        if (active) setHealth(res);
      })
      .catch(() => {
        if (active) setHealth(null);
      });
    return () => {
      active = false;
    };
  }, [token]);

  if (!isAuthenticated) {
    return (
      <main className="flex min-h-screen items-center justify-center bg-background p-4 text-foreground">
        <section className="w-full max-w-md rounded-lg border border-border bg-card p-6">
          <div className="mb-5 flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-md bg-primary text-primary-foreground">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-bold leading-tight">Yubi Safety</h1>
              <p className="text-xs text-muted-foreground">Connect to your safety intelligence API</p>
            </div>
          </div>
          <form onSubmit={saveToken} className="space-y-3">
            <div>
              <label htmlFor="api-token" className="mb-1 block text-sm font-medium">
                API bearer token
              </label>
              <input
                id="api-token"
                type="password"
                autoComplete="off"
                value={tokenInput}
                onChange={(event) => setTokenInput(event.target.value)}
                className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm"
                aria-describedby={tokenError ? "api-token-error" : undefined}
              />
              {tokenError && (
                <p id="api-token-error" role="alert" className="mt-1 text-sm text-destructive">
                  {tokenError}
                </p>
              )}
            </div>
            <button
              type="submit"
              className="w-full rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground"
            >
              Connect
            </button>
          </form>
        </section>
      </main>
    );
  }

  return (
    <div className="flex min-h-screen flex-col bg-background text-foreground md:flex-row">
      <aside className="w-full shrink-0 border-b border-border bg-card md:w-64 md:border-b-0 md:border-r">
        <div className="flex items-center justify-between border-b border-border px-4 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-md bg-primary text-primary-foreground">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="text-sm font-bold leading-tight">Yubi Safety</div>
              <div className="text-[11px] text-muted-foreground">Invariant Intelligence</div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setDark((d) => !d)}
            aria-label="Toggle theme"
            className="rounded-md border border-border p-1.5 text-muted-foreground hover:bg-muted hover:text-foreground"
          >
            {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
        </div>

        <nav className="flex gap-1 overflow-x-auto p-2 md:flex-col">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                className={({ isActive }) =>
                  cn(
                    "flex shrink-0 items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium transition-colors",
                    isActive
                      ? "bg-primary/10 text-primary"
                      : "text-muted-foreground hover:bg-muted hover:text-foreground"
                  )
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="hidden border-t border-border p-4 text-xs text-muted-foreground md:block">
          <div className="mb-1.5 flex items-center gap-1.5 font-medium text-foreground">
            <Activity className="h-3.5 w-3.5 text-emerald-500" />
            <span>Engine Status</span>
          </div>
          {health ? (
            <div className="space-y-1">
              <div className="flex justify-between">
                <span>Engine</span>
                <span className="font-mono">v{health.engine_version}</span>
              </div>
              <div className="flex justify-between">
                <span>SQLite</span>
                <span className="font-mono uppercase">{health.sqlite_journal_mode}</span>
              </div>
              <div className="flex justify-between">
                <span>Policy</span>
                <span className="font-mono">v{health.active_policy?.version ?? "—"}</span>
              </div>
            </div>
          ) : (
            <span>Connecting to backend…</span>
          )}
        </div>
      </aside>

      <main className="min-w-0 flex-1 p-4 md:p-6 lg:p-8">
        <div className="mx-auto max-w-7xl">
          <div className="mb-4 flex justify-end">
            <button
              type="button"
              onClick={disconnect}
              className="rounded-md border border-border px-4 py-2 text-sm font-medium hover:bg-muted"
            >
              Disconnect
            </button>
          </div>
          <Outlet />
        </div>
      </main>
    </div>
  );
}
