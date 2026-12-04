"use client";
import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  Archive,
  ChevronLeft,
  ChevronRight,
  Crosshair,
  Database,
  FileText,
  FlaskConical,
  FolderKanban,
  LayoutDashboard,
  LogOut,
  Menu,
  Radar,
  ScanSearch,
  Settings,
  ShieldAlert,
  Terminal,
  X,
} from "lucide-react";
import { apiFetch } from "@/lib/api";
import ThemeToggle from "@/components/ui/ThemeToggle";

const NAV_ITEMS = [
  { href: "/", label: "Dashboard", icon: LayoutDashboard },
  { href: "/projects", label: "Projects & Scope", icon: FolderKanban },
  { href: "/recon", label: "Reconnaissance", icon: Radar },
  { href: "/scanning", label: "Scanning & Enum", icon: ScanSearch },
  { href: "/hunt", label: "Hunt & Intelligence", icon: Crosshair },
  { href: "/findings", label: "Findings", icon: ShieldAlert },
  { href: "/validation", label: "Validation Lab", icon: FlaskConical },
  { href: "/repositories", label: "Repository Center", icon: Database },
  { href: "/evidence", label: "Evidence Manager", icon: Archive },
  { href: "/reports", label: "Reports", icon: FileText },
  { href: "/monitor", label: "Execution Monitor", icon: Terminal },
  { href: "/settings", label: "Settings & Audit", icon: Settings },
];

export default function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [user, setUser] = useState<{ email: string; full_name: string; mfa_enabled?: boolean } | null>(null);
  const [workerOnline, setWorkerOnline] = useState<boolean>(true);

  useEffect(() => {
    apiFetch("/auth/me")
      .then((u) => {
        setUser(u);
        setWorkerOnline(true);
      })
      .catch(() => router.push("/login"));

    const checkHealth = () => {
      apiFetch("/auth/config")
        .then(() => setWorkerOnline(true))
        .catch(() => setWorkerOnline(false));
    };
    const timer = setInterval(checkHealth, 30000);
    return () => clearInterval(timer);
  }, [router]);

  const handleLogout = async () => {
    try {
      await apiFetch("/auth/logout", { method: "POST" });
    } catch {
      /* ignore */
    }
    router.push("/login");
  };

  const currentNav = NAV_ITEMS.find((n) => (n.href === "/" ? pathname === "/" : pathname.startsWith(n.href)));

  return (
    <div className="h-screen overflow-hidden flex bg-px-bg text-px-text">
      <aside
        className={`hidden lg:flex flex-col shrink-0 bg-px-sidebarBg text-px-sidebarText border-r border-px-sidebarBorder transition-all duration-200 ${
          collapsed ? "w-[74px]" : "w-[256px]"
        }`}
      >
        <div className="h-16 shrink-0 flex items-center justify-between px-3.5 border-b border-px-sidebarBorder">
          <Link href="/" className="flex items-center gap-2.5 overflow-hidden">
            <img
              src="/brand/logo.svg"
              alt="POLEAXE Logo"
              className="w-8 h-8 object-contain shrink-0 drop-shadow"
            />
            {!collapsed && (
              <div className="min-w-0">
                <div className="font-display font-bold tracking-[0.16em] text-sm text-px-sidebarText leading-tight">
                  POLEAXE
                </div>
                <div className="font-mono text-[10px] text-px-sidebarMuted tracking-wider truncate">
                  Find. Analyze. Fix.
                </div>
              </div>
            )}
          </Link>
          <button
            onClick={() => setCollapsed(!collapsed)}
            className="p-1.5 rounded-md text-px-sidebarMuted hover:text-px-sidebarText hover:bg-px-sidebarSurface transition"
            aria-label="Toggle sidebar"
          >
            {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
          </button>
        </div>

        <nav className="flex-1 py-4 px-2.5 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const active = item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
            const Icon = item.icon;
            return (
              <Link
                key={item.href}
                href={item.href}
                title={collapsed ? item.label : undefined}
                className={`relative flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition ${
                  active
                    ? "bg-px-sidebarActiveBg text-px-sidebarActiveText shadow-sm font-semibold"
                    : "text-px-sidebarMuted hover:text-px-sidebarText hover:bg-px-sidebarSurface"
                }`}
              >
                {active && (
                  <span className="absolute left-0 top-1.5 bottom-1.5 w-[3px] rounded-r-full bg-px-accent" />
                )}
                <Icon className={`w-4 h-4 shrink-0 ${active ? "text-px-accent" : ""}`} />
                {!collapsed && <span className="truncate">{item.label}</span>}
              </Link>
            );
          })}
        </nav>

        <div className="p-3 shrink-0 border-t border-px-sidebarBorder">
          <div className="flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg bg-px-sidebarSurface/80 border border-px-sidebarBorder/80">
            <div className="min-w-0">
              {!collapsed && (
                <>
                  <div className="text-xs font-semibold text-px-sidebarText truncate flex items-center gap-1.5">
                    <span className="truncate">{user?.full_name || "Operator"}</span>
                    {user?.mfa_enabled && (
                      <span className="text-[9px] px-1.5 py-0.5 rounded bg-emerald-400/15 text-emerald-300 font-mono">
                        MFA
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] text-px-sidebarMuted truncate">{user?.email || "..."}</div>
                </>
              )}
            </div>
            <button
              onClick={handleLogout}
              title="Sign Out"
              className="p-1.5 rounded-md text-px-sidebarMuted hover:text-red-400 hover:bg-red-500/10 transition shrink-0"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-xs" onClick={() => setMobileOpen(false)} />
          <div className="relative w-64 bg-px-sidebarBg text-px-sidebarText border-r border-px-sidebarBorder flex flex-col z-10">
            <div className="h-16 flex items-center justify-between px-4 border-b border-px-sidebarBorder">
              <div className="flex items-center gap-2.5 font-display font-bold tracking-wider text-px-sidebarText">
                <img src="/brand/logo.svg" alt="POLEAXE" className="w-7 h-7 object-contain" /> POLEAXE
              </div>
              <button onClick={() => setMobileOpen(false)} className="text-px-sidebarMuted hover:text-white">
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
              {NAV_ITEMS.map((item) => {
                const active = item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
                const Icon = item.icon;
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    onClick={() => setMobileOpen(false)}
                    className={`flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition ${
                      active
                        ? "bg-px-sidebarActiveBg text-px-sidebarActiveText font-semibold"
                        : "text-px-sidebarMuted hover:text-px-sidebarText hover:bg-px-sidebarSurface"
                    }`}
                  >
                    <Icon className={`w-4 h-4 ${active ? "text-px-accent" : ""}`} />
                    {item.label}
                  </Link>
                );
              })}
            </nav>
          </div>
        </div>
      )}

      <div className="flex-1 flex flex-col min-w-0 h-screen overflow-hidden">
        <header className="h-16 shrink-0 bg-px-surface/95 backdrop-blur border-b border-px-border px-4 lg:px-6 flex items-center justify-between z-30">
          <div className="flex items-center gap-3">
            <button onClick={() => setMobileOpen(true)} className="lg:hidden p-2 rounded-lg hover:bg-px-elevated">
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-sm text-px-muted flex items-center gap-2">
              <span className="font-mono text-xs text-px-accent font-bold tracking-wider">POLEAXE</span>
              <span className="text-px-border">/</span>
              <span className="font-display text-px-text font-semibold">{currentNav?.label || "Workbench"}</span>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <div className="hidden sm:flex items-center gap-2 px-3 py-1.5 rounded-lg bg-px-elevated border border-px-border text-xs">
              <Activity className={`w-3.5 h-3.5 ${workerOnline ? "text-px-success" : "text-px-danger"}`} />
              <span className="text-px-muted">Control Plane:</span>
              <span className={workerOnline ? "text-px-success font-semibold" : "text-px-danger font-semibold"}>
                {workerOnline ? "ONLINE" : "OFFLINE"}
              </span>
            </div>
            <ThemeToggle />
            <Link href="/projects" className="px-btn-primary text-xs py-1.5 px-3">
              + New Project
            </Link>
          </div>
        </header>

        <main className="flex-1 overflow-y-auto p-4 lg:p-6">
          <div className="max-w-[1600px] w-full mx-auto">{children}</div>
        </main>
      </div>
    </div>
  );
}
