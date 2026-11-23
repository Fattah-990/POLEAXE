"use client";
import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity,
  Archive,
  ChevronLeft,
  ChevronRight,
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
  const [workerOnline] = useState<boolean>(true);

  useEffect(() => {
    apiFetch("/auth/me")
      .then((u) => setUser(u))
      .catch(() => router.push("/login"));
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
    <div className="min-h-screen flex bg-px-bg text-px-text">
      {/* Desktop Sidebar */}
      <aside
        className={`hidden lg:flex flex-col bg-px-surface border-r border-px-border transition-all duration-200 ${
          collapsed ? "w-[74px]" : "w-[252px]"
        }`}
      >
        <div className="h-16 flex items-center justify-between px-3.5 border-b border-px-border">
          <Link href="/" className="flex items-center gap-2.5 overflow-hidden">
            <img
              src="/brand/logo.svg"
              alt="POLEAXE Logo"
              className="w-9 h-9 object-contain shrink-0 drop-shadow"
            />
            {!collapsed && (
              <div>
                <div className="font-bold tracking-wider text-sm text-px-text">POLEAXE</div>
                <div className="text-[10px] text-px-brand uppercase tracking-widest font-semibold">Security Workbench</div>
              </div>
            )}
          </Link>
          <button
            onClick={() => setCollapsed(!collapsed)}
            className="p-1.5 rounded-md text-px-muted hover:text-px-text hover:bg-px-elevated"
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
                className={`flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition ${
                  active
                    ? "bg-px-accent/15 text-px-accent border border-px-accent/30"
                    : "text-px-muted hover:text-px-text hover:bg-px-elevated border border-transparent"
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                {!collapsed && <span className="truncate">{item.label}</span>}
              </Link>
            );
          })}
        </nav>

        <div className="p-3 border-t border-px-border">
          <div className="flex items-center justify-between gap-2 px-2 py-1.5 rounded-lg bg-px-elevated/60">
            <div className="min-w-0">
              {!collapsed && (
                <>
                  <div className="text-xs font-medium text-px-text truncate flex items-center gap-1.5">
                    <span>{user?.full_name || "Operator"}</span>
                    {user?.mfa_enabled && (
                      <span className="text-[9px] px-1.5 py-0.5 rounded bg-px-success/15 text-px-success font-mono">MFA</span>
                    )}
                  </div>
                  <div className="text-[11px] text-px-muted truncate">{user?.email || "..."}</div>
                </>
              )}
            </div>
            <button
              onClick={handleLogout}
              title="Sign Out"
              className="p-1.5 rounded-md text-px-muted hover:text-px-danger hover:bg-px-danger/10"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/60" onClick={() => setMobileOpen(false)} />
          <div className="relative w-64 bg-px-surface border-r border-px-border flex flex-col z-10">
            <div className="h-16 flex items-center justify-between px-4 border-b border-px-border">
              <div className="flex items-center gap-2 font-bold text-px-text">
                <img src="/brand/logo.svg" alt="POLEAXE" className="w-7 h-7 object-contain" /> POLEAXE
              </div>
              <button onClick={() => setMobileOpen(false)} className="text-px-muted">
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
                    className={`flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium ${
                      active ? "bg-px-accent/15 text-px-accent" : "text-px-muted hover:text-px-text hover:bg-px-elevated"
                    }`}
                  >
                    <Icon className="w-4 h-4" />
                    {item.label}
                  </Link>
                );
              })}
            </nav>
          </div>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-16 bg-px-surface/90 backdrop-blur border-b border-px-border px-4 lg:px-6 flex items-center justify-between sticky top-0 z-30">
          <div className="flex items-center gap-3">
            <button onClick={() => setMobileOpen(true)} className="lg:hidden p-2 rounded-lg hover:bg-px-elevated">
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-sm text-px-muted flex items-center gap-2">
              <span className="font-mono text-xs text-px-brand font-bold">POLEAXE</span>
              <span>/</span>
              <span className="text-px-text font-semibold">{currentNav?.label || "Workbench"}</span>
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

        <main className="flex-1 p-4 lg:p-6 max-w-[1600px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
