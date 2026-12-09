import { Component, Suspense, lazy, useCallback, useEffect, useRef, useState } from "react";
import type { ErrorInfo, MouseEvent, ReactNode } from "react";
import {
  Activity,
  AlertTriangle,
  Bell,
  BellOff,
  BookOpen,
  History as HistoryIcon,
  Home,
  KeyRound,
  KeySquare,
  LogOut,
  Menu,
  Monitor,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Plug,
  RefreshCw,
  SlidersHorizontal,
  Sun,
  Terminal,
  Wifi,
  WifiOff,
  X,
} from "lucide-react";
import { ApprovalModal } from "./ApprovalModal.tsx";
import { Landing } from "./Landing.tsx";
import { Login } from "./Login.tsx";
import { Overview } from "./Overview.tsx";
import { enableNotifications } from "./alerts.ts";
import {
  ApiError,
  api,
  errorMessage,
  publicBootstrap,
  setCsrfToken,
  setUnauthorizedHandler,
  useEventStream,
} from "./api.ts";
import {
  MIN_PASSWORD_LENGTH,
  applyWorkstationStatus,
  hiddenApprovals,
  normalizeAuthSession,
  reconcilePendingApprovals,
  visibleApproval,
} from "./helpers.ts";
import {
  buildLoginRedirectPath,
  documentTitleForRoute,
  isAuthRoute,
  isConsoleRoute,
  isModifiedClick,
  routeToPath,
  sanitizeReturnPath,
  useRoute,
} from "./router.ts";
import type { ConsoleNavKind } from "./router.ts";
import { useTheme } from "./theme.ts";
import type {
  ApprovalRequest,
  ConsoleSession,
  LiveWorkstation,
  PublicBootstrapResponse,
  SseEvent,
  Workstation,
} from "./types.ts";
import {
  Badge,
  Button,
  FOCUS,
  Field,
  IconButton,
  Modal,
  Spinner,
  ToastProvider,
  cx,
  inputCls,
  modalStack,
  useToast,
} from "./ui.tsx";

const WorkstationConfig = lazy(() =>
  import("./WorkstationConfig.tsx").then((mod) => ({ default: mod.WorkstationConfig })),
);
const Processes = lazy(() => import("./Processes.tsx").then((mod) => ({ default: mod.Processes })));
const GlobalSkills = lazy(() => import("./GlobalSkills.tsx").then((mod) => ({ default: mod.GlobalSkills })));
const GlobalMcps = lazy(() => import("./GlobalMcps.tsx").then((mod) => ({ default: mod.GlobalMcps })));
const OAuthClients = lazy(() => import("./OAuthClients.tsx").then((mod) => ({ default: mod.OAuthClients })));
const HistoryScreen = lazy(() => import("./History.tsx").then((mod) => ({ default: mod.HistoryScreen })));
const SettingsScreen = lazy(() => import("./Settings.tsx").then((mod) => ({ default: mod.SettingsScreen })));

type NavKind = ConsoleNavKind;

interface NavItem {
  kind: NavKind;
  label: string;
  icon: typeof Monitor;
}

interface NavGroup {
  label: string;
  items: readonly NavItem[];
}

const NAV_GROUPS: readonly NavGroup[] = [
  {
    label: "Runtime",
    items: [
      { kind: "overview", label: "Workstations", icon: Monitor },
      { kind: "processes", label: "Processes", icon: Activity },
    ],
  },
  {
    label: "Extensions",
    items: [
      { kind: "skills", label: "Global Skills", icon: BookOpen },
      { kind: "mcps", label: "Global MCPs", icon: Plug },
    ],
  },
  {
    label: "Access & Audit",
    items: [
      { kind: "oauth", label: "OAuth Clients", icon: KeyRound },
      { kind: "history", label: "History", icon: HistoryIcon },
    ],
  },
  {
    label: "Configuration",
    items: [{ kind: "settings", label: "Settings", icon: SlidersHorizontal }],
  },
];

const RAIL_STORAGE_KEY = "acw.rail";

export function App() {
  return (
    <ToastProvider>
      <Console />
    </ToastProvider>
  );
}

function Console() {
  const toast = useToast();
  const { theme, toggleTheme } = useTheme();
  const { route, pathname, search, navigate: navigateRoute } = useRoute();
  const [bootstrap, setBootstrap] = useState<PublicBootstrapResponse | null>(null);
  const [bootstrapDone, setBootstrapDone] = useState(false);
  const [session, setSession] = useState<ConsoleSession | null>(null);
  const [workstations, setWorkstations] = useState<LiveWorkstation[] | null>(null);
  const [workstationsError, setWorkstationsError] = useState<string | null>(null);
  const [approvals, setApprovals] = useState<ApprovalRequest[]>([]);
  const [deferred, setDeferred] = useState<ReadonlySet<string>>(() => new Set());
  const [alertsEnabled, setAlertsEnabled] = useState(() => {
    try {
      return window.localStorage.getItem("acw.alerts") === "on";
    } catch {
      return false;
    }
  });
  const [railCollapsed, setRailCollapsed] = useState(() => {
    try {
      return window.localStorage.getItem(RAIL_STORAGE_KEY) === "collapsed";
    } catch {
      return false;
    }
  });
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [passwordOpen, setPasswordOpen] = useState(false);

  const menuTriggerRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const boot = await publicBootstrap();
        if (cancelled) return;
        setBootstrap(boot);
        if (boot.authenticated && boot.user) {
          const normalized = normalizeAuthSession({
            user: boot.user,
            csrfToken: boot.csrfToken,
          });
          setCsrfToken(normalized.csrfToken);
          setSession(normalized);
        }
      } catch {
        // Public pages still render cleanly with fallback defaults when bootstrap is unreachable.
      } finally {
        if (!cancelled) setBootstrapDone(true);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const clearSessionState = useCallback(() => {
    setSession(null);
    setCsrfToken(null);
    setApprovals([]);
    setDeferred(new Set());
    setWorkstations(null);
    setWorkstationsError(null);
    setDrawerOpen(false);
    setPasswordOpen(false);
    setBootstrap((current) => (current ? { ...current, authenticated: false, user: undefined, csrfToken: undefined } : current));
  }, []);

  const handleUnauthorized = useCallback(() => {
    const returnTo = `${window.location.pathname}${window.location.search}`;
    clearSessionState();
    navigateRoute(buildLoginRedirectPath(returnTo, true), { replace: true });
  }, [clearSessionState, navigateRoute]);

  useEffect(() => {
    setUnauthorizedHandler(handleUnauthorized);
    return () => setUnauthorizedHandler(null);
  }, [handleUnauthorized]);

  // Enforce route/auth transitions once bootstrap has completed.
  useEffect(() => {
    if (!bootstrapDone) return;
    if (isConsoleRoute(route) && !session) {
      navigateRoute(buildLoginRedirectPath(`${pathname}${search}`, false), { replace: true });
      return;
    }
    if (isAuthRoute(route) && session) {
      navigateRoute(sanitizeReturnPath(route.next), { replace: true });
      return;
    }
    if (route.kind === "register" && bootstrap && !bootstrap.registrationEnabled) {
      navigateRoute(routeToPath({ kind: "login", next: route.next, expired: false }), { replace: true });
    }
  }, [bootstrapDone, bootstrap, route, session, pathname, search, navigateRoute]);

  const selectedWorkstation =
    route.kind === "workstation"
      ? (workstations?.find((workstation) => workstation.id === route.id) ?? null)
      : null;

  useEffect(() => {
    document.title = documentTitleForRoute(route, selectedWorkstation?.name);
  }, [route, selectedWorkstation?.name]);

  const refreshWorkstations = useCallback(async () => {
    try {
      const data = await api.get<{ workstations: LiveWorkstation[] }>("/workstations");
      setWorkstations(data.workstations);
      setWorkstationsError(null);
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 401) return;
      setWorkstationsError(errorMessage(caught));
    }
  }, []);

  const refreshApprovals = useCallback(async () => {
    try {
      const data = await api.get<{ approvals: ApprovalRequest[] }>("/approvals/pending");
      setApprovals((current) => reconcilePendingApprovals(current, data.approvals));
    } catch (caught) {
      if (caught instanceof ApiError && caught.status === 401) return;
    }
  }, []);

  const removeApproval = useCallback((id: string) => {
    setApprovals((current) => current.filter((approval) => approval.id !== id));
    setDeferred((current) => {
      if (!current.has(id)) return current;
      const next = new Set(current);
      next.delete(id);
      return next;
    });
  }, []);

  const consoleActive = session !== null && isConsoleRoute(route);

  useEffect(() => {
    if (!consoleActive) return;
    void refreshWorkstations();
    void refreshApprovals();
    const timer = window.setInterval(() => {
      void refreshWorkstations();
      void refreshApprovals();
    }, 10_000);
    return () => window.clearInterval(timer);
  }, [consoleActive, refreshWorkstations, refreshApprovals]);

  const handleEvent = useCallback(
    (event: SseEvent) => {
      if (event.type === "approval.request") {
        setApprovals((current) =>
          current.some((approval) => approval.id === event.payload.id)
            ? current
            : [...current, event.payload],
        );
      } else if (event.type === "approval.closed") {
        removeApproval(event.payload.id);
      } else {
        setWorkstations((current) => applyWorkstationStatus(current, event.payload));
      }
    },
    [removeApproval],
  );

  const { connected } = useEventStream(handleEvent, consoleActive);

  const reconnected = useRef(false);
  useEffect(() => {
    if (!connected) return;
    if (reconnected.current) {
      void refreshWorkstations();
      void refreshApprovals();
    }
    reconnected.current = true;
  }, [connected, refreshWorkstations, refreshApprovals]);

  const signOut = useCallback(async () => {
    try {
      await api.post("/auth/logout");
    } catch {
      // Clear local state even if the cookie already expired.
    }
    clearSessionState();
    navigateRoute("/");
    toast("info", "Signed out.");
  }, [clearSessionState, navigateRoute, toast]);

  const decideApproval = useCallback(
    async (id: string, decision: "approved" | "rejected", reason?: string) => {
      try {
        await api.post(
          `/approvals/${encodeURIComponent(id)}/decision`,
          reason ? { decision, reason } : { decision },
        );
      } catch (caught) {
        if (caught instanceof ApiError && (caught.status === 404 || caught.status === 409)) {
          removeApproval(id);
          toast("info", "That request was already decided elsewhere.");
          return;
        }
        throw caught;
      }
      removeApproval(id);
      toast("success", decision === "approved" ? "Execution approved." : "Execution rejected.");
    },
    [removeApproval, toast],
  );

  const toggleAlerts = async () => {
    const next = !alertsEnabled;
    if (next && !(await enableNotifications())) {
      toast("info", "Desktop notifications are blocked; the sound cue still plays.");
    }
    setAlertsEnabled(next);
    try {
      window.localStorage.setItem("acw.alerts", next ? "on" : "off");
    } catch {
      // Ignore storage restrictions.
    }
  };

  const toggleRail = () => {
    setRailCollapsed((current) => {
      const next = !current;
      try {
        window.localStorage.setItem(RAIL_STORAGE_KEY, next ? "collapsed" : "expanded");
      } catch {
        // Ignore storage restrictions.
      }
      return next;
    });
  };

  const deferApproval = useCallback(
    (approval: ApprovalRequest) => {
      if (Date.parse(approval.expiresAt) <= Date.now()) {
        removeApproval(approval.id);
        return;
      }
      setDeferred((current) => new Set(current).add(approval.id));
    },
    [removeApproval],
  );

  const reopenDeferred = useCallback(() => setDeferred(new Set()), []);

  const applyWorkstation = useCallback((updated: Workstation) => {
    setWorkstations((current) =>
      current
        ? current.map((workstation) =>
            workstation.id === updated.id
              ? { ...workstation, ...updated, online: workstation.online }
              : workstation,
          )
        : current,
    );
  }, []);

  if (route.kind === "landing") {
    return (
      <Landing
        session={session}
        bootstrap={bootstrap}
        theme={theme}
        onToggleTheme={toggleTheme}
        onNavigate={(path) => navigateRoute(path)}
        onSignOut={signOut}
      />
    );
  }

  if (route.kind === "login" || route.kind === "register") {
    if (session) {
      return (
        <div className="flex min-h-full items-center justify-center bg-bg text-sm text-muted" role="status">
          Opening console...
        </div>
      );
    }
    const returnTarget = sanitizeReturnPath(route.next);
    return (
      <Login
        theme={theme}
        onToggleTheme={toggleTheme}
        initialMode={route.kind === "register" ? "register" : "signin"}
        registrationEnabled={bootstrap?.registrationEnabled}
        sessionExpired={route.kind === "login" && route.expired}
        onModeChange={(nextMode) => {
          navigateRoute(
            nextMode === "register"
              ? routeToPath({ kind: "register", next: route.next })
              : routeToPath({ kind: "login", next: route.next, expired: false }),
            { replace: true },
          );
        }}
        onNavigateHome={() => navigateRoute("/")}
        onAuthenticated={(nextSession) => {
          setCsrfToken(nextSession.csrfToken);
          setSession(nextSession);
          setBootstrap((current) =>
            current ? { ...current, authenticated: true, csrfToken: nextSession.csrfToken } : current,
          );
          navigateRoute(returnTarget, { replace: true });
        }}
      />
    );
  }

  if (route.kind === "not_found") {
    return (
      <NotFoundScreen
        path={route.path}
        signedIn={session !== null}
        theme={theme}
        onToggleTheme={toggleTheme}
        onNavigate={(path) => navigateRoute(path)}
      />
    );
  }

  if (!bootstrapDone || !session) {
    return (
      <div className="flex min-h-full items-center justify-center bg-bg text-sm text-muted" role="status">
        Checking session...
      </div>
    );
  }

  const selected = selectedWorkstation;
  const activeNav: NavKind = route.kind === "workstation" ? "overview" : route.kind;
  const activeApproval = visibleApproval(approvals, deferred);
  const deferredApprovals = hiddenApprovals(approvals, deferred);

  const navigate = (kind: NavKind) => {
    navigateRoute({ kind });
    setDrawerOpen(false);
  };

  const breadcrumb = (() => {
    if (route.kind === "workstation") {
      return `Workstations / ${selected?.name ?? "Detail"}`;
    }
    for (const group of NAV_GROUPS) {
      const match = group.items.find((item) => item.kind === activeNav);
      if (match) return `${group.label} / ${match.label}`;
    }
    return "Workstations";
  })();

  return (
    <div className="flex min-h-full bg-bg text-text">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[70] focus:rounded-md focus:bg-accent focus:px-3 focus:py-2 focus:text-xs focus:font-medium focus:text-accent-fg"
      >
        Skip to main content
      </a>

      {/* Desktop collapsible left navigation rail (>= 1024px) */}
      <aside
        aria-label="Primary navigation"
        className={cx(
          "sticky top-0 hidden h-dvh shrink-0 flex-col border-r border-border bg-surface transition-[width] duration-150 lg:flex",
          railCollapsed ? "w-16" : "w-60",
        )}
      >
        <div
          className={cx(
            "flex h-14 shrink-0 items-center border-b border-border",
            railCollapsed ? "justify-center px-2" : "gap-2.5 px-4",
          )}
        >
          <button
            type="button"
            onClick={() => navigate("overview")}
            title="AI Chat Workstation"
            aria-label="Go to Workstations"
            className={cx("flex min-w-0 items-center gap-2.5 rounded-md text-left", FOCUS)}
          >
            <span className="flex size-8 shrink-0 items-center justify-center rounded-md border border-border-strong bg-surface-subtle text-accent">
              <Terminal size={15} aria-hidden="true" />
            </span>
            {!railCollapsed ? (
              <span className="min-w-0">
                <span className="block truncate text-sm font-semibold leading-tight text-text">
                  AI Chat Workstation
                </span>
                <span className="block truncate text-[11px] leading-tight text-muted">
                  Control console
                </span>
              </span>
            ) : null}
          </button>
        </div>

        <nav aria-label="Primary" className="min-h-0 flex-1 overflow-y-auto px-2 py-3">
          {NAV_GROUPS.map((group, groupIndex) => (
            <div key={group.label} className={cx(groupIndex > 0 && "mt-4")}>
              {railCollapsed ? (
                groupIndex > 0 ? (
                  <hr className="mx-2 my-2 border-border" aria-hidden="true" />
                ) : null
              ) : (
                <p className="mb-1.5 px-2.5 text-[11px] font-semibold tracking-[0.04em] text-muted">
                  {group.label}
                </p>
              )}
              <ul className="space-y-1">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const isActive = activeNav === item.kind;
                  return (
                    <li key={item.kind}>
                      <button
                        type="button"
                        aria-current={isActive ? "page" : undefined}
                        aria-label={item.label}
                        title={railCollapsed ? item.label : undefined}
                        onClick={() => navigate(item.kind)}
                        className={cx(
                          "relative flex w-full items-center rounded-md text-sm transition-colors duration-150",
                          railCollapsed
                            ? "mx-auto size-10 justify-center"
                            : "min-h-9 gap-2.5 px-2.5 py-1.5 text-left",
                          isActive
                            ? "bg-accent-subtle font-medium text-accent"
                            : "text-text-secondary hover:bg-surface-subtle hover:text-text",
                          FOCUS,
                        )}
                      >
                        {isActive ? (
                          <span
                            aria-hidden="true"
                            className="absolute bottom-1.5 left-0 top-1.5 w-0.5 rounded-r bg-accent"
                          />
                        ) : null}
                        <Icon size={16} className="shrink-0" aria-hidden="true" />
                        {!railCollapsed ? <span className="truncate">{item.label}</span> : null}
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>

        <div className="shrink-0 space-y-1 border-t border-border p-2">
          <a
            href="/"
            aria-label="Product overview"
            title={railCollapsed ? "Product overview" : undefined}
            onClick={(event: MouseEvent<HTMLAnchorElement>) => {
              if (isModifiedClick(event)) return;
              event.preventDefault();
              navigateRoute("/");
            }}
            className={cx(
              "flex min-h-9 w-full items-center rounded-md text-xs font-medium text-muted transition-colors duration-150 hover:bg-surface-subtle hover:text-text",
              railCollapsed ? "justify-center px-0" : "gap-2 px-2.5",
              FOCUS,
            )}
          >
            <Home size={15} aria-hidden="true" />
            {!railCollapsed ? <span>Product overview</span> : null}
          </a>
          <button
            type="button"
            aria-expanded={!railCollapsed}
            aria-label={railCollapsed ? "Expand navigation sidebar" : "Collapse navigation sidebar"}
            title={railCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            onClick={toggleRail}
            className={cx(
              "flex min-h-10 w-full items-center rounded-md text-xs font-medium text-muted transition-colors duration-150 hover:bg-surface-subtle hover:text-text",
              railCollapsed ? "justify-center px-0" : "gap-2 px-2.5",
              FOCUS,
            )}
          >
            {railCollapsed ? (
              <PanelLeftOpen size={16} aria-hidden="true" />
            ) : (
              <>
                <PanelLeftClose size={16} aria-hidden="true" />
                <span>Collapse rail</span>
              </>
            )}
          </button>
        </div>
      </aside>

      {/* Main content column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 shrink-0 items-center justify-between gap-2 border-b border-border bg-surface px-4 sm:px-6">
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              ref={menuTriggerRef}
              type="button"
              aria-expanded={drawerOpen}
              aria-controls="mobile-nav-drawer"
              onClick={() => setDrawerOpen(true)}
              className={cx(
                "inline-flex min-h-11 items-center gap-2 rounded-md border border-border-strong bg-surface-elevated px-3 text-xs font-medium text-text transition-colors duration-150 hover:bg-surface-subtle lg:hidden",
                FOCUS,
              )}
            >
              <Menu size={16} aria-hidden="true" />
              <span>Menu</span>
            </button>

            <span className="truncate text-sm font-semibold text-text lg:hidden">
              AI Chat Workstation
            </span>

            <span className="hidden truncate text-xs font-medium text-muted lg:block">
              {breadcrumb}
            </span>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {/* SSE stream pill (tablet & desktop) */}
            <span
              className={cx(
                "hidden items-center gap-1.5 rounded border px-2 py-1 text-xs tabular-nums sm:inline-flex",
                connected
                  ? "border-ok-border bg-ok-bg text-ok"
                  : "border-warn-border bg-warn-bg text-warn",
              )}
              title={connected ? "Live updates over SSE" : "SSE offline; polling every 10s"}
            >
              {connected ? (
                <Wifi size={12} aria-hidden="true" />
              ) : (
                <WifiOff size={12} aria-hidden="true" />
              )}
              <span>{connected ? "Live" : "Polling 10s"}</span>
            </span>

            {/* Alerts toggle */}
            <IconButton
              label={alertsEnabled ? "Disable approval alerts" : "Enable approval alerts"}
              aria-pressed={alertsEnabled}
              onClick={() => void toggleAlerts()}
              className={alertsEnabled ? "bg-accent-subtle text-accent" : undefined}
            >
              {alertsEnabled ? (
                <Bell size={16} aria-hidden="true" />
              ) : (
                <BellOff size={16} aria-hidden="true" />
              )}
            </IconButton>

            {/* Light / Dark theme toggle */}
            <IconButton
              label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
              aria-pressed={theme === "dark"}
              onClick={toggleTheme}
            >
              {theme === "dark" ? (
                <Sun size={16} aria-hidden="true" />
              ) : (
                <Moon size={16} aria-hidden="true" />
              )}
            </IconButton>

            {/* Account chip + Password + Sign out on tablet/desktop (>= 640px; mobile accesses in drawer footer) */}
            <div className="hidden items-center gap-1.5 border-l border-border pl-2 sm:flex">
              <div
                className="min-w-0 max-w-44 text-right"
                title={session.email ? `${session.username} (${session.email})` : session.username}
              >
                <span className="block truncate text-xs font-medium leading-tight text-text">
                  {session.username}
                </span>
                {session.email ? (
                  <span className="block truncate text-[11px] leading-tight text-muted">
                    {session.email}
                  </span>
                ) : null}
              </div>
              <IconButton label="Change password" onClick={() => setPasswordOpen(true)}>
                <KeySquare size={15} aria-hidden="true" />
              </IconButton>
              <IconButton label="Sign out" onClick={() => void signOut()}>
                <LogOut size={15} aria-hidden="true" />
              </IconButton>
            </div>
          </div>
        </header>

        <main
          id="main-content"
          tabIndex={-1}
          className="min-w-0 flex-1 bg-bg px-4 py-4 pb-24 outline-none sm:px-6 sm:py-6 sm:pb-8 xl:px-8"
        >
          <div className="mx-auto w-full max-w-7xl min-w-0">
            <ConsoleErrorBoundary
              resetKey={
                route.kind === "workstation"
                  ? `workstation:${route.id}`
                  : route.kind === "processes"
                    ? `processes:${route.workstationId ?? "all"}`
                    : route.kind
              }
              onReturnOverview={() => navigateRoute({ kind: "overview" })}
            >
              <Suspense
                fallback={
                  <div className="py-12">
                    <Spinner label="Loading view" />
                  </div>
                }
              >
                {route.kind === "overview" ? (
                  <Overview
                    workstations={workstations}
                    error={workstationsError}
                    connected={connected}
                    onRefresh={() => void refreshWorkstations()}
                    onConfigure={(id) => navigateRoute({ kind: "workstation", id })}
                    onSetDefault={async (id) => {
                      try {
                        await api.post(`/workstations/${encodeURIComponent(id)}/default`);
                        await refreshWorkstations();
                        toast("success", "Default workstation updated.");
                      } catch (caught) {
                        toast("error", errorMessage(caught));
                      }
                    }}
                    onDelete={async (id) => {
                      try {
                        await api.del(`/workstations/${encodeURIComponent(id)}`);
                        await refreshWorkstations();
                        toast("success", "Workstation deleted.");
                      } catch (caught) {
                        toast("error", errorMessage(caught));
                      }
                    }}
                    onCreated={() => void refreshWorkstations()}
                  />
                ) : null}

                {route.kind === "workstation" ? (
                  workstations === null && workstationsError === null ? (
                    <div className="py-12">
                      <Spinner label="Loading workstation" />
                    </div>
                  ) : selected ? (
                    <WorkstationConfig
                      workstation={selected}
                      onBack={() => navigateRoute({ kind: "overview" })}
                      onSaved={applyWorkstation}
                      onRefresh={() => void refreshWorkstations()}
                      onOpenProcesses={(id) => navigateRoute({ kind: "processes", workstationId: id })}
                    />
                  ) : (
                    <div className="space-y-3">
                      <p className="text-sm text-muted">That workstation no longer exists.</p>
                      <Button onClick={() => navigateRoute({ kind: "overview" })}>
                        Back to workstations
                      </Button>
                    </div>
                  )
                ) : null}

                {route.kind === "processes" ? (
                  <Processes
                    key={route.workstationId ?? "all"}
                    workstations={workstations ?? []}
                    initialWorkstationId={route.workstationId}
                  />
                ) : null}

                {route.kind === "skills" ? (
                  <GlobalSkills
                    onConfigureLimits={() => navigateRoute("/app/settings", { hash: "#storage-limits" })}
                  />
                ) : null}
                {route.kind === "mcps" ? (
                  <GlobalMcps
                    onConfigureLimits={() => navigateRoute("/app/settings", { hash: "#storage-limits" })}
                  />
                ) : null}
                {route.kind === "oauth" ? <OAuthClients /> : null}
                {route.kind === "history" ? <HistoryScreen workstations={workstations ?? []} /> : null}
                {route.kind === "settings" ? <SettingsScreen /> : null}
              </Suspense>
            </ConsoleErrorBoundary>
          </div>
        </main>
      </div>

      {/* Mobile & Tablet slide-over navigation drawer (< 1024px) */}
      <MobileNavDrawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        returnFocusRef={menuTriggerRef}
        groups={NAV_GROUPS}
        activeNav={activeNav}
        onNavigate={navigate}
        onNavigateOverview={() => {
          setDrawerOpen(false);
          navigateRoute("/");
        }}
        session={session}
        connected={connected}
        onOpenPassword={() => {
          setDrawerOpen(false);
          setPasswordOpen(true);
        }}
        onSignOut={() => {
          setDrawerOpen(false);
          void signOut();
        }}
      />

      {activeApproval ? (
        <ApprovalModal
          key={activeApproval.id}
          request={activeApproval}
          queued={approvals.length}
          alertsEnabled={alertsEnabled}
          onDecide={decideApproval}
          onDismiss={() => deferApproval(activeApproval)}
        />
      ) : null}

      {deferredApprovals.length > 0 ? (
        <DeferredApprovalsBanner count={deferredApprovals.length} onReopen={reopenDeferred} />
      ) : null}

      <PasswordModal open={passwordOpen} onClose={() => setPasswordOpen(false)} />
    </div>
  );
}

interface ErrorBoundaryProps {
  children: ReactNode;
  resetKey: string;
  onReturnOverview: () => void;
}

interface ErrorBoundaryState {
  error: Error | null;
}

export class ConsoleErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error("[admin-web] unhandled render error:", error, info.componentStack);
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps): void {
    if (prevProps.resetKey !== this.props.resetKey && this.state.error !== null) {
      this.setState({ error: null });
    }
  }

  render(): ReactNode {
    if (!this.state.error) return this.props.children;
    const message = this.state.error.message || "Unexpected rendering failure.";
    return (
      <section
        role="alert"
        aria-labelledby="error-boundary-heading"
        className="mx-auto max-w-xl space-y-4 rounded-lg border border-danger-border bg-surface p-6"
      >
        <div className="flex items-start gap-3">
          <AlertTriangle size={18} className="mt-0.5 shrink-0 text-danger" aria-hidden="true" />
          <div className="min-w-0 space-y-1">
            <h1 id="error-boundary-heading" className="text-base font-semibold text-text">
              This view encountered a rendering error
            </h1>
            <p className="text-xs leading-relaxed text-text-secondary">
              Your session is still active. Return to Workstations, retry this view, or reload the console.
            </p>
          </div>
        </div>
        <p className="break-words rounded-md border border-border bg-code px-3 py-2 font-mono text-xs text-muted">
          {message}
        </p>
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="primary"
            onClick={() => {
              this.setState({ error: null });
              this.props.onReturnOverview();
            }}
          >
            Return to Workstations
          </Button>
          <Button size="sm" variant="secondary" onClick={() => this.setState({ error: null })}>
            <RefreshCw size={13} aria-hidden="true" />
            Try again
          </Button>
          <Button size="sm" variant="ghost" onClick={() => window.location.reload()}>
            Reload console
          </Button>
        </div>
      </section>
    );
  }
}

function NotFoundScreen({
  path,
  signedIn,
  theme,
  onToggleTheme,
  onNavigate,
}: {
  path: string;
  signedIn: boolean;
  theme: "light" | "dark";
  onToggleTheme: () => void;
  onNavigate: (target: string) => void;
}): ReactNode {
  return (
    <div className="flex min-h-full flex-col bg-bg px-4 py-8 text-text">
      <div className="mx-auto flex w-full max-w-5xl justify-end">
        <Button
          size="sm"
          variant="secondary"
          onClick={onToggleTheme}
          aria-pressed={theme === "dark"}
          aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
        >
          {theme === "dark" ? <Sun size={14} aria-hidden="true" /> : <Moon size={14} aria-hidden="true" />}
          <span>{theme === "dark" ? "Light theme" : "Dark theme"}</span>
        </Button>
      </div>
      <main id="main-content" className="mx-auto flex w-full max-w-md flex-1 flex-col justify-center py-8">
        <div className="space-y-4 rounded-lg border border-border bg-surface p-6">
          <p className="font-mono text-xs font-medium text-muted">404</p>
          <h1 className="text-[clamp(1.25rem,1.05rem+0.9vw,1.625rem)] font-semibold leading-tight text-text">
            Page not found
          </h1>
          <p className="break-all text-xs leading-relaxed text-text-secondary">
            No view is registered for <span className="font-mono text-text">{path}</span>.
          </p>
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <Button variant="primary" onClick={() => onNavigate("/")}>
              Back to overview
            </Button>
            <Button variant="secondary" onClick={() => onNavigate(signedIn ? "/app" : "/login")}>
              {signedIn ? "Open control console" : "Sign in"}
            </Button>
          </div>
        </div>
      </main>
    </div>
  );
}

function MobileNavDrawer({
  open,
  onClose,
  returnFocusRef,
  groups,
  activeNav,
  onNavigate,
  onNavigateOverview,
  session,
  connected,
  onOpenPassword,
  onSignOut,
}: {
  open: boolean;
  onClose: () => void;
  returnFocusRef: React.RefObject<HTMLButtonElement | null>;
  groups: readonly NavGroup[];
  activeNav: NavKind;
  onNavigate: (kind: NavKind) => void;
  onNavigateOverview: () => void;
  session: ConsoleSession;
  connected: boolean;
  onOpenPassword: () => void;
  onSignOut: () => void;
}): ReactNode {
  const drawerRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  useEffect(() => {
    if (!open) return;
    const token = Symbol("mobile-nav-drawer");
    modalStack.open(token);
    drawerRef.current?.focus();

    const onKeyDown = (event: KeyboardEvent) => {
      if (!modalStack.isTop(token)) return;
      if (event.key === "Escape") {
        event.stopPropagation();
        closeRef.current();
        return;
      }
      if (event.key !== "Tab" || !drawerRef.current) return;
      const focusable = drawerRef.current.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])',
      );
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (!first || !last) return;
      if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      } else if (event.shiftKey && (document.activeElement === first || document.activeElement === drawerRef.current)) {
        event.preventDefault();
        last.focus();
      }
    };

    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      const wasTop = modalStack.isTop(token);
      modalStack.close(token);
      if (wasTop) returnFocusRef.current?.focus();
    };
  }, [open, returnFocusRef]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-[45] flex bg-scrim lg:hidden"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        id="mobile-nav-drawer"
        ref={drawerRef}
        role="dialog"
        aria-modal="true"
        aria-label="Navigation menu"
        tabIndex={-1}
        className="flex h-full w-[min(17.5rem,85vw)] flex-col border-r border-border-strong bg-surface-elevated shadow-elevated outline-none"
      >
        <div className="flex h-14 items-center justify-between gap-2 border-b border-border px-4">
          <div className="flex min-w-0 items-center gap-2">
            <span className="flex size-8 shrink-0 items-center justify-center rounded-md border border-border-strong bg-surface-subtle text-accent">
              <Terminal size={15} aria-hidden="true" />
            </span>
            <span className="truncate text-sm font-semibold text-text">AI Chat Workstation</span>
          </div>
          <IconButton label="Close navigation menu" onClick={onClose}>
            <X size={16} aria-hidden="true" />
          </IconButton>
        </div>

        <nav aria-label="Mobile navigation" className="min-h-0 flex-1 overflow-y-auto px-3 py-3">
          {groups.map((group, groupIndex) => (
            <div key={group.label} className={cx(groupIndex > 0 && "mt-4")}>
              <p className="mb-1.5 px-2.5 text-[11px] font-semibold tracking-[0.04em] text-muted">
                {group.label}
              </p>
              <ul className="space-y-1">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const isActive = activeNav === item.kind;
                  return (
                    <li key={item.kind}>
                      <button
                        type="button"
                        aria-current={isActive ? "page" : undefined}
                        onClick={() => onNavigate(item.kind)}
                        className={cx(
                          "relative flex min-h-11 w-full items-center gap-2.5 rounded-md px-3 py-2 text-left text-sm transition-colors duration-150",
                          isActive
                            ? "bg-accent-subtle font-medium text-accent"
                            : "text-text-secondary hover:bg-surface-subtle hover:text-text",
                          FOCUS,
                        )}
                      >
                        {isActive ? (
                          <span
                            aria-hidden="true"
                            className="absolute bottom-2 left-0 top-2 w-0.5 rounded-r bg-accent"
                          />
                        ) : null}
                        <Icon size={16} className="shrink-0" aria-hidden="true" />
                        <span className="truncate">{item.label}</span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>

        <div className="space-y-2.5 border-t border-border p-4">
          <a
            href="/"
            onClick={(event: MouseEvent<HTMLAnchorElement>) => {
              if (isModifiedClick(event)) return;
              event.preventDefault();
              onNavigateOverview();
            }}
            className={cx(
              "flex min-h-10 w-full items-center gap-2 rounded-md border border-border bg-surface px-3 text-xs font-medium text-text-secondary transition-colors duration-150 hover:bg-surface-subtle hover:text-text",
              FOCUS,
            )}
          >
            <Home size={14} aria-hidden="true" />
            <span>Product overview</span>
          </a>
          <div className="flex items-center justify-between gap-2">
            <div
              className="min-w-0"
              title={session.email ? `${session.username} (${session.email})` : session.username}
            >
              <span className="block truncate text-xs font-semibold leading-tight text-text">
                {session.username}
              </span>
              {session.email ? (
                <span className="block truncate text-[11px] leading-tight text-muted">
                  {session.email}
                </span>
              ) : null}
            </div>
            <Badge tone={connected ? "ok" : "warn"}>{connected ? "Live" : "Polling 10s"}</Badge>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <Button size="sm" variant="secondary" onClick={onOpenPassword}>
              <KeySquare size={13} aria-hidden="true" />
              Password
            </Button>
            <Button size="sm" variant="ghost" onClick={onSignOut}>
              <LogOut size={13} aria-hidden="true" />
              Sign out
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}

function DeferredApprovalsBanner({ count, onReopen }: { count: number; onReopen: () => void }) {
  return (
    <div className="pointer-events-none fixed bottom-20 left-4 z-40 sm:bottom-4 lg:left-20">
      <div
        role="status"
        aria-live="polite"
        className="pointer-events-auto flex items-center gap-2.5 rounded-md border border-warn-border bg-surface-elevated px-3.5 py-2 text-xs text-text shadow-elevated"
      >
        <Bell size={14} className="shrink-0 text-warn" aria-hidden="true" />
        <span className="tabular-nums font-medium">
          {count === 1 ? "1 approval request deferred" : `${count} approval requests deferred`}
        </span>
        <Button size="sm" variant="primary" onClick={onReopen}>
          Review
        </Button>
      </div>
    </div>
  );
}

function PasswordModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const toast = useToast();
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    setCurrentPassword("");
    setNewPassword("");
    setConfirm("");
    setError(null);
  }, [open]);

  const tooShort = newPassword !== "" && newPassword.length < MIN_PASSWORD_LENGTH;

  const submit = async () => {
    if (tooShort) return;
    if (newPassword !== confirm) {
      setError("New passwords do not match.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.post("/auth/password", { currentPassword, newPassword });
      toast("success", "Password updated.");
      onClose();
    } catch (caught) {
      setError(errorMessage(caught));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Change password"
      width="sm"
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button
            variant="primary"
            onClick={() => void submit()}
            disabled={busy || !currentPassword || newPassword.length < MIN_PASSWORD_LENGTH}
          >
            {busy ? "Saving..." : "Update password"}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <Field label="Current password" htmlFor="pw-current">
          <input
            id="pw-current"
            type="password"
            autoComplete="current-password"
            value={currentPassword}
            onChange={(event) => setCurrentPassword(event.target.value)}
            className={inputCls}
          />
        </Field>
        <Field
          label="New password"
          htmlFor="pw-new"
          hint={`At least ${MIN_PASSWORD_LENGTH} characters.`}
          error={tooShort ? `Use at least ${MIN_PASSWORD_LENGTH} characters.` : null}
        >
          <input
            id="pw-new"
            type="password"
            autoComplete="new-password"
            minLength={MIN_PASSWORD_LENGTH}
            value={newPassword}
            onChange={(event) => setNewPassword(event.target.value)}
            className={inputCls}
          />
        </Field>
        <Field label="Confirm new password" htmlFor="pw-confirm" error={error}>
          <input
            id="pw-confirm"
            type="password"
            autoComplete="new-password"
            value={confirm}
            onChange={(event) => setConfirm(event.target.value)}
            className={inputCls}
          />
        </Field>
      </div>
    </Modal>
  );
}
