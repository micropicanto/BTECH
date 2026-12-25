import { LogOut } from "lucide-react";
import { aiHealth, slmHealth } from "../utils/providerStatus";
import {
  Activity,
  Network,
  BookOpen,
  CircleHelp,
  FileText,
  Globe2,
  LayoutDashboard,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  RefreshCw,
  Settings,
  ShieldAlert,
  Sun,
  Workflow,
  X,
} from "lucide-react";
import StatusTag from "./StatusTag";

const operationalLinks = [
  { page: "overview", label: "Overview", Icon: LayoutDashboard },
  { page: "alerts", label: "Alerts", Icon: ShieldAlert },
  { page: "incidents", label: "Incidents", Icon: Network },
  { page: "investigations", label: "Investigations", Icon: Workflow },
  { page: "threat-intelligence", label: "Threat Intelligence", Icon: Globe2 },
  { page: "knowledge-base", label: "Knowledge Base", Icon: BookOpen },
  { page: "reports", label: "Reports", Icon: FileText },
  { page: "agent-activity", label: "Agent Activity", Icon: Activity },
];

const systemLinks = [
  { page: "integrations", label: "Integrations", Icon: Network },
  { page: "settings", label: "Settings", Icon: Settings },
];

const pageMeta = {
  overview: ["Overview", "Current alert and investigation posture"],
  alerts: ["Alerts", "Search, filter, and triage persisted alerts"],
  incidents: ["Incidents", "Correlated alerts and timeline"],
  investigations: ["Investigations", "Review saved findings and agent traces"],
  "threat-intelligence": ["Threat Intelligence", "Indicator observations and external reputation"],
  "knowledge-base": ["Knowledge Base", "Versioned sources and semantic retrieval"],
  reports: ["Reports", "Download persisted investigation reports"],
  "agent-activity": ["Agent Activity", "Persisted execution traces; no live run is implied"],
  integrations: ["Integrations", "Verified state is based on actual API responses"],
  settings: ["Settings", "Display preferences and safe runtime metadata"],
};

function SidebarLink({ item, active, collapsed, count, onNavigate }) {
  const { Icon } = item;
  return (
    <a
      href={`#/${item.page}`}
      className={`sidebar-link${active ? " is-active" : ""}`}
      aria-current={active ? "page" : undefined}
      aria-label={item.label}
      title={collapsed ? item.label : undefined}
      onClick={(event) => {
        event.preventDefault();
        onNavigate(item.page);
      }}
    >
      <Icon size={16} strokeWidth={1.8} aria-hidden="true" />
      <span className="sidebar-link-label">{item.label}</span>
      {count != null && <span className="sidebar-count">{count}</span>}
    </a>
  );
}

export function Sidebar({
  page,
  collapsed,
  mobileOpen,
  onToggle,
  onNavigate,
  onCloseMobile,
  alertCount,
  dataHealthy,
}) {
  return (
    <>
      {mobileOpen && (
        <button
          type="button"
          className="sidebar-backdrop"
          aria-label="Close navigation"
          onClick={onCloseMobile}
        />
      )}
      <aside
        className={`sidebar${collapsed ? " sidebar-collapsed" : ""}${mobileOpen ? " sidebar-mobile-open" : ""}`}
        aria-label="Primary navigation"
      >
        <div className="brand-row">
          <a
            href="#/overview"
            className="brand-link"
            aria-label="Autonomous SOC overview"
            onClick={(event) => {
              event.preventDefault();
              onNavigate("overview");
            }}
          >
            <img
              className="brand-logo"
              src="/autonomous-soc-logo.svg"
              alt=""
            />
            <span className="brand-name">Autonomous SOC</span>
          </a>
          <button
            type="button"
            className="icon-button sidebar-toggle"
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            onClick={onToggle}
          >
            {collapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
          </button>
          <button
            type="button"
            className="icon-button sidebar-mobile-close"
            aria-label="Close navigation"
            onClick={onCloseMobile}
          >
            <X size={18} />
          </button>
        </div>

        <nav className="sidebar-nav">
          <div className="nav-section">
            <p className="nav-section-label">Operations</p>
            {operationalLinks.map((item) => (
              <SidebarLink
                key={item.page}
                item={item}
                active={page === item.page}
                collapsed={collapsed}
                count={item.page === "alerts" && alertCount > 0 ? alertCount : null}
                onNavigate={onNavigate}
              />
            ))}
          </div>
          <div className="nav-section">
            <p className="nav-section-label">System</p>
            {systemLinks.map((item) => (
              <SidebarLink
                key={item.page}
                item={item}
                active={page === item.page}
                collapsed={collapsed}
                onNavigate={onNavigate}
              />
            ))}
          </div>
        </nav>

        <div className="sidebar-foot">
          <StatusTag
            compact
            status={dataHealthy ? "healthy" : "unverified"}
          >
            {dataHealthy ? "API data available" : "Data not verified"}
          </StatusTag>
          {!collapsed && (
            <p className="sidebar-foot-note">
              Analyst-led · Advisory automation
            </p>
          )}
        </div>
      </aside>
    </>
  );
}

export function Topbar({
  page,
  onOpenMobileNav,
  onToggleTheme,
  theme,
  onRefresh,
  refreshing,
  onNewAlert,
  aiStatus,
  selectedRun,
  slmStatus,
}) {
  const [title, description] = pageMeta[page] ?? pageMeta.overview;
  const slmState = slmHealth(slmStatus);
  const inWorkspace = selectedRun !== undefined;
  const provider = inWorkspace ? selectedRun?.ai_provider : aiStatus?.provider;
  const aiState = inWorkspace ? selectedRun?.inference_status ?? "unknown" : aiHealth(aiStatus);
  return (
    <header className="topbar">
      <div className="topbar-title-group">
        <button
          type="button"
          className="icon-button mobile-nav-trigger"
          aria-label="Open navigation"
          onClick={onOpenMobileNav}
        >
          <Menu size={18} />
        </button>
        <div>
          <h1>{title}</h1>
          <p className="topbar-description">{description}</p>
        </div>
      </div>
      <div className="topbar-actions">
        <div className="topbar-status" aria-label="Inference status" title={inWorkspace ? "LLM status for the selected investigation" : "Latest workspace-wide inference. Current availability can change."}>
          <StatusTag compact status={slmState}>
            SLM · {slmState}
          </StatusTag>
          <StatusTag compact status={aiState}>
            {provider === "groq" ? "Groq" : "LLM"} · {inWorkspace && selectedRun?.investigation_mode === "rule_based_fallback" ? "fallback" : aiState}
          </StatusTag>
        </div>
        <button
          type="button"
          className="icon-button"
          onClick={onRefresh}
          disabled={refreshing}
          aria-label={refreshing ? "Refreshing data" : "Refresh data"}
          title={refreshing ? "Refreshing…" : "Refresh"}
        >
          <RefreshCw size={16} className={refreshing ? "is-spinning" : ""} />
        </button>
        <button
          type="button"
          className="icon-button"
          onClick={onToggleTheme}
          aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
          title={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
        >
          {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
        </button>
        <button type="button" className="icon-button" title="Sign out" aria-label="Sign out" onClick={() => window.dispatchEvent(new Event("soc-logout"))}>
          <LogOut size={16} />
        </button>
        <button type="button" className="button button-primary new-alert-button" onClick={onNewAlert}>
          <Plus size={15} />
          <span>New alert</span>
        </button>
      </div>
    </header>
  );
}

export function PageHeader({ title, description, actions }) {
  return (
    <div className="page-header">
      <div>
        <h2>{title}</h2>
        {description && <p>{description}</p>}
      </div>
      {actions && <div className="page-header-actions">{actions}</div>}
    </div>
  );
}

export function UnknownPage() {
  return (
    <div className="empty-panel">
      <CircleHelp size={18} aria-hidden="true" />
      <div>
        <strong>Page unavailable</strong>
        <p>This route is not part of the current application.</p>
      </div>
    </div>
  );
}
