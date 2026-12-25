import Incidents from "./components/Incidents";
import ThreatIntelligencePage from "./components/ThreatIntelligence";
import { KnowledgeBasePage } from "./components/Knowledge";
import { initialMetrics, nextMetrics } from "./utils/dashboard";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  createAlert,
  getAiStatus,
  getKnowledge,
  getCtiStatus,
  getAlertInvestigation,
  getAlerts,
  getSlmStatus,
  getStats,
  investigateAlert,
} from "./services/api";
import AlertTable from "./components/AlertTable";
import InvestigationWorkspace from "./components/InvestigationWorkspace";
import NewAlertDialog from "./components/NewAlertDialog";
import OverviewPage from "./components/OverviewPage";
import {
  AgentActivityPage,
  IntegrationsPage,
  InvestigationsPage,
  ReportsPage,
  SettingsPage,
} from "./components/SystemPages";
import {
  PageHeader,
  Sidebar,
  Topbar,
  UnknownPage,
} from "./components/Shell";
import { downloadInvestigation } from "./utils/report";

const knownPages = new Set([
  "overview",
  "alerts",
  "incidents",
  "investigations",
  "threat-intelligence",
  "knowledge-base",
  "reports",
  "agent-activity",
  "integrations",
  "settings",
]);

function readRoute() {
  const hash = window.location.hash.replace(/^#\/?/, "");
  const [path = "", query = ""] = hash.split("?");
  const [requestedPage = "overview", requestedId] = path.split("/");
  const params = new URLSearchParams(query);
  const numericId = Number(requestedId);
  return {
    page: knownPages.has(requestedPage) ? requestedPage : "overview",
    alertId: requestedPage === "investigations" && Number.isInteger(numericId) && numericId > 0
      ? numericId
      : null,
    runId: params.get("run"),
    priority: params.get("priority") ?? "all",
    review: params.get("review") === "true",
  };
}

function responseError(label, result) {
  return result.status === "rejected"
    ? `${label}: ${result.reason?.message ?? "Request failed"}`
    : null;
}

function runKey(alert, runId) {
  return [alert?.id, runId || alert?.latest_investigation_id || "legacy"].join(":");
}

function attachAlert(result, alert) {
  return { ...result, alert: result.alert ?? alert };
}

export default function App({ role }) {
  const [route, setRoute] = useState(readRoute);
  const [metrics, setMetrics] = useState(initialMetrics);
  const stats = metrics.values;
  const [alertsStale, setAlertsStale] = useState(false);
  const refreshSequence = useRef(0);
  const [alerts, setAlerts] = useState([]);
  const [aiStatus, setAiStatus] = useState(null);
  const [ctiStatus,setCtiStatus] = useState(null);
  const [knowledge, setKnowledge] = useState(null);
  const [slmStatus, setSlmStatus] = useState(null);
  const [alertsLoaded, setAlertsLoaded] = useState(false);
  const [dataHealthy, setDataHealthy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [lastRefreshed, setLastRefreshed] = useState(null);
  const [apiError, setApiError] = useState("");
  const [alertDialogOpen, setAlertDialogOpen] = useState(false);
  const [creatingAlert, setCreatingAlert] = useState(false);
  const [alertSubmitError, setAlertSubmitError] = useState("");
  const [investigatingId, setInvestigatingId] = useState(null);
  const [investigationError, setInvestigationError] = useState("");
  const [investigationCache, setInvestigationCache] = useState({});
  const [workspaceLoading, setWorkspaceLoading] = useState(false);
  const [workspaceError, setWorkspaceError] = useState("");
  const [activityInvestigations, setActivityInvestigations] = useState([]);
  const [activityLoading, setActivityLoading] = useState(false);
  const [activityError, setActivityError] = useState("");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [theme, setTheme] = useState(() => (
    window.localStorage.getItem("autonomous-soc-theme") === "light" ? "light" : "dark"
  ));
  const searchRef = useRef(null);

  const navigate = useCallback((page, options = {}) => {
    const alertId = options.alertId ? `/${options.alertId}` : "";
    const params = new URLSearchParams();
    if (options.priority && options.priority !== "all") params.set("priority", options.priority);
    if (options.runId) params.set("run", options.runId);
    if (options.review) params.set("review", "true");
    const query = params.toString();
    const hash = `#/${page}${alertId}${query ? `?${query}` : ""}`;
    if (window.location.hash === hash) setRoute(readRoute());
    else window.location.hash = hash;
    setMobileNavOpen(false);
  }, []);

  const refresh = useCallback(async () => {
    const sequence = ++refreshSequence.current;
    setRefreshing(true);
    setApiError("");
    const results = await Promise.allSettled([
      getStats(),
      getAlerts(),
      getAiStatus(),
      getSlmStatus(),
      getKnowledge(),
      getCtiStatus(),
    ]);
    const [statsResult, alertsResult, aiResult, slmResult, knowledgeResult, ctiResult] = results;
    if (sequence !== refreshSequence.current) return false;
    setMetrics(previous => nextMetrics(previous, statsResult.value, alertsResult.value));
    setAlertsStale(alertsResult.status === "rejected");
    if (alertsResult.status === "fulfilled") {
      setAlerts(alertsResult.value);
      setLastRefreshed(new Date());
      setAlertsLoaded(true);
    }
    setAiStatus(aiResult.value ?? null);
    setCtiStatus(ctiResult.value ?? null);
    setKnowledge(knowledgeResult.value ?? { state: "unknown" });
    setSlmStatus(slmResult.value ?? null);

    const dataAvailable =
      statsResult.status === "fulfilled" && alertsResult.status === "fulfilled";
    setDataHealthy(dataAvailable);
    const errors = [
      responseError("Dashboard metrics", statsResult),
      responseError("Alerts", alertsResult),
      responseError("LLM status", aiResult),
      responseError("SLM status", slmResult),
    ].filter(Boolean);
    if (errors.length) setApiError(errors.join(" · "));
    setLoading(false);
    setRefreshing(false);
    return dataAvailable;
  }, []);

  useEffect(() => {
    const syncRoute = () => setRoute(readRoute());
    if (!window.location.hash) window.location.hash = "#/overview";
    window.addEventListener("hashchange", syncRoute);
    return () => window.removeEventListener("hashchange", syncRoute);
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = theme;
    window.localStorage.setItem("autonomous-soc-theme", theme);
  }, [theme]);

  useEffect(() => {
    const focusSearch = (event) => {
      if (
        event.key === "/" &&
        route.page === "alerts" &&
        !event.ctrlKey &&
        !event.metaKey &&
        !event.altKey &&
        !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)
      ) {
        event.preventDefault();
        searchRef.current?.focus();
      }
    };
    window.addEventListener("keydown", focusSearch);
    return () => window.removeEventListener("keydown", focusSearch);
  }, [route.page]);

  const selectedAlert = useMemo(
    () => alerts.find((alert) => alert.id === route.alertId) ?? null,
    [alerts, route.alertId],
  );
  const selectedRun = route.runId || selectedAlert?.latest_investigation_id;
  const selectedKey = runKey(selectedAlert, selectedRun);
  const workspaceResult = selectedAlert ? investigationCache[selectedKey] ?? null : null;
  const graphVerified = aiStatus?.persisted_langgraph === true;

  useEffect(() => {
    const alertId = route.alertId;
    if (!alertId || loading || !selectedAlert || selectedAlert.status !== "investigated") {
      setWorkspaceLoading(false);
      setWorkspaceError("");
      return;
    }
    if (investigationCache[selectedKey]) {
      setWorkspaceLoading(false);
      setWorkspaceError("");
      return;
    }

    let active = true;
    setWorkspaceLoading(true);
    setWorkspaceError("");
    getAlertInvestigation(alertId, selectedRun)
      .then((result) => {
        if (active) {
          setInvestigationCache((current) => ({
            ...current,
            [selectedKey]: attachAlert(result, selectedAlert),
          }));
        }
      })
      .catch((error) => {
        if (active) setWorkspaceError(error.message || "Unable to load the saved investigation.");
      })
      .finally(() => {
        if (active) setWorkspaceLoading(false);
      });
    return () => {
      active = false;
    };
  }, [route.alertId, loading, selectedAlert, investigationCache, selectedKey, selectedRun]);

  useEffect(() => {
    if (route.page !== "agent-activity" || loading) return undefined;
    const targets = alerts.filter((alert) => alert.status === "investigated").slice(0, 8);
    const missing = targets.filter((alert) => !investigationCache[runKey(alert)]);
    let active = true;
    setActivityLoading(missing.length > 0);
    setActivityError("");

    if (!missing.length) {
      setActivityInvestigations(targets.map((alert) => investigationCache[runKey(alert)]).filter(Boolean));
      return undefined;
    }

    Promise.allSettled(missing.map((alert) => getAlertInvestigation(alert.id, alert.latest_investigation_id)))
      .then((results) => {
        if (!active) return;
        const loaded = [];
        const errors = [];
        results.forEach((result, index) => {
          if (result.status === "fulfilled") {
            loaded.push(attachAlert(result.value, missing[index]));
          }
          else errors.push(`Alert #${missing[index].id}: ${result.reason?.message ?? "Trace unavailable"}`);
        });
        setInvestigationCache((current) => ({
          ...current,
          ...Object.fromEntries(loaded.map((item) => [runKey(item.alert), item])),
        }));
        setActivityInvestigations([
          ...targets.map((alert) => investigationCache[runKey(alert)]).filter(Boolean),
          ...loaded,
        ]);
        if (errors.length) setActivityError(errors.join(" · "));
      })
      .finally(() => {
        if (active) setActivityLoading(false);
      });

    return () => {
      active = false;
    };
  }, [route.page, loading, alerts, investigationCache]);

  const openAlert = useCallback((alert) => {
    navigate("investigations", { alertId: alert.id, runId: alert.latest_investigation_id });
  }, [navigate]);

  const runInvestigation = useCallback(async (alertId) => {
    if (investigatingId != null) return false;
    setInvestigatingId(alertId);
    setInvestigationError("");
    try {
      const result = await investigateAlert(alertId);
      result.alert = { ...alerts.find(item => item.id === alertId), ...result.alert };
      result.alert.wazuh = alerts.find(item => item.id === alertId)?.wazuh ?? result.alert.wazuh;
      setInvestigationCache((current) => ({ ...current, [runKey(result.alert, result.investigation_id)]: result }));
      await refresh();
      navigate("investigations", { alertId, runId: result.investigation_id });
      return true;
    } catch (error) {
      setInvestigationError(error.message || "The investigation request failed.");
      return false;
    } finally {
      setInvestigatingId(null);
    }
  }, [investigatingId, navigate, refresh, alerts]);

  const submitAlert = useCallback(async (payload) => {
    setCreatingAlert(true);
    setAlertSubmitError("");
    try {
      await createAlert(payload);
      await refresh();
      navigate("alerts");
      return true;
    } catch (error) {
      setAlertSubmitError(`Unable to submit alert: ${error.message || "Request failed"}`);
      return false;
    } finally {
      setCreatingAlert(false);
    }
  }, [navigate, refresh]);

  const downloadReport = useCallback(async (alert) => {
    try {
      const saved = investigationCache[runKey(alert)] ?? await getAlertInvestigation(alert.id, alert.latest_investigation_id);
      const result = attachAlert(saved, alert);
      if (!investigationCache[runKey(alert)]) {
        setInvestigationCache((current) => ({ ...current, [runKey(alert)]: result }));
      }
      downloadInvestigation(result);
    } catch (error) {
      setApiError(`Unable to export alert #${alert.id}: ${error.message || "Report unavailable"}`);
    }
  }, [investigationCache]);

  const retryWorkspace = useCallback(() => {
    if (!route.alertId) return;
    setInvestigationCache((current) => {
      const next = { ...current };
      delete next[selectedKey];
      return next;
    });
  }, [selectedKey]);

  let pageContent;
  if (route.alertId) {
    pageContent = (
      <>
        {workspaceError && (
          <div className="inline-error workspace-load-error" role="alert">
            <span>{workspaceError}</span>
            <button type="button" className="button button-outline button-small" onClick={retryWorkspace}>Retry</button>
          </div>
        )}
        {workspaceLoading ? (
          <div className="data-section workspace-loading" aria-label="Loading saved investigation">
            <div className="table-skeleton"><span /><span /><span /></div>
          </div>
        ) : (
          <InvestigationWorkspace
            alert={selectedAlert}
            result={workspaceResult}
            onBack={() => navigate("investigations")}
            onInvestigate={runInvestigation}
            investigating={investigatingId != null}
            onDownload={() => workspaceResult && downloadInvestigation(workspaceResult)}
          />
        )}
      </>
    );
  } else {
    switch (route.page) {
      case "overview":
        pageContent = (
          <OverviewPage
            stats={stats}
            metricState={metrics.state}
            alertsStale={alertsStale && alertsLoaded}
            alerts={alerts}
            alertsLoaded={alertsLoaded}
            loading={loading}
            onOpenAlert={openAlert}
            onInvestigate={runInvestigation}
            investigatingId={investigatingId}
            onNavigate={navigate}
          />
        );
        break;
      case "alerts":
        pageContent = (
          <div className="page-stack">
            <PageHeader
              title="Alerts"
              description="All records returned by the alert API. Investigation is a manual analyst action."
            />
            {loading ? (
              <div className="data-section"><div className="table-skeleton"><span /><span /><span /></div></div>
            ) : (
              <AlertTable
                key={`${route.priority}-${route.review}`}
                alerts={alerts}
                onOpen={openAlert}
                onInvestigate={runInvestigation}
                investigatingId={investigatingId}
                initialPriority={route.priority}
                initialReview={route.review}
                searchRef={searchRef}
              />
            )}
            {lastRefreshed && (
              <p className="table-footer-note">{alertsStale ? "Stale · last successful alert refresh" : "Last successful alert refresh"} {lastRefreshed.toLocaleTimeString()}</p>
            )}
          </div>
        );
        break;
      case "incidents":
        pageContent = <Incidents key={window.location.hash} />;
        break;
      case "investigations":
        pageContent = <InvestigationsPage alerts={alerts} onOpen={openAlert} />;
        break;
      case "threat-intelligence":
        pageContent = <ThreatIntelligencePage />;
        break;
      case "knowledge-base":
        pageContent = <KnowledgeBasePage index={knowledge} />;
        break;
      case "reports":
        pageContent = <ReportsPage alerts={alerts} onOpen={openAlert} onDownload={downloadReport} />;
        break;
      case "agent-activity":
        pageContent = (
          <>
            {activityError && <div className="inline-error" role="alert">{activityError}</div>}
            <AgentActivityPage investigations={activityInvestigations} loading={activityLoading} />
          </>
        );
        break;
      case "integrations":
        pageContent = (
          <IntegrationsPage ctiStatus={ctiStatus}
            knowledge={knowledge}
            slmStatus={slmStatus}
            aiStatus={aiStatus}
            dataHealthy={dataHealthy}
            graphVerified={graphVerified}
          />
        );
        break;
      case "settings":
        pageContent = (
          <SettingsPage
            role={role}
            theme={theme}
            onThemeChange={setTheme}
            slmStatus={slmStatus}
            aiStatus={aiStatus}
          />
        );
        break;
      default:
        pageContent = <UnknownPage />;
    }
  }

  return (
    <div className="app-shell" data-theme={theme}>
      <Sidebar
        page={route.page}
        collapsed={sidebarCollapsed}
        mobileOpen={mobileNavOpen}
        onToggle={() => setSidebarCollapsed((value) => !value)}
        onNavigate={(page) => navigate(page)}
        onCloseMobile={() => setMobileNavOpen(false)}
        alertCount={stats?.total_alerts ?? alerts.length}
        dataHealthy={dataHealthy}
      />
      <div className={`main-column${sidebarCollapsed ? " main-column-collapsed" : ""}`}>
        <Topbar
          selectedRun={route.alertId ? workspaceResult : undefined}
          page={route.page}
          onOpenMobileNav={() => setMobileNavOpen(true)}
          onToggleTheme={() => setTheme((value) => value === "dark" ? "light" : "dark")}
          theme={theme}
          onRefresh={() => void refresh()}
          refreshing={refreshing}
          onNewAlert={() => {
            setAlertSubmitError("");
            setAlertDialogOpen(true);
          }}
          aiStatus={aiStatus}
          slmStatus={slmStatus}
        />
        <main className="main-content" id="main-content">
          {apiError && (
            <div className="error-banner" role="alert">
              <span>{apiError}</span>
              <div className="error-actions">
                <button type="button" className="button button-outline button-small" onClick={() => void refresh()}>Retry</button>
                <button type="button" className="icon-button" aria-label="Dismiss error" onClick={() => setApiError("")}>×</button>
              </div>
            </div>
          )}
          {investigationError && (
            <div className="inline-error global-investigation-error" role="alert">
              <span>{investigationError}</span>
              <button type="button" className="icon-button" aria-label="Dismiss investigation error" onClick={() => setInvestigationError("")}>×</button>
            </div>
          )}
          {pageContent}
        </main>
      </div>
      <NewAlertDialog
        open={alertDialogOpen}
        onClose={() => setAlertDialogOpen(false)}
        onSubmit={submitAlert}
        submitting={creatingAlert}
        submissionError={alertSubmitError}
      />
    </div>
  );
}
