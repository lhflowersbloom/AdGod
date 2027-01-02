import { useEffect, useState } from "react";
import {
  Plus,
  RefreshCw,
  Search,
  Trash2,
  AppWindow,
  ShieldCheck,
  ShieldBan,
  ShieldAlert,
  Lock,
  WifiOff,
  ChevronLeft,
  ChevronRight,
  Radar,
} from "lucide-react";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import type { Dict } from "../i18n/zh-CN";
import type {
  BypassingAppInfo,
  CoexistenceGuide,
  ManagedApp,
  PageId,
} from "../types/ipc";
import { FluentToggle } from "../components/FluentToggle";

interface AppManagementPageProps {
  dict: Dict;
  apps: ManagedApp[];
  isElevated: boolean;
  protectionEnabled: boolean;
  onRefresh: () => void;
  onUpdateApp: (
    exeName: string,
    exePath: string,
    filterTraffic: boolean,
    filterHttps: boolean,
    blockOutbound: boolean
  ) => void;
  onRemoveApp: (exeName: string) => void;
  onRestartAsAdmin: () => Promise<void>;
  onScanBypassingApps: () => Promise<BypassingAppInfo[]>;
  coexistence: CoexistenceGuide | null;
  onLoadCoexistence: () => Promise<CoexistenceGuide | null>;
  onReclaimProxy: () => Promise<void>;
  onNavigate: (page: PageId) => void;
}

export function AppManagementPage({
  dict,
  apps,
  isElevated,
  protectionEnabled,
  onRefresh,
  onUpdateApp,
  onRemoveApp,
  onRestartAsAdmin,
  onScanBypassingApps,
  coexistence,
  onLoadCoexistence,
  onReclaimProxy,
  onNavigate,
}: AppManagementPageProps) {
  const [query, setQuery] = useState("");
  const [selectedExe, setSelectedExe] = useState<string | null>(null);
  const [restartingAdmin, setRestartingAdmin] = useState(false);
  const [scanningBypass, setScanningBypass] = useState(false);
  const [bypassResults, setBypassResults] = useState<BypassingAppInfo[] | null>(null);
  const [loadingGuide, setLoadingGuide] = useState(false);

  const modeLabel = (app: ManagedApp) => {
    switch (app.filteringMode) {
      case "wfp_blocked":
        return { text: dict.apps.modeWfpBlocked, color: "var(--danger)" };
      case "paused":
        return { text: dict.apps.modePaused, color: "var(--warning)" };
      case "https_mitm":
        return { text: dict.apps.modeHttpsMitm, color: "var(--accent)" };
      case "https_passthrough":
        return { text: dict.apps.modeHttpsPassthrough, color: "var(--text-secondary)" };
      default:
        return app.blockOutbound
          ? { text: dict.apps.outboundBlocked, color: "var(--danger)" }
          : app.filterTraffic
          ? { text: dict.apps.routed, color: "var(--text-secondary)" }
          : { text: dict.apps.bypassed, color: "var(--warning)" };
    }
  };

  const handleScanBypass = async () => {
    setScanningBypass(true);
    try {
      const list = await onScanBypassingApps();
      setBypassResults(list);
      await onLoadCoexistence();
    } finally {
      setScanningBypass(false);
    }
  };

  const handleRefreshGuide = async () => {
    setLoadingGuide(true);
    try {
      await onLoadCoexistence();
    } finally {
      setLoadingGuide(false);
    }
  };

  useEffect(() => {
    onRefresh();
    void onLoadCoexistence();
  }, [onRefresh, onLoadCoexistence]);

  const handleAddApp = async () => {
    try {
      const selected = await openDialog({
        multiple: false,
        filters: [{ name: "Executable", extensions: ["exe"] }],
      });
      if (typeof selected === "string" && selected) {
        const parts = selected.split(/[/\\]/);
        const exeName = parts[parts.length - 1];
        onUpdateApp(exeName, selected, true, true, false);
      }
    } catch {
      // user canceled
    }
  };

  const selectedApp = selectedExe
    ? apps.find((a) => a.exeName.toLowerCase() === selectedExe.toLowerCase()) ?? null
    : null;

  // AdGuard v8.0 App Detail Subview (matches official stats_app.png)
  if (selectedApp) {
    const letter = (selectedApp.displayName || selectedApp.exeName || "?").charAt(0).toUpperCase();
    return (
      <div style={{ maxWidth: 820 }}>
        <button
          type="button"
          className="subpage-back"
          onClick={() => setSelectedExe(null)}
        >
          <ChevronLeft size={15} />
          <span>{dict.apps.back}</span>
        </button>

        <div className="page-header" style={{ alignItems: "center" }}>
          <div className="inline-row" style={{ gap: 14 }}>
            <div
              style={{
                width: 44,
                height: 44,
                borderRadius: 12,
                background: "var(--accent-soft)",
                color: "var(--accent)",
                fontWeight: 700,
                fontSize: 18,
                display: "grid",
                placeItems: "center",
              }}
            >
              {letter}
            </div>
            <div>
              <h1 className="page-title" style={{ fontSize: 22 }}>
                {selectedApp.displayName}
              </h1>
              <p className="page-subtitle mono selectable" style={{ fontSize: 12 }}>
                {selectedApp.exePath || selectedApp.exeName}
              </p>
              <span
                style={{
                  display: "inline-block",
                  marginTop: 4,
                  fontSize: 11.5,
                  fontWeight: 600,
                  color: modeLabel(selectedApp).color,
                }}
              >
                {modeLabel(selectedApp).text}
              </span>
            </div>
          </div>
          <button
            type="button"
            className="btn btn-danger btn-sm"
            onClick={() => {
              onRemoveApp(selectedApp.exeName);
              setSelectedExe(null);
            }}
          >
            <Trash2 size={14} />
            {dict.apps.remove}
          </button>
        </div>

        <div className="stack-sm">
          <div className="ag-row" style={{ cursor: "default" }}>
            <span className="ag-row-icon">
              <ShieldBan size={20} />
            </span>
            <span className="ag-row-body">
              <span className="ag-row-title">{dict.apps.filterTraffic}</span>
              <span className="ag-row-desc" style={{ display: "block" }}>
                {dict.apps.filterTrafficDesc}
              </span>
            </span>
            <FluentToggle
              checked={selectedApp.filterTraffic}
              onChange={(v) =>
                onUpdateApp(
                  selectedApp.exeName,
                  selectedApp.exePath,
                  v,
                  selectedApp.filterHttps,
                  Boolean(selectedApp.blockOutbound)
                )
              }
              ariaLabel={dict.apps.filterTraffic}
            />
          </div>

          <div className="ag-row" style={{ cursor: "default" }}>
            <span className="ag-row-icon">
              <Lock size={20} />
            </span>
            <span className="ag-row-body">
              <span className="ag-row-title">{dict.apps.filterHttps}</span>
              <span className="ag-row-desc" style={{ display: "block" }}>
                {dict.apps.filterHttpsDesc}
              </span>
            </span>
            <FluentToggle
              checked={selectedApp.filterHttps}
              disabled={!selectedApp.filterTraffic}
              onChange={(v) =>
                onUpdateApp(
                  selectedApp.exeName,
                  selectedApp.exePath,
                  selectedApp.filterTraffic,
                  v,
                  Boolean(selectedApp.blockOutbound)
                )
              }
              ariaLabel={dict.apps.filterHttps}
            />
          </div>

          <div className="ag-row" style={{ cursor: "default" }}>
            <span
              className="ag-row-icon"
              style={{
                color: selectedApp.blockOutbound ? "var(--danger)" : undefined,
              }}
            >
              <WifiOff size={20} />
            </span>
            <span className="ag-row-body">
              <span className="ag-row-title">{dict.apps.blockOutbound}</span>
              <span className="ag-row-desc" style={{ display: "block" }}>
                {dict.apps.blockOutboundDesc}
              </span>
              {!selectedApp.exePath && (
                <span
                  className="ag-row-desc"
                  style={{ display: "block", color: "var(--warning)", marginTop: 4 }}
                >
                  {dict.apps.blockOutboundNoPath}
                </span>
              )}
              {selectedApp.exePath && !isElevated && (
                <span
                  className="inline-row"
                  style={{ gap: 8, marginTop: 6, flexWrap: "wrap" }}
                >
                  <span className="ag-row-desc" style={{ color: "var(--warning)" }}>
                    {dict.apps.blockOutboundNeedAdmin}
                  </span>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={restartingAdmin}
                    onClick={async () => {
                      setRestartingAdmin(true);
                      try {
                        await onRestartAsAdmin();
                      } finally {
                        setRestartingAdmin(false);
                      }
                    }}
                  >
                    <ShieldAlert size={13} />
                    {restartingAdmin
                      ? dict.settings.restartingAsAdmin
                      : dict.settings.restartAsAdmin}
                  </button>
                </span>
              )}
              {selectedApp.blockOutbound && !protectionEnabled && (
                <span
                  className="ag-row-desc"
                  style={{ display: "block", color: "var(--warning)", marginTop: 4 }}
                >
                  {dict.apps.blockOutboundPausedHint}
                </span>
              )}
            </span>
            <FluentToggle
              checked={Boolean(selectedApp.blockOutbound)}
              disabled={
                !selectedApp.blockOutbound && (!isElevated || !selectedApp.exePath)
              }
              onChange={(v) =>
                onUpdateApp(
                  selectedApp.exeName,
                  selectedApp.exePath,
                  selectedApp.filterTraffic,
                  selectedApp.filterHttps,
                  v
                )
              }
              ariaLabel={dict.apps.blockOutbound}
            />
          </div>

          <div className="card" style={{ marginTop: 6 }}>
            <div className="inline-row" style={{ gap: 28 }}>
              <div>
                <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{dict.apps.requests}</div>
                <div className="mono" style={{ fontSize: 22, fontWeight: 700 }}>
                  {selectedApp.requestsCount.toLocaleString()}
                </div>
              </div>
              <div>
                <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{dict.apps.blocked}</div>
                <div className="mono" style={{ fontSize: 22, fontWeight: 700, color: "var(--danger)" }}>
                  {selectedApp.blockedCount.toLocaleString()}
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    );
  }

  const filtered = apps.filter((a) => {
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return (
      a.exeName.toLowerCase().includes(q) ||
      a.displayName.toLowerCase().includes(q) ||
      a.exePath.toLowerCase().includes(q)
    );
  });

  return (
    <div style={{ maxWidth: 860 }}>
      <div className="page-header">
        <div>
          <h1 className="page-title">{dict.apps.title}</h1>
          <p className="page-subtitle">{dict.apps.subtitle}</p>
        </div>
        <div className="inline-row">
          <button
            type="button"
            className="btn btn-sm"
            disabled={scanningBypass}
            onClick={() => void handleScanBypass()}
          >
            <Radar size={14} className={scanningBypass ? "spin" : undefined} />
            {scanningBypass ? dict.apps.scanningBypass : dict.apps.scanBypass}
          </button>
          <button type="button" className="btn btn-sm" onClick={onRefresh}>
            <RefreshCw size={14} />
          </button>
          <button type="button" className="btn btn-primary btn-sm" onClick={handleAddApp}>
            <Plus size={14} />
            {dict.apps.addApp}
          </button>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 14 }}>
        <div className="inline-row" style={{ marginBottom: 8, alignItems: "flex-start" }}>
          <div style={{ flex: 1 }}>
            <div className="row-title" style={{ fontSize: 13.5 }}>
              {dict.coexistence.title}
            </div>
            <div className="row-desc">{dict.coexistence.desc}</div>
          </div>
          <button
            type="button"
            className="btn btn-sm"
            disabled={loadingGuide}
            onClick={() => void handleRefreshGuide()}
          >
            <RefreshCw size={13} className={loadingGuide ? "spin" : undefined} />
            {loadingGuide ? dict.coexistence.refreshing : dict.coexistence.refresh}
          </button>
        </div>
        {coexistence && (
          <>
            <div
              className="inline-row"
              style={{ gap: 8, flexWrap: "wrap", marginBottom: 10, fontSize: 12 }}
            >
              <span className="badge">
                {dict.coexistence.detectedProxy}:{" "}
                {coexistence.detectedLocalProxy || dict.coexistence.none}
              </span>
              <span className="badge">
                {dict.coexistence.activeChain}:{" "}
                {coexistence.activeChainLabel || dict.coexistence.direct}
              </span>
              <span className="badge">
                {dict.coexistence.wfp}:{" "}
                {coexistence.wfpActive
                  ? dict.coexistence.wfpActive
                  : dict.coexistence.wfpInactive}
              </span>
            </div>
            <div className="stack-sm">
              {coexistence.steps.map((step) => {
                const color =
                  step.status === "ok"
                    ? "var(--accent)"
                    : step.status === "action"
                      ? "var(--warning)"
                      : "var(--text-muted)";
                const statusLabel =
                  step.status === "ok"
                    ? dict.coexistence.stepOk
                    : step.status === "action"
                      ? dict.coexistence.stepAction
                      : step.status === "warn"
                        ? dict.coexistence.stepWarn
                        : dict.coexistence.stepInfo;
                const actionLabel =
                  step.action === "reclaimProxy"
                    ? dict.coexistence.actionReclaim
                    : step.action === "openNetwork"
                      ? dict.coexistence.actionOpenNetwork
                      : step.action === "scanApps"
                        ? dict.coexistence.actionScan
                        : null;
                return (
                  <div
                    key={step.id}
                    style={{
                      padding: "8px 10px",
                      borderRadius: "var(--radius-md)",
                      background: "var(--bg-hover)",
                      fontSize: 12,
                    }}
                  >
                    <div className="inline-row" style={{ gap: 8, flexWrap: "wrap" }}>
                      <span style={{ fontWeight: 600 }}>{step.title}</span>
                      <span className="badge" style={{ color, borderColor: color }}>
                        {statusLabel}
                      </span>
                      {actionLabel && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          style={{ marginLeft: "auto" }}
                          onClick={() => {
                            if (step.action === "reclaimProxy") {
                              void onReclaimProxy().then(() => onLoadCoexistence());
                            } else if (step.action === "scanApps") {
                              void handleScanBypass();
                            } else if (step.action === "openNetwork") {
                              onNavigate("settings");
                            }
                          }}
                        >
                          {actionLabel}
                        </button>
                      )}
                    </div>
                    <div className="row-desc" style={{ marginTop: 4 }}>
                      {step.detail}
                    </div>
                  </div>
                );
              })}
            </div>
            {coexistence.bypassApps.length > 0 && (
              <div style={{ marginTop: 10 }}>
                <div className="row-title" style={{ fontSize: 12.5, marginBottom: 6 }}>
                  {dict.coexistence.bypassTitle}
                </div>
                <div className="stack-sm">
                  {coexistence.bypassApps.map((item) => (
                    <div
                      key={item.exePath || item.exeName}
                      className="inline-row"
                      style={{
                        gap: 8,
                        padding: "6px 10px",
                        borderRadius: "var(--radius-md)",
                        background: "var(--bg-hover)",
                        flexWrap: "wrap",
                      }}
                    >
                      <span className="row-title" style={{ fontSize: 12.5 }}>
                        {item.exeName}
                      </span>
                      {item.usesFakeIpTun && (
                        <span className="badge badge-modified">TUN / Fake-IP</span>
                      )}
                      <span className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                        {dict.coexistence.bypassCount.replace("{n}", String(item.connectionCount))}
                      </span>
                      <button
                        type="button"
                        className="btn btn-sm"
                        style={{ marginLeft: "auto" }}
                        onClick={() => {
                          onUpdateApp(item.exeName, item.exePath, true, false, false);
                          setSelectedExe(item.exeName);
                        }}
                      >
                        {dict.apps.addToManage}
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}
            <div className="row-desc" style={{ marginTop: 8, fontSize: 11.5 }}>
              {dict.coexistence.generatedAt.replace(
                "{time}",
                new Date(coexistence.generatedAt).toLocaleString()
              )}
            </div>
          </>
        )}
      </div>

      {bypassResults !== null && (
        <div className="card" style={{ marginBottom: 14 }}>
          <div className="inline-row" style={{ marginBottom: 8 }}>
            <div style={{ flex: 1 }}>
              <div className="row-title" style={{ fontSize: 13.5 }}>
                {dict.apps.bypassPanelTitle.replace("{n}", String(bypassResults.length))}
              </div>
              <div className="row-desc" style={{ fontSize: 12 }}>
                {dict.apps.bypassPanelDesc}
              </div>
            </div>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setBypassResults(null)}
            >
              ×
            </button>
          </div>
          {bypassResults.length === 0 ? (
            <div className="row-desc" style={{ fontSize: 12.5 }}>
              {dict.apps.bypassPanelEmpty}
            </div>
          ) : (
            <div className="stack-sm">
              {bypassResults.map((item) => (
                <div
                  key={`${item.exePath || item.exeName}`}
                  className="inline-row"
                  style={{
                    gap: 10,
                    padding: "8px 10px",
                    borderRadius: "var(--radius-md)",
                    background: "var(--bg-hover)",
                    flexWrap: "wrap",
                  }}
                >
                  <div style={{ flex: 1, minWidth: 200 }}>
                    <div className="inline-row" style={{ gap: 6, flexWrap: "wrap" }}>
                      <span className="row-title" style={{ fontSize: 13 }}>
                        {item.exeName}
                      </span>
                      {item.usesFakeIpTun && (
                        <span className="badge badge-modified">TUN / Fake-IP</span>
                      )}
                      <span className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                        {dict.apps.bypassConns.replace("{n}", String(item.activeConnections))}
                      </span>
                    </div>
                    <div
                      className="mono row-desc"
                      style={{ fontSize: 11, wordBreak: "break-all" }}
                    >
                      {item.sampleRemotes.join(", ")}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      onUpdateApp(item.exeName, item.exePath, true, false, false);
                      setSelectedExe(item.exeName);
                    }}
                  >
                    {dict.apps.addToManage}
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      <div style={{ position: "relative", maxWidth: 380, marginBottom: 14 }}>
        <Search
          size={14}
          style={{
            position: "absolute",
            left: 11,
            top: "50%",
            transform: "translateY(-50%)",
            color: "var(--text-muted)",
          }}
        />
        <input
          type="text"
          className="input"
          style={{ width: "100%", paddingLeft: 32 }}
          placeholder={dict.apps.search}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </div>

      {filtered.length === 0 ? (
        <div className="card empty-state">
          <AppWindow size={32} style={{ opacity: 0.4 }} />
          <p>{dict.apps.empty}</p>
        </div>
      ) : (
        <div className="stack-sm">
          {filtered.map((app) => {
            const letter = (app.displayName || app.exeName || "?").charAt(0).toUpperCase();
            return (
              <button
                key={app.exeName}
                type="button"
                className="ag-row"
                onClick={() => setSelectedExe(app.exeName)}
              >
                <div
                  style={{
                    width: 36,
                    height: 36,
                    borderRadius: 10,
                    background: app.blockOutbound
                      ? "var(--danger-soft)"
                      : app.filterTraffic
                      ? "var(--accent-soft)"
                      : "var(--warning-soft)",
                    color: app.blockOutbound
                      ? "var(--danger)"
                      : app.filterTraffic
                      ? "var(--accent)"
                      : "var(--warning)",
                    fontWeight: 700,
                    fontSize: 15,
                    display: "grid",
                    placeItems: "center",
                    flexShrink: 0,
                  }}
                >
                  {letter}
                </div>
                <div className="ag-row-body">
                  <div className="ag-row-title">
                    {app.displayName}
                    <span
                      className="mono"
                      style={{ fontSize: 11.5, color: "var(--text-muted)", fontWeight: 400 }}
                    >
                      {app.exeName}
                    </span>
                  </div>
                  <div
                    className="ag-row-desc"
                    style={{ color: modeLabel(app).color }}
                  >
                    {modeLabel(app).text} · {app.requestsCount} {dict.apps.requests} ·{" "}
                    {app.blockedCount} {dict.apps.blocked}
                  </div>
                </div>
                <div className="inline-row" style={{ gap: 8 }}>
                  {app.blockOutbound && (
                    <WifiOff size={16} style={{ color: "var(--danger)" }} />
                  )}
                  <ShieldCheck
                    size={16}
                    style={{ color: app.filterTraffic ? "var(--accent)" : "var(--text-muted)", opacity: app.filterTraffic ? 1 : 0.35 }}
                  />
                  <Lock
                    size={15}
                    style={{
                      color: app.filterTraffic && app.filterHttps ? "var(--accent)" : "var(--text-muted)",
                      opacity: app.filterTraffic && app.filterHttps ? 1 : 0.35,
                    }}
                  />
                </div>
                <ChevronRight size={17} className="ag-row-chevron" />
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
