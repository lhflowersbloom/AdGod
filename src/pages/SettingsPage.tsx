import { useEffect, useState } from "react";
import {
  CheckCircle2,
  AlertTriangle,
  Download,
  Upload,
  RefreshCw,
  Trash2,
  ShieldCheck,
  RotateCcw,
  Plus,
  Waypoints,
  Activity,
  ShieldAlert,
  KeyRound,
} from "lucide-react";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";
import { openUrl } from "@tauri-apps/plugin-opener";
import { enable as enableAutostart, disable as disableAutostart } from "@tauri-apps/plugin-autostart";
import type { Dict } from "../i18n/zh-CN";
import type {
  AppSettings,
  AppUpdateInfo,
  DashboardSnapshot,
  NetworkSettings,
  OutboundProxySettings,
  ProxyAuthStatus,
  SelfCheckReport,
  ThemeMode,
} from "../types/ipc";
import { FluentToggle } from "../components/FluentToggle";

interface SettingsPageProps {
  dict: Dict;
  snapshot: DashboardSnapshot;
  osDark: boolean;
  onSaveSettings: (next: AppSettings) => Promise<void>;
  onUpdateNetwork: (next: NetworkSettings) => Promise<void>;
  onUpdateOutbound: (next: OutboundProxySettings) => Promise<void>;
  onDetectProxy: () => Promise<string | null>;
  onTestUpstream: (uri: string) => Promise<number | null>;
  onThemeChange: (mode: ThemeMode) => void;
  onInstallCa: () => Promise<void>;
  onUninstallCa: () => Promise<void>;
  onRegenerateCa: () => Promise<void>;
  onExportCa: (path: string) => Promise<void>;
  onSetFirefoxRoots: (enabled: boolean) => Promise<void>;
  onClearPinned: () => Promise<void>;
  onExportConfig: (path: string) => Promise<void>;
  onImportConfig: (path: string) => Promise<void>;
  onExportDiagnostics: (path: string) => Promise<void>;
  onEmergencyResetProxy: () => Promise<void>;
  onRestartAsAdmin: () => Promise<void>;
  onReclaimProxy: () => Promise<void>;
  appUpdate: AppUpdateInfo | null;
  onCheckUpdate: (force: boolean) => Promise<AppUpdateInfo | null>;
  selfCheck: SelfCheckReport | null;
  onRunSelfCheck: () => Promise<SelfCheckReport | null>;
  proxyAuth: ProxyAuthStatus | null;
  onSaveProxyCredentials: (username: string, password: string) => Promise<ProxyAuthStatus | null>;
  onClearProxyCredentials: () => Promise<ProxyAuthStatus | null>;
}

type SettingsTab = "general" | "network" | "support";

export function SettingsPage({
  dict,
  snapshot,
  osDark,
  onSaveSettings,
  onUpdateNetwork,
  onUpdateOutbound,
  onDetectProxy,
  onTestUpstream,
  onThemeChange,
  onInstallCa,
  onUninstallCa,
  onRegenerateCa,
  onExportCa,
  onSetFirefoxRoots,
  onClearPinned,
  onExportConfig,
  onImportConfig,
  onExportDiagnostics,
  onEmergencyResetProxy,
  onRestartAsAdmin,
  onReclaimProxy,
  appUpdate,
  onCheckUpdate,
  selfCheck,
  onRunSelfCheck,
  proxyAuth,
  onSaveProxyCredentials,
  onClearProxyCredentials,
}: SettingsPageProps) {
  const [tab, setTab] = useState<SettingsTab>("general");
  const { settings, certStatus, chainedUpstream } = snapshot;
  const ob = settings.outboundProxy;
  const [portInput, setPortInput] = useState(String(settings.network.proxyPort));
  const [manualProxyInput, setManualProxyInput] = useState(ob.manualProxy ?? "");
  const [detecting, setDetecting] = useState(false);
  const [testingUpstream, setTestingUpstream] = useState(false);
  const [restartingAdmin, setRestartingAdmin] = useState(false);
  const [importingConfig, setImportingConfig] = useState(false);
  const [newExcl, setNewExcl] = useState("");
  const [proxyUser, setProxyUser] = useState("");
  const [proxyPass, setProxyPass] = useState("");
  const [savingProxyAuth, setSavingProxyAuth] = useState(false);
  const [clearingProxyAuth, setClearingProxyAuth] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);

  useEffect(() => {
    if (proxyAuth?.username) setProxyUser(proxyAuth.username);
  }, [proxyAuth?.username]);

  useEffect(() => {
    if (tab === "support" && !selfCheck) {
      void onRunSelfCheck();
    }
  }, [tab, selfCheck, onRunSelfCheck]);

  const selfCheckActionLabel = (action: string | null) => {
    switch (action) {
      case "restartAdmin":
        return dict.selfCheck.actionRestartAdmin;
      case "installCa":
        return dict.selfCheck.actionInstallCa;
      case "reclaimProxy":
        return dict.selfCheck.actionReclaimProxy;
      case "openNetwork":
        return dict.selfCheck.actionOpenNetwork;
      case "scanApps":
        return dict.selfCheck.actionScanApps;
      default:
        return null;
    }
  };

  const handleSelfCheckAction = (action: string | null) => {
    switch (action) {
      case "restartAdmin":
        void onRestartAsAdmin();
        break;
      case "installCa":
        void onInstallCa();
        break;
      case "reclaimProxy":
        void onReclaimProxy();
        break;
      case "openNetwork":
        setTab("network");
        break;
      default:
        break;
    }
  };

  const patchGeneral = (partial: Partial<AppSettings["general"]>) => {
    onSaveSettings({
      ...settings,
      general: { ...settings.general, ...partial },
    });
  };

  const handleAutostart = async (next: boolean) => {
    try {
      if (next) await enableAutostart();
      else await disableAutostart();
    } catch {
      // ignore in dev
    }
    patchGeneral({ autostart: next });
  };

  const handleExportCa = async () => {
    try {
      const target = await saveDialog({
        defaultPath: "adgod-ca.crt",
        filters: [{ name: "Certificate", extensions: ["crt", "pem"] }],
      });
      if (target) await onExportCa(target);
    } catch {
      // canceled
    }
  };

  const handleExportConfig = async () => {
    try {
      const target = await saveDialog({
        defaultPath: `adgod-backup-${Date.now()}.json`,
        filters: [{ name: "AdGod Backup", extensions: ["json"] }],
      });
      if (target) await onExportConfig(target);
    } catch {
      // canceled
    }
  };

  const handleImportConfig = async () => {
    try {
      const selected = await openDialog({
        multiple: false,
        filters: [{ name: "AdGod Backup", extensions: ["json"] }],
      });
      if (typeof selected === "string" && selected) {
        setImportingConfig(true);
        try {
          await onImportConfig(selected);
        } finally {
          setImportingConfig(false);
        }
      }
    } catch {
      // canceled
    }
  };

  const handleExportDiag = async () => {
    try {
      const target = await saveDialog({
        defaultPath: `adgod-diagnostics-${Date.now()}.json`,
        filters: [{ name: "JSON", extensions: ["json"] }],
      });
      if (target) await onExportDiagnostics(target);
    } catch {
      // canceled
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">{dict.settings.title}</h1>
          <p className="page-subtitle">{dict.settings.subtitle}</p>
        </div>
      </div>

      <div className="tablist" role="tablist">
        {(["general", "network", "support"] as SettingsTab[]).map((t) => (
          <button
            key={t}
            type="button"
            role="tab"
            aria-selected={tab === t}
            className="tab-btn"
            onClick={() => setTab(t)}
          >
            {dict.settings.tabs[t]}
          </button>
        ))}
      </div>

      {tab === "general" && (
        <div role="tabpanel" className="stack-sm">
          <div className="card-row">
            <div>
              <div className="row-title">{dict.settings.theme}</div>
              <div className="row-desc">
                {dict.settings.themeSystem} ({osDark ? dict.settings.themeDark : dict.settings.themeLight})
              </div>
            </div>
            <div className="segmented">
              {(
                [
                  ["system", dict.settings.themeSystem],
                  ["light", dict.settings.themeLight],
                  ["dark", dict.settings.themeDark],
                ] as Array<[ThemeMode, string]>
              ).map(([mode, label]) => (
                <button
                  key={mode}
                  type="button"
                  className={settings.general.theme === mode ? "active" : ""}
                  onClick={() => {
                    onThemeChange(mode);
                    patchGeneral({ theme: mode });
                  }}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="card-row">
            <div className="row-title">{dict.settings.language}</div>
            <div className="segmented">
              <button
                type="button"
                className={settings.general.language === "zh-CN" ? "active" : ""}
                onClick={() => patchGeneral({ language: "zh-CN" })}
              >
                简体中文
              </button>
              <button
                type="button"
                className={settings.general.language === "en-US" ? "active" : ""}
                onClick={() => patchGeneral({ language: "en-US" })}
              >
                English
              </button>
            </div>
          </div>

          <div className="card-row">
            <div className="row-title">{dict.settings.autostart}</div>
            <FluentToggle
              checked={settings.general.autostart}
              onChange={handleAutostart}
              ariaLabel={dict.settings.autostart}
            />
          </div>

          <div className="card-row">
            <div className="row-title">{dict.settings.closeToTray}</div>
            <FluentToggle
              checked={settings.general.closeToTray}
              onChange={(v) => patchGeneral({ closeToTray: v })}
              ariaLabel={dict.settings.closeToTray}
            />
          </div>

          <div className="card-row">
            <div className="row-title">{dict.settings.startMinimized}</div>
            <FluentToggle
              checked={settings.general.startMinimized}
              onChange={(v) => patchGeneral({ startMinimized: v })}
              ariaLabel={dict.settings.startMinimized}
            />
          </div>

          <div className="card-row">
            <div>
              <div className="row-title">{dict.settings.autoUpdateFilters}</div>
              <div className="row-desc">{dict.settings.autoUpdateFiltersDesc}</div>
            </div>
            <div className="segmented">
              {[0, 6, 12, 24, 48].map((hours) => (
                <button
                  key={hours}
                  type="button"
                  className={settings.general.autoUpdateFiltersHours === hours ? "active" : ""}
                  onClick={() => patchGeneral({ autoUpdateFiltersHours: hours })}
                >
                  {hours === 0
                    ? dict.settings.autoUpdateOff
                    : dict.settings.autoUpdateHours.replace("{n}", String(hours))}
                </button>
              ))}
            </div>
          </div>

          <div className="card-row">
            <div>
              <div className="row-title">{dict.settings.lowMemoryMode}</div>
              <div className="row-desc">{dict.settings.lowMemoryModeDesc}</div>
            </div>
            <FluentToggle
              checked={Boolean(settings.adBlocker.lowMemoryMode)}
              onChange={(v) =>
                onSaveSettings({
                  ...settings,
                  adBlocker: { ...settings.adBlocker, lowMemoryMode: v },
                })
              }
              ariaLabel={dict.settings.lowMemoryMode}
            />
          </div>
        </div>
      )}

      {tab === "network" && (
        <div role="tabpanel" className="stack-sm">
          <div className="card">
            <div className="inline-row" style={{ marginBottom: 10 }}>
              <span
                className="metric-icon-box"
                style={{
                  width: 38,
                  height: 38,
                  borderRadius: 10,
                  background: certStatus.installed ? "var(--accent-soft)" : "var(--warning-soft)",
                  color: certStatus.installed ? "var(--accent)" : "var(--warning)",
                }}
              >
                {certStatus.installed ? <CheckCircle2 size={20} /> : <AlertTriangle size={20} />}
              </span>
              <div>
                <div className="row-title">{dict.settings.caTitle}</div>
                <div className="row-desc">
                  {certStatus.installed ? dict.settings.caInstalled : dict.settings.caNotInstalled}
                </div>
              </div>
              <div className="spacer" />
              {!certStatus.installed ? (
                <button type="button" className="btn btn-primary btn-sm" onClick={onInstallCa}>
                  <ShieldCheck size={14} />
                  {dict.settings.caInstall}
                </button>
              ) : (
                <button type="button" className="btn btn-danger btn-sm" onClick={onUninstallCa}>
                  <Trash2 size={14} />
                  {dict.settings.caUninstall}
                </button>
              )}
            </div>

            <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)", marginBottom: 10 }}>
              FP: {certStatus.fingerprint}
            </div>

            <div className="inline-row" style={{ gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
              <button type="button" className="btn btn-sm" onClick={handleExportCa}>
                <Download size={14} />
                {dict.settings.caExport}
              </button>
              <button type="button" className="btn btn-sm" onClick={onRegenerateCa}>
                <RefreshCw size={14} />
                {dict.settings.caRegen}
              </button>
            </div>
            <div
              className="inline-row"
              style={{
                paddingTop: 10,
                borderTop: "1px solid var(--border)",
                gap: 12,
              }}
            >
              <div style={{ flex: 1 }}>
                <div className="row-title" style={{ fontSize: 13 }}>
                  {dict.settings.firefoxTrust}
                </div>
                <div className="row-desc">{dict.settings.firefoxTrustDesc}</div>
              </div>
              <FluentToggle
                checked={certStatus.firefoxRootsEnabled}
                onChange={onSetFirefoxRoots}
                ariaLabel={dict.settings.firefoxTrust}
              />
            </div>
          </div>

          <div className="card-row">
            <div>
              <div className="row-title">{dict.settings.httpsFiltering}</div>
              <div className="row-desc">{dict.settings.httpsFilteringDesc}</div>
            </div>
            <FluentToggle
              checked={settings.network.httpsFiltering}
              onChange={(v) => onUpdateNetwork({ ...settings.network, httpsFiltering: v })}
              ariaLabel={dict.settings.httpsFiltering}
            />
          </div>

          <div className="card-row">
            <div>
              <div className="row-title">{dict.settings.webAssistant}</div>
              <div className="row-desc">{dict.settings.webAssistantDesc}</div>
            </div>
            <FluentToggle
              checked={settings.network.webAssistantEnabled ?? true}
              onChange={(v) => onUpdateNetwork({ ...settings.network, webAssistantEnabled: v })}
              ariaLabel={dict.settings.webAssistant}
            />
          </div>

          <div className="card-row">
            <div>
              <div className="row-title">{dict.settings.httpsBrowsersOnly}</div>
              <div className="row-desc">{dict.settings.httpsBrowsersOnlyDesc}</div>
            </div>
            <FluentToggle
              checked={settings.network.httpsBrowsersOnly}
              onChange={(v) => onUpdateNetwork({ ...settings.network, httpsBrowsersOnly: v })}
              ariaLabel={dict.settings.httpsBrowsersOnly}
            />
          </div>

          <div className="card-row">
            <div>
              <div className="row-title">{dict.settings.builtinExclusions}</div>
              <div className="row-desc">{dict.settings.builtinExclusionsDesc}</div>
            </div>
            <FluentToggle
              checked={settings.network.useBuiltinHttpsExclusions}
              onChange={(v) =>
                onUpdateNetwork({ ...settings.network, useBuiltinHttpsExclusions: v })
              }
              ariaLabel={dict.settings.builtinExclusions}
            />
          </div>

          {/* Anti-Conflict Upstream Proxy Auto-Chaining Card */}
          <div className="card">
            <div className="inline-row" style={{ marginBottom: 10 }}>
              <span
                className="metric-icon-box"
                style={{
                  width: 36,
                  height: 36,
                  borderRadius: 10,
                  background: chainedUpstream ? "var(--accent-soft)" : "var(--bg-hover)",
                  color: chainedUpstream ? "var(--accent)" : "var(--text-muted)",
                }}
              >
                <Waypoints size={18} />
              </span>
              <div style={{ flex: 1 }}>
                <div className="row-title">{dict.settings.antiConflictTitle}</div>
                <div className="row-desc">
                  {chainedUpstream
                    ? `${dict.settings.antiConflictDetected}: ${chainedUpstream}`
                    : dict.settings.antiConflictDirect}
                </div>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                disabled={detecting}
                onClick={async () => {
                  setDetecting(true);
                  try {
                    await onDetectProxy();
                  } finally {
                    setDetecting(false);
                  }
                }}
              >
                <RefreshCw size={13} className={detecting ? "spin" : undefined} />
                {dict.settings.antiConflictRedetect}
              </button>
            </div>

            <div className="stack-sm">
              {snapshot.proxyHijackedBy && (
                <div
                  className="inline-row"
                  style={{
                    gap: 10,
                    padding: "10px 12px",
                    borderRadius: "var(--radius-md)",
                    background: "var(--warning-soft)",
                    border: "1px solid var(--warning)",
                    flexWrap: "wrap",
                  }}
                >
                  <AlertTriangle size={16} style={{ color: "var(--warning)", flexShrink: 0 }} />
                  <div style={{ flex: 1, minWidth: 180, fontSize: 12.5, lineHeight: 1.45 }}>
                    {snapshot.proxyHijackedBy === "disabled"
                      ? dict.settings.proxyDisabledAlert
                      : dict.settings.proxyHijackedAlert.replace(
                          "{proxy}",
                          snapshot.proxyHijackedBy
                        )}
                  </div>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => void onReclaimProxy()}
                  >
                    {dict.settings.reclaimProxyBtn}
                  </button>
                </div>
              )}
              <div className="inline-row" style={{ padding: "4px 0" }}>
                <div style={{ flex: 1 }}>
                  <div className="row-title" style={{ fontSize: 13 }}>
                    {dict.settings.antiConflictAutoChain}
                  </div>
                  <div className="row-desc">{dict.settings.antiConflictAutoChainDesc}</div>
                </div>
                <FluentToggle
                  checked={ob.autoChain}
                  onChange={(v) => onUpdateOutbound({ ...ob, autoChain: v })}
                  ariaLabel={dict.settings.antiConflictAutoChain}
                />
              </div>

              <div className="inline-row" style={{ gap: 8 }}>
                <input
                  type="text"
                  className="input mono"
                  style={{ flex: 1 }}
                  placeholder={dict.settings.antiConflictManualPlaceholder}
                  value={manualProxyInput}
                  onChange={(e) => setManualProxyInput(e.target.value)}
                />
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() =>
                    onUpdateOutbound({ ...ob, manualProxy: manualProxyInput.trim() })
                  }
                >
                  {dict.adBlocker.save}
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={testingUpstream || !(manualProxyInput.trim() || chainedUpstream)}
                  onClick={async () => {
                    const uri = manualProxyInput.trim() || chainedUpstream || "";
                    if (!uri) return;
                    setTestingUpstream(true);
                    try {
                      await onTestUpstream(uri);
                    } finally {
                      setTestingUpstream(false);
                    }
                  }}
                >
                  <Activity size={13} className={testingUpstream ? "spin" : undefined} />
                  {dict.settings.antiConflictTest}
                </button>
              </div>

              <div className="inline-row" style={{ padding: "4px 0" }}>
                <div style={{ flex: 1 }}>
                  <div className="row-title" style={{ fontSize: 13 }}>
                    {dict.settings.antiConflictBypassLan}
                  </div>
                  <div className="row-desc">{dict.settings.antiConflictBypassLanDesc}</div>
                </div>
                <FluentToggle
                  checked={ob.bypassLan}
                  onChange={(v) => onUpdateOutbound({ ...ob, bypassLan: v })}
                  ariaLabel={dict.settings.antiConflictBypassLan}
                />
              </div>

              <div className="inline-row" style={{ padding: "4px 0" }}>
                <div style={{ flex: 1 }}>
                  <div className="row-title" style={{ fontSize: 13 }}>
                    {dict.settings.antiConflictFallback}
                  </div>
                  <div className="row-desc">{dict.settings.antiConflictFallbackDesc}</div>
                </div>
                <FluentToggle
                  checked={ob.fallbackToDirect}
                  onChange={(v) => onUpdateOutbound({ ...ob, fallbackToDirect: v })}
                  ariaLabel={dict.settings.antiConflictFallback}
                />
              </div>

              <div className="inline-row" style={{ padding: "4px 0" }}>
                <div style={{ flex: 1 }}>
                  <div className="row-title" style={{ fontSize: 13 }}>
                    {dict.settings.antiConflictInternal}
                  </div>
                  <div className="row-desc">{dict.settings.antiConflictInternalDesc}</div>
                </div>
                <FluentToggle
                  checked={ob.proxyInternalTraffic}
                  onChange={(v) => onUpdateOutbound({ ...ob, proxyInternalTraffic: v })}
                  ariaLabel={dict.settings.antiConflictInternal}
                />
              </div>

              <div
                style={{
                  marginTop: 6,
                  paddingTop: 12,
                  borderTop: "1px solid var(--border)",
                }}
              >
                <div className="inline-row" style={{ marginBottom: 6, gap: 8 }}>
                  <KeyRound size={15} style={{ color: "var(--accent)" }} />
                  <div className="row-title" style={{ fontSize: 13 }}>
                    {dict.proxyAuth.title}
                  </div>
                </div>
                <div className="row-desc" style={{ marginBottom: 10 }}>
                  {dict.proxyAuth.desc}
                </div>
                <div className="row-desc" style={{ marginBottom: 10 }}>
                  {dict.proxyAuth.bindHint}
                </div>
                <div
                  className="row-desc"
                  style={{
                    marginBottom: 10,
                    color: proxyAuth?.configured
                      ? proxyAuth.matchesCurrentProxy
                        ? "var(--accent)"
                        : "var(--warning)"
                      : "var(--text-muted)",
                  }}
                >
                  {!proxyAuth?.configured
                    ? dict.proxyAuth.statusNotConfigured
                    : proxyAuth.matchesCurrentProxy
                      ? dict.proxyAuth.statusActive
                          .replace("{username}", proxyAuth.username ?? "")
                          .replace("{proxy}", proxyAuth.proxyLabel ?? proxyAuth.currentProxy ?? "")
                      : dict.proxyAuth.statusMismatch
                          .replace("{username}", proxyAuth.username ?? "")
                          .replace("{proxy}", proxyAuth.proxyLabel ?? "")}
                </div>
                <div className="inline-row" style={{ gap: 8, flexWrap: "wrap" }}>
                  <input
                    type="text"
                    className="input"
                    style={{ flex: 1, minWidth: 130 }}
                    placeholder={dict.proxyAuth.usernamePlaceholder}
                    value={proxyUser}
                    autoComplete="off"
                    onChange={(e) => setProxyUser(e.target.value)}
                  />
                  <input
                    type="password"
                    className="input"
                    style={{ flex: 1, minWidth: 130 }}
                    placeholder={dict.proxyAuth.passwordPlaceholder}
                    value={proxyPass}
                    autoComplete="new-password"
                    onChange={(e) => setProxyPass(e.target.value)}
                  />
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={savingProxyAuth || clearingProxyAuth}
                    onClick={async () => {
                      setSavingProxyAuth(true);
                      try {
                        const status = await onSaveProxyCredentials(
                          proxyUser.trim(),
                          proxyPass
                        );
                        if (status) setProxyPass("");
                      } finally {
                        setSavingProxyAuth(false);
                      }
                    }}
                  >
                    {savingProxyAuth ? dict.proxyAuth.saving : dict.proxyAuth.save}
                  </button>
                  {proxyAuth?.configured && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={savingProxyAuth || clearingProxyAuth}
                      onClick={async () => {
                        setClearingProxyAuth(true);
                        try {
                          await onClearProxyCredentials();
                          setProxyPass("");
                        } finally {
                          setClearingProxyAuth(false);
                        }
                      }}
                    >
                      <Trash2 size={13} />
                      {dict.proxyAuth.clear}
                    </button>
                  )}
                </div>
              </div>
            </div>
          </div>

          <div className="card-row">
            <div>
              <div className="row-title">{dict.settings.manageProxy}</div>
              <div className="row-desc">{dict.settings.manageProxyDesc}</div>
            </div>
            <FluentToggle
              checked={settings.network.manageSystemProxy}
              onChange={(v) => onUpdateNetwork({ ...settings.network, manageSystemProxy: v })}
              ariaLabel={dict.settings.manageProxy}
            />
          </div>

          <div className="card">
            <div className="inline-row" style={{ marginBottom: 10 }}>
              <span
                className="metric-icon-box"
                style={{
                  width: 36,
                  height: 36,
                  borderRadius: 10,
                  background: snapshot.wfpStatus?.active ? "var(--accent-soft)" : "var(--bg-hover)",
                  color: snapshot.wfpStatus?.active ? "var(--accent)" : "var(--text-muted)",
                }}
              >
                <ShieldCheck size={18} />
              </span>
              <div style={{ flex: 1 }}>
                <div className="row-title">{dict.settings.wfpTitle}</div>
                <div className="row-desc">{dict.settings.wfpSubtitle}</div>
              </div>
              <span
                className="mono"
                style={{
                  fontSize: 11.5,
                  padding: "3px 8px",
                  borderRadius: 999,
                  background: snapshot.wfpStatus?.lastError
                    ? snapshot.wfpStatus.active
                      ? "var(--warning-soft)"
                      : "rgba(220, 53, 69, 0.14)"
                    : snapshot.wfpStatus?.active
                    ? "var(--accent-soft)"
                    : !snapshot.isElevated
                    ? "var(--warning-soft)"
                    : "var(--bg-hover)",
                  color: snapshot.wfpStatus?.lastError
                    ? snapshot.wfpStatus.active
                      ? "var(--warning)"
                      : "var(--danger, var(--warning))"
                    : snapshot.wfpStatus?.active
                    ? "var(--accent)"
                    : !snapshot.isElevated
                    ? "var(--warning)"
                    : "var(--text-muted)",
                }}
              >
                {snapshot.wfpStatus?.lastError
                  ? snapshot.wfpStatus.active
                    ? dict.settings.wfpDegraded
                    : dict.settings.wfpError
                  : snapshot.wfpStatus?.active
                  ? dict.settings.wfpActive.replace("{n}", String(snapshot.wfpStatus.ruleCount))
                  : !snapshot.isElevated
                  ? dict.settings.wfpNeedAdmin
                  : dict.settings.wfpInactive}
              </span>
              {!snapshot.isElevated && (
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
              )}
            </div>

            <div className="stack-sm">
              <div className="inline-row" style={{ padding: "4px 0" }}>
                <div style={{ flex: 1 }}>
                  <div className="row-title" style={{ fontSize: 13 }}>
                    {dict.settings.wfpBlockQuic}
                  </div>
                  <div className="row-desc">{dict.settings.wfpBlockQuicDesc}</div>
                </div>
                <FluentToggle
                  checked={Boolean(settings.network.wfpBlockQuic)}
                  onChange={(v) => onUpdateNetwork({ ...settings.network, wfpBlockQuic: v })}
                  ariaLabel={dict.settings.wfpBlockQuic}
                />
              </div>

              <div className="inline-row" style={{ padding: "4px 0" }}>
                <div style={{ flex: 1 }}>
                  <div className="row-title" style={{ fontSize: 13 }}>
                    {dict.settings.wfpBlockDnsBypass}
                  </div>
                  <div className="row-desc">{dict.settings.wfpBlockDnsBypassDesc}</div>
                  {settings.network.wfpBlockDnsBypass && snapshot.dnsListeningPort !== 53 && (
                    <div
                      className="row-desc"
                      style={{ color: "var(--warning)", marginTop: 4 }}
                    >
                      {dict.settings.wfpDnsPort53Hint}
                    </div>
                  )}
                </div>
                <FluentToggle
                  checked={Boolean(settings.network.wfpBlockDnsBypass)}
                  onChange={(v) =>
                    onUpdateNetwork({ ...settings.network, wfpBlockDnsBypass: v })
                  }
                  ariaLabel={dict.settings.wfpBlockDnsBypass}
                />
              </div>

              {snapshot.wfpStatus?.active &&
                (snapshot.wfpStatus.exemptedProxyPaths?.length ?? 0) > 0 && (
                  <div
                    className="row-desc"
                    style={{ color: "var(--accent)" }}
                    title={snapshot.wfpStatus.exemptedProxyPaths?.join("\n")}
                  >
                    {dict.settings.wfpExemptedProxy.replace(
                      "{apps}",
                      (snapshot.wfpStatus.exemptedProxyPaths ?? [])
                        .map((p) => p.split(/[/\\]/).pop() || p)
                        .join(", ")
                    )}
                  </div>
                )}

              {snapshot.wfpStatus?.active && snapshot.wfpStatus.blockedAppCount > 0 && (
                <div className="row-desc" style={{ color: "var(--danger)" }}>
                  {dict.settings.wfpBlockedApps.replace(
                    "{n}",
                    String(snapshot.wfpStatus.blockedAppCount)
                  )}
                </div>
              )}

              {snapshot.wfpStatus?.lastError && (
                <div className="row-desc" style={{ color: "var(--danger, var(--warning))" }}>
                  {snapshot.wfpStatus.lastError}
                </div>
              )}

              <div className="row-desc" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                {dict.settings.wfpDynamicHint}
              </div>
            </div>
          </div>

          <div className="card-row">
            <div className="row-title">{dict.settings.bypassPinned}</div>
            <FluentToggle
              checked={settings.network.bypassPinnedCerts}
              onChange={(v) => onUpdateNetwork({ ...settings.network, bypassPinnedCerts: v })}
              ariaLabel={dict.settings.bypassPinned}
            />
          </div>

          <div className="card-row">
            <div>
              <div className="row-title">{dict.settings.proxyPort}</div>
              <div className="row-desc mono">
                Current system proxy: {snapshot.activeSystemProxy ?? "Direct (Off)"}
              </div>
            </div>
            <div className="inline-row">
              <input
                type="number"
                className="input mono"
                style={{ width: 98 }}
                value={portInput}
                onChange={(e) => setPortInput(e.target.value)}
              />
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  const p = Number(portInput);
                  if (p > 1024 && p < 65535) {
                    onUpdateNetwork({ ...settings.network, proxyPort: p });
                  }
                }}
              >
                {dict.adBlocker.save}
              </button>
            </div>
          </div>

          <div className="card">
            <div className="row-title" style={{ marginBottom: 4 }}>
              {dict.settings.exclusionsTitle}
            </div>
            <div className="row-desc" style={{ marginBottom: 10 }}>
              {dict.settings.exclusionsDesc}
            </div>
            <div className="tag-list" style={{ marginBottom: 10 }}>
              {settings.network.httpsExclusions.map((ex) => (
                <span key={ex} className="tag">
                  {ex}
                  <button
                    type="button"
                    onClick={() =>
                      onUpdateNetwork({
                        ...settings.network,
                        httpsExclusions: settings.network.httpsExclusions.filter((x) => x !== ex),
                      })
                    }
                  >
                    ×
                  </button>
                </span>
              ))}
            </div>
            <div className="inline-row">
              <input
                type="text"
                className="input mono"
                style={{ width: 240 }}
                placeholder="*.bank.example.com"
                value={newExcl}
                onChange={(e) => setNewExcl(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && newExcl.trim()) {
                    onUpdateNetwork({
                      ...settings.network,
                      httpsExclusions: Array.from(
                        new Set([...settings.network.httpsExclusions, newExcl.trim()])
                      ),
                    });
                    setNewExcl("");
                  }
                }}
              />
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  if (newExcl.trim()) {
                    onUpdateNetwork({
                      ...settings.network,
                      httpsExclusions: Array.from(
                        new Set([...settings.network.httpsExclusions, newExcl.trim()])
                      ),
                    });
                    setNewExcl("");
                  }
                }}
              >
                <Plus size={14} />
                {dict.adBlocker.add}
              </button>
            </div>
          </div>

          {snapshot.pinnedHosts.length > 0 && (
            <div className="card">
              <div className="inline-row" style={{ marginBottom: 8 }}>
                <div className="row-title">
                  {dict.settings.pinnedTitle} ({snapshot.pinnedHosts.length})
                </div>
                <div className="spacer" />
                <button type="button" className="btn btn-sm" onClick={onClearPinned}>
                  <Trash2 size={13} />
                  {dict.settings.clearPinned}
                </button>
              </div>
              <div className="tag-list">
                {snapshot.pinnedHosts.map((h) => (
                  <span key={h} className="tag">
                    {h}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {tab === "support" && (
        <div role="tabpanel" className="stack-sm">
          <div className="card">
            <div className="row-title" style={{ marginBottom: 6 }}>
              {dict.settings.backupTitle}
            </div>
            <div className="row-desc" style={{ marginBottom: 12 }}>
              {dict.settings.backupDesc}
            </div>
            <div className="inline-row" style={{ gap: 10, flexWrap: "wrap" }}>
              <button type="button" className="btn btn-sm" onClick={handleExportConfig}>
                <Download size={14} />
                {dict.settings.exportConfig}
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={importingConfig}
                onClick={handleImportConfig}
              >
                <Upload size={14} />
                {importingConfig
                  ? dict.settings.importingConfig
                  : dict.settings.importConfig}
              </button>
            </div>
          </div>

          <div className="card">
            <div className="row-title" style={{ marginBottom: 6 }}>
              {dict.settings.diagTitle}
            </div>
            <div className="row-desc" style={{ marginBottom: 12 }}>
              {dict.settings.diagDesc}
            </div>
            <div className="inline-row" style={{ gap: 10, flexWrap: "wrap" }}>
              <button type="button" className="btn btn-sm" onClick={handleExportDiag}>
                <Download size={14} />
                {dict.settings.exportDiag}
              </button>
              <button type="button" className="btn btn-danger btn-sm" onClick={onEmergencyResetProxy}>
                <RotateCcw size={14} />
                {dict.settings.resetProxy}
              </button>
            </div>

            <div
              style={{
                marginTop: 16,
                paddingTop: 14,
                borderTop: "1px solid var(--border)",
              }}
            >
              <div className="inline-row" style={{ marginBottom: 8 }}>
                <div style={{ flex: 1 }}>
                  <div className="row-title" style={{ fontSize: 13 }}>
                    {dict.selfCheck.title}
                  </div>
                  <div className="row-desc">{dict.selfCheck.desc}</div>
                </div>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={!onRunSelfCheck}
                  onClick={async () => {
                    setCheckingUpdate(false);
                    await onRunSelfCheck();
                  }}
                >
                  <ShieldCheck size={14} />
                  {dict.selfCheck.run}
                </button>
              </div>

              {selfCheck && (
                <div className="stack-sm">
                  <div
                    style={{
                      fontSize: 12.5,
                      fontWeight: 600,
                      color:
                        selfCheck.overall === "error"
                          ? "var(--danger)"
                          : selfCheck.overall === "warn"
                            ? "var(--warning)"
                            : "var(--accent)",
                    }}
                  >
                    {selfCheck.overall === "error"
                      ? dict.selfCheck.overallError.replace("{n}", String(selfCheck.errorCount))
                      : selfCheck.overall === "warn"
                        ? dict.selfCheck.overallWarn.replace("{n}", String(selfCheck.warnCount))
                        : dict.selfCheck.overallOk}
                    <span
                      style={{
                        display: "block",
                        fontWeight: 400,
                        fontSize: 11.5,
                        color: "var(--text-muted)",
                        marginTop: 4,
                      }}
                    >
                      {dict.selfCheck
                        .summary.replace("{ok}", String(selfCheck.okCount))
                        .replace("{warn}", String(selfCheck.warnCount))
                        .replace("{error}", String(selfCheck.errorCount))
                        .replace("{skipped}", String(selfCheck.skippedCount))}
                      {" · "}
                      {dict.selfCheck.generatedAt.replace(
                        "{time}",
                        new Date(selfCheck.generatedAt).toLocaleString()
                      )}
                    </span>
                  </div>
                  {selfCheck.items.map((item) => {
                    const color =
                      item.status === "ok"
                        ? "var(--accent)"
                        : item.status === "warn"
                          ? "var(--warning)"
                          : item.status === "error"
                            ? "var(--danger)"
                            : "var(--text-muted)";
                    const label =
                      item.status === "ok"
                        ? dict.selfCheck.ok
                        : item.status === "warn"
                          ? dict.selfCheck.warn
                          : item.status === "error"
                            ? dict.selfCheck.error
                            : dict.selfCheck.skipped;
                    const actionLabel = selfCheckActionLabel(item.action);
                    return (
                      <div
                        key={item.id}
                        style={{
                          padding: "8px 10px",
                          borderRadius: "var(--radius-md)",
                          background: "var(--bg-hover)",
                          fontSize: 12,
                        }}
                      >
                        <div className="inline-row" style={{ gap: 8, flexWrap: "wrap" }}>
                          <span style={{ fontWeight: 600 }}>{item.title}</span>
                          <span className="badge" style={{ color, borderColor: color }}>
                            {label}
                          </span>
                          {actionLabel && (
                            <button
                              type="button"
                              className="btn btn-sm"
                              style={{ marginLeft: "auto" }}
                              onClick={() => handleSelfCheckAction(item.action)}
                            >
                              {actionLabel}
                            </button>
                          )}
                        </div>
                        <div className="row-desc" style={{ marginTop: 4 }}>
                          {item.detail}
                        </div>
                        {item.suggestion && (
                          <div className="row-desc" style={{ marginTop: 3 }}>
                            {item.suggestion}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          <div className="card">
            <div className="row-title">{dict.settings.aboutTitle}</div>
            <div className="row-desc" style={{ marginTop: 4 }}>
              {dict.settings.aboutVersion}
            </div>
            <div
              className="inline-row"
              style={{ gap: 10, marginTop: 12, flexWrap: "wrap" }}
            >
              <button
                type="button"
                className="btn btn-sm"
                disabled={checkingUpdate}
                onClick={async () => {
                  setCheckingUpdate(true);
                  try {
                    await onCheckUpdate(true);
                  } finally {
                    setCheckingUpdate(false);
                  }
                }}
              >
                <RefreshCw size={14} className={checkingUpdate ? "spin" : undefined} />
                {checkingUpdate ? dict.update.checking : dict.update.check}
              </button>
              {appUpdate && (
                <span
                  className="row-desc"
                  style={{
                    color: appUpdate.updateAvailable ? "var(--accent)" : "var(--text-muted)",
                  }}
                >
                  {appUpdate.updateAvailable && appUpdate.latestVersion
                    ? dict.update.available.replace("{version}", appUpdate.latestVersion)
                    : appUpdate.error
                      ? dict.update.failed.replace("{error}", appUpdate.error)
                      : dict.update.upToDate.replace("{version}", appUpdate.currentVersion)}
                </span>
              )}
              {appUpdate?.updateAvailable && appUpdate.releaseUrl && (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => void openUrl(appUpdate.releaseUrl!)}
                >
                  <Download size={14} />
                  {dict.update.openRelease}
                </button>
              )}
            </div>
            {appUpdate?.updateAvailable && appUpdate.notes && (
              <details style={{ marginTop: 10 }}>
                <summary style={{ cursor: "pointer", fontSize: 12.5, fontWeight: 600 }}>
                  {dict.update.releaseNotes}
                </summary>
                <pre
                  className="mono selectable"
                  style={{
                    whiteSpace: "pre-wrap",
                    wordBreak: "break-word",
                    fontSize: 11.5,
                    lineHeight: 1.5,
                    marginTop: 8,
                    maxHeight: 220,
                    overflow: "auto",
                  }}
                >
                  {appUpdate.notes}
                </pre>
              </details>
            )}
            {appUpdate && (
              <div className="row-desc" style={{ marginTop: 8 }}>
                {appUpdate.fromCache
                  ? dict.update.cached.replace(
                      "{time}",
                      new Date(appUpdate.checkedAt).toLocaleString()
                    )
                  : `${dict.update.current.replace("{version}", appUpdate.currentVersion)}${
                      appUpdate.latestVersion
                        ? ` · ${dict.update.latest.replace("{version}", appUpdate.latestVersion)}`
                        : ""
                    }`}
              </div>
            )}
            <div className="mono selectable" style={{ fontSize: 11.5, color: "var(--text-muted)", marginTop: 10 }}>
              {dict.settings.dataDir}: {snapshot.dataDir}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
