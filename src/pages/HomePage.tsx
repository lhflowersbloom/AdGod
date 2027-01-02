import { useState } from "react";
import {
  ShieldBan,
  EyeOff,
  GlobeLock,
  ShieldAlert,
  Waypoints,
  AlertTriangle,
  BarChart3,
  Loader2,
  Download,
} from "lucide-react";
import { openUrl } from "@tauri-apps/plugin-opener";
import type { Dict } from "../i18n/zh-CN";
import type { AppUpdateInfo, DashboardSnapshot, PageId } from "../types/ipc";
import { formatBytes, formatNumber } from "../types/ipc";
import { FluentToggle } from "../components/FluentToggle";
import { useLiveStats } from "../store/statsStore";

interface HomePageProps {
  dict: Dict;
  snapshot: DashboardSnapshot;
  appUpdate: AppUpdateInfo | null;
  protectionTransition: "enabling" | "disabling" | null;
  onToggleProtection: (next: boolean) => void;
  onInstallCa: () => void;
  onReclaimProxy: () => Promise<void>;
  onNavigate: (page: PageId) => void;
}

export function HomePage({
  dict,
  snapshot,
  appUpdate,
  protectionTransition,
  onToggleProtection,
  onInstallCa,
  onReclaimProxy,
  onNavigate,
}: HomePageProps) {
  const [dismissedVersion, setDismissedVersion] = useState<string | null>(null);
  const liveStats = useLiveStats();
  const { settings, certStatus, chainedUpstream } = snapshot;
  const stats24h = liveStats ?? snapshot.stats24h;
  const ov = stats24h.overview;
  const protectedOn = settings.protectionEnabled;
  const showUpdate =
    !!appUpdate?.updateAvailable &&
    !!appUpdate.latestVersion &&
    appUpdate.latestVersion !== dismissedVersion;

  const statusModules = [
    {
      id: "ad-blocker" as PageId,
      label: dict.home.modAdBlock,
      icon: ShieldBan,
      on: protectedOn && settings.adBlocker.enabled,
    },
    {
      id: "stealth" as PageId,
      label: dict.home.modStealth,
      icon: EyeOff,
      on: protectedOn && settings.stealth.enabled,
    },
    {
      id: "dns" as PageId,
      label: dict.home.modDns,
      icon: GlobeLock,
      on: protectedOn && settings.dns.enabled,
    },
    {
      id: "browsing-security" as PageId,
      label: dict.home.modSecurity,
      icon: ShieldAlert,
      on: protectedOn && settings.browsingSecurity.enabled,
    },
  ];

  const totalBlocked = ov.adsBlocked + ov.trackersBlocked + ov.threatsBlocked + ov.dnsBlocked;

  return (
    <div className={`ag-home${protectedOn ? " protected" : ""}`}>
      <div className="ag-home-center">
        {showUpdate && appUpdate?.latestVersion && (
          <div
            className="inline-row"
            style={{
              gap: 8,
              padding: "7px 12px",
              marginBottom: 14,
              borderRadius: "var(--radius-md)",
              background: "var(--accent-soft)",
              border: "1px solid var(--accent)",
              flexWrap: "wrap",
            }}
          >
            <Download size={14} style={{ color: "var(--accent)" }} />
            <span style={{ fontSize: 12.5, fontWeight: 600 }}>
              {dict.update.available.replace("{version}", appUpdate.latestVersion)}
            </span>
            {appUpdate.releaseUrl && (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => void openUrl(appUpdate.releaseUrl!)}
              >
                {dict.update.openRelease}
              </button>
            )}
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => setDismissedVersion(appUpdate.latestVersion)}
            >
              {dict.update.dismiss}
            </button>
          </div>
        )}
        <div className="ag-status-icons">
          {statusModules.map((m) => {
            const Icon = m.icon;
            return (
              <button
                key={m.id}
                type="button"
                className={`ag-status-icon-btn${m.on ? " on" : ""}`}
                title={m.label}
                aria-label={m.label}
                onClick={() => onNavigate(m.id)}
              >
                <Icon size={24} strokeWidth={1.8} />
              </button>
            );
          })}
        </div>

        <h1 className="ag-home-headline">
          {protectionTransition === "enabling"
            ? dict.home.enablingTitle
            : protectionTransition === "disabling"
              ? dict.home.disablingTitle
              : protectedOn
                ? dict.home.heroOnTitle
                : dict.home.heroOffTitle}
        </h1>
        <p className="ag-home-subtitle">
          {protectionTransition === "enabling"
            ? dict.home.enablingDesc
            : protectionTransition === "disabling"
              ? dict.home.disablingDesc
              : protectedOn
                ? dict.home.heroOnDesc
                : dict.home.heroOffDesc}
        </p>

        <FluentToggle
          hero
          checked={protectedOn}
          loading={protectionTransition !== null}
          onChange={onToggleProtection}
          ariaLabel={
            protectionTransition === "enabling"
              ? dict.home.enablingTitle
              : protectionTransition === "disabling"
                ? dict.home.disablingTitle
                : protectedOn
                  ? dict.statusProtected
                  : dict.statusPaused
          }
        />

        {protectionTransition !== null && (
          <div className="ag-loading-bar" aria-hidden="true">
            <span />
          </div>
        )}
      </div>

      <div className="ag-home-dock">
        {snapshot.engineLoading && (
          <span className="dock-pill ok" style={{ cursor: "default" }}>
            <Loader2 size={13} className="spin" />
            <span>{dict.home.engineLoading}</span>
          </span>
        )}
        {chainedUpstream && (
          <button
            type="button"
            className="dock-pill ok"
            onClick={() => onNavigate("settings")}
          >
            <Waypoints size={13} />
            <span>
              {dict.home.chainedProxyLabel}: {chainedUpstream.replace(/^https?:\/\//, "")}
            </span>
          </button>
        )}

        <button
          type="button"
          className="dock-pill"
          onClick={() => onNavigate("statistics")}
        >
          <BarChart3 size={13} style={{ color: "var(--accent)" }} />
          <span>
            {formatNumber(totalBlocked)} {dict.home.kpiAds} · {formatBytes(ov.bytesSaved)}
          </span>
        </button>

        {snapshot.proxyHijackedBy && (
          <button
            type="button"
            className="dock-pill warn"
            title={snapshot.proxyHijackedBy}
            onClick={() => void onReclaimProxy()}
          >
            <AlertTriangle size={13} />
            <span>
              {snapshot.proxyHijackedBy === "disabled"
                ? dict.home.proxyDisabledReclaim
                : dict.home.proxyHijackedReclaim.replace("{proxy}", snapshot.proxyHijackedBy)}
            </span>
          </button>
        )}

        {snapshot.wfpStatus?.lastError && (
          <button
            type="button"
            className="dock-pill warn"
            title={snapshot.wfpStatus.lastError}
            onClick={() => onNavigate("settings")}
          >
            <AlertTriangle size={13} />
            <span>{dict.home.wfpDegraded}</span>
          </button>
        )}

        {!certStatus.installed && (
          <button
            type="button"
            className="dock-pill warn"
            onClick={onInstallCa}
          >
            <AlertTriangle size={13} />
            <span>{dict.home.installCa}</span>
          </button>
        )}
      </div>
    </div>
  );
}
