import {
  Globe,
  ShieldBan,
  EyeOff,
  GlobeLock,
  ShieldAlert,
  Lock,
  Puzzle,
  ChevronRight,
} from "lucide-react";
import type { Dict } from "../i18n/zh-CN";
import type { DashboardSnapshot, PageId } from "../types/ipc";
import { formatNumber } from "../types/ipc";
import { FluentToggle } from "../components/FluentToggle";

interface ProtectionPageProps {
  dict: Dict;
  snapshot: DashboardSnapshot;
  onNavigate: (page: PageId) => void;
  onToggleAdBlock: (next: boolean) => void;
  onToggleStealth: (next: boolean) => void;
  onToggleDns: (next: boolean) => void;
  onToggleSecurity: (next: boolean) => void;
  onToggleHttps: (next: boolean) => void;
  onToggleWebAssistant: (next: boolean) => void;
}

export function ProtectionPage({
  dict,
  snapshot,
  onNavigate,
  onToggleAdBlock,
  onToggleStealth,
  onToggleDns,
  onToggleSecurity,
  onToggleHttps,
  onToggleWebAssistant,
}: ProtectionPageProps) {
  const { settings, certStatus } = snapshot;
  const activeDns = settings.dns.servers.find((s) => s.id === settings.dns.selectedServerId);
  const assistantOn = settings.network.webAssistantEnabled ?? true;

  const rows: Array<{
    id: PageId;
    title: string;
    desc: string;
    icon: typeof ShieldBan;
    toggleable?: boolean;
    checked?: boolean;
    onToggle?: (v: boolean) => void;
  }> = [
    {
      id: "ad-blocker",
      title: dict.home.modAdBlock,
      desc: `${dict.home.modAdBlockDesc} · ${formatNumber(snapshot.totalAdRules)} ${dict.adBlocker.rulesCount}`,
      icon: ShieldBan,
      toggleable: true,
      checked: settings.adBlocker.enabled,
      onToggle: onToggleAdBlock,
    },
    {
      id: "stealth",
      title: dict.home.modStealth,
      desc: dict.home.modStealthDesc,
      icon: EyeOff,
      toggleable: true,
      checked: settings.stealth.enabled,
      onToggle: onToggleStealth,
    },
    {
      id: "dns",
      title: dict.home.modDns,
      desc: `${dict.home.modDnsDesc} · ${activeDns?.name ?? "DoH"}`,
      icon: GlobeLock,
      toggleable: true,
      checked: settings.dns.enabled,
      onToggle: onToggleDns,
    },
    {
      id: "browsing-security",
      title: dict.home.modSecurity,
      desc: `${dict.home.modSecurityDesc} · ${formatNumber(settings.browsingSecurity.threatCount)}`,
      icon: ShieldAlert,
      toggleable: true,
      checked: settings.browsingSecurity.enabled,
      onToggle: onToggleSecurity,
    },
    {
      id: "settings",
      title: dict.protection.httpsRowTitle,
      desc: `${dict.protection.httpsRowDesc} · ${certStatus.installed ? dict.home.caInstalled : dict.home.caNotInstalled}`,
      icon: Lock,
      toggleable: true,
      checked: settings.network.httpsFiltering,
      onToggle: onToggleHttps,
    },
    {
      id: "extensions",
      title: dict.protection.extRowTitle,
      desc: `${dict.protection.extRowDesc} · ${settings.extensions.filter((e) => e.enabled).length}/${settings.extensions.length}`,
      icon: Puzzle,
    },
  ];

  return (
    <div style={{ maxWidth: 820 }}>
      <div className="page-header" style={{ marginBottom: 16 }}>
        <h1 className="page-title">{dict.protection.title}</h1>
      </div>

      {/* Top Built-in Web Assistant Card (Zero-Install replacement for browser extension) */}
      <div className="ag-row" style={{ marginBottom: 14, cursor: "default" }}>
        <span className="ag-row-icon" style={{ color: assistantOn ? "var(--accent)" : undefined }}>
          <Globe size={21} strokeWidth={1.8} />
        </span>
        <span className="ag-row-body">
          <span className="ag-row-title" style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            {dict.protection.assistantCardTitle}
            <span
              className={`badge ${assistantOn ? "badge-ok" : "badge-warn"}`}
              style={{ fontSize: 10.5 }}
            >
              {assistantOn
                ? dict.protection.assistantEnabled
                : dict.protection.assistantDisabled}
            </span>
          </span>
          <span className="ag-row-desc" style={{ display: "block" }}>
            {dict.protection.assistantCardDesc}
          </span>
        </span>
        <span className="ag-row-divider" />
        <FluentToggle
          checked={assistantOn}
          onChange={onToggleWebAssistant}
          ariaLabel={dict.protection.assistantCardTitle}
        />
      </div>

      {/* Feature List Rows */}
      <div className="stack-sm">
        {rows.map((row) => {
          const Icon = row.icon;
          return (
            <div
              key={row.id}
              className="ag-row"
              role="button"
              tabIndex={0}
              onClick={() => onNavigate(row.id)}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  onNavigate(row.id);
                }
              }}
            >
              <span className="ag-row-icon">
                <Icon size={21} strokeWidth={1.8} />
              </span>
              <span className="ag-row-body">
                <span className="ag-row-title">{row.title}</span>
                <span className="ag-row-desc" style={{ display: "block" }}>
                  {row.desc}
                </span>
              </span>
              {row.toggleable && row.onToggle ? (
                <>
                  <span className="ag-row-divider" />
                  <FluentToggle
                    checked={Boolean(row.checked)}
                    onChange={row.onToggle}
                    ariaLabel={row.title}
                  />
                </>
              ) : (
                <ChevronRight size={18} className="ag-row-chevron" />
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
