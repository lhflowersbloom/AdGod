import { useEffect } from "react";
import { ShieldCheck } from "lucide-react";
import type { Dict } from "../../i18n/zh-CN";
import type { SelfCheckReport } from "../../types/ipc";

interface SelfCheckPanelProps {
  dict: Dict;
  selfCheck: SelfCheckReport | null;
  onRunSelfCheck: () => Promise<SelfCheckReport | null>;
  onRestartAsAdmin: () => Promise<void>;
  onInstallCa: () => Promise<void>;
  onReclaimProxy: () => Promise<void>;
  onOpenNetwork: () => void;
}

export function SelfCheckPanel({
  dict,
  selfCheck,
  onRunSelfCheck,
  onRestartAsAdmin,
  onInstallCa,
  onReclaimProxy,
  onOpenNetwork,
}: SelfCheckPanelProps) {
  useEffect(() => {
    if (!selfCheck) void onRunSelfCheck();
  }, [selfCheck, onRunSelfCheck]);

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

  const handleAction = (action: string | null) => {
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
        onOpenNetwork();
        break;
      default:
        break;
    }
  };

  return (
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
          onClick={() => void onRunSelfCheck()}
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
                      onClick={() => handleAction(item.action)}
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
  );
}
