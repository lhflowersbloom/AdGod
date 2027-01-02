import { RefreshCw } from "lucide-react";
import type { Dict } from "../i18n/zh-CN";
import type { CoexistenceBypassApp, CoexistenceGuide, PageId } from "../types/ipc";

interface CoexistenceGuideCardProps {
  dict: Dict;
  coexistence: CoexistenceGuide | null;
  loading: boolean;
  onRefresh: () => void;
  onReclaimProxy: () => Promise<void>;
  onLoadCoexistence: () => Promise<CoexistenceGuide | null>;
  onScanBypass: () => void;
  onNavigate: (page: PageId) => void;
  onAdoptApp: (item: CoexistenceBypassApp) => void;
}

export function CoexistenceGuideCard({
  dict,
  coexistence,
  loading,
  onRefresh,
  onReclaimProxy,
  onLoadCoexistence,
  onScanBypass,
  onNavigate,
  onAdoptApp,
}: CoexistenceGuideCardProps) {
  return (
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
            disabled={loading}
            onClick={() => void onRefresh()}
          >
            <RefreshCw size={13} className={loading ? "spin" : undefined} />
            {loading ? dict.coexistence.refreshing : dict.coexistence.refresh}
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
                              onReclaimProxy().then(onLoadCoexistence);
                            } else if (step.action === "scanApps") {
                              onScanBypass();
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
                          onAdoptApp(item);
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
  );
}
