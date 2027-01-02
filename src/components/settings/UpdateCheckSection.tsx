import { useState } from "react";
import { Download, RefreshCw } from "lucide-react";
import { openUrl } from "@tauri-apps/plugin-opener";
import type { Dict } from "../../i18n/zh-CN";
import type { AppUpdateInfo } from "../../types/ipc";

interface UpdateCheckSectionProps {
  dict: Dict;
  appUpdate: AppUpdateInfo | null;
  onCheckUpdate: (force: boolean) => Promise<AppUpdateInfo | null>;
}

export function UpdateCheckSection({
  dict,
  appUpdate,
  onCheckUpdate,
}: UpdateCheckSectionProps) {
  const [checking, setChecking] = useState(false);

  return (
    <>
      <div className="inline-row" style={{ gap: 10, marginTop: 12, flexWrap: "wrap" }}>
        <button
          type="button"
          className="btn btn-sm"
          disabled={checking}
          onClick={async () => {
            setChecking(true);
            try {
              await onCheckUpdate(true);
            } finally {
              setChecking(false);
            }
          }}
        >
          <RefreshCw size={14} className={checking ? "spin" : undefined} />
          {checking ? dict.update.checking : dict.update.check}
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
    </>
  );
}
