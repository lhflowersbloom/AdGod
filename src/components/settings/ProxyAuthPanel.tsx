import { useEffect, useState } from "react";
import { KeyRound, Trash2 } from "lucide-react";
import type { Dict } from "../../i18n/zh-CN";
import type { ProxyAuthStatus } from "../../types/ipc";

interface ProxyAuthPanelProps {
  dict: Dict;
  proxyAuth: ProxyAuthStatus | null;
  onSaveProxyCredentials: (
    username: string,
    password: string
  ) => Promise<ProxyAuthStatus | null>;
  onClearProxyCredentials: () => Promise<ProxyAuthStatus | null>;
}

export function ProxyAuthPanel({
  dict,
  proxyAuth,
  onSaveProxyCredentials,
  onClearProxyCredentials,
}: ProxyAuthPanelProps) {
  const [proxyUser, setProxyUser] = useState("");
  const [proxyPass, setProxyPass] = useState("");
  const [saving, setSaving] = useState(false);
  const [clearing, setClearing] = useState(false);

  useEffect(() => {
    if (proxyAuth?.username) setProxyUser(proxyAuth.username);
  }, [proxyAuth?.username]);

  return (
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
          disabled={saving || clearing}
          onClick={async () => {
            setSaving(true);
            try {
              const status = await onSaveProxyCredentials(proxyUser.trim(), proxyPass);
              if (status) setProxyPass("");
            } finally {
              setSaving(false);
            }
          }}
        >
          {saving ? dict.proxyAuth.saving : dict.proxyAuth.save}
        </button>
        {proxyAuth?.configured && (
          <button
            type="button"
            className="btn btn-sm"
            disabled={saving || clearing}
            onClick={async () => {
              setClearing(true);
              try {
                await onClearProxyCredentials();
                setProxyPass("");
              } finally {
                setClearing(false);
              }
            }}
          >
            <Trash2 size={13} />
            {dict.proxyAuth.clear}
          </button>
        )}
      </div>
    </div>
  );
}
