import { useEffect, useRef, useState } from "react";
import { ShieldAlert, X } from "lucide-react";
import type { Dict } from "../i18n/zh-CN";
import type { PendingAssistantAction } from "../types/ipc";

interface AssistantConfirmModalProps {
  dict: Dict;
  actions: PendingAssistantAction[];
  onResolve: (id: string, approve: boolean) => Promise<void>;
}

export function AssistantConfirmModal({
  dict,
  actions,
  onResolve,
}: AssistantConfirmModalProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const [busy, setBusy] = useState(false);
  const current = actions[0] ?? null;

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (current) {
      if (!dlg.open) {
        dlg.showModal();
      }
    } else if (dlg.open) {
      dlg.close();
    }
  }, [current]);

  if (!current) return null;

  const isAllowlist = current.kind === "toggle_allowlist";
  const allowlistWillRemove = Boolean(current.currentlyAllowlisted);

  const handleDecision = async (approve: boolean) => {
    if (busy) return;
    setBusy(true);
    try {
      await onResolve(current.id, approve);
    } finally {
      setBusy(false);
    }
  };

  return (
    <dialog
      ref={dialogRef}
      onCancel={(e) => {
        e.preventDefault();
        void handleDecision(false);
      }}
    >
      <div className="dialog-header">
        <div className="inline-row" style={{ gap: 8 }}>
          <ShieldAlert size={18} style={{ color: "var(--warning)" }} />
          <h3 className="dialog-title">
            {dict.assistantConfirm.title}
            {actions.length > 1 ? ` (1/${actions.length})` : ""}
          </h3>
        </div>
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          aria-label={dict.assistantConfirm.reject}
          disabled={busy}
          onClick={() => void handleDecision(false)}
        >
          <X size={16} />
        </button>
      </div>

      <div className="dialog-body stack-md">
        <div
          style={{
            padding: "10px 12px",
            borderRadius: "var(--radius-md)",
            background: "var(--warning-soft)",
            color: "var(--text-primary)",
            fontSize: 12.5,
            lineHeight: 1.5,
          }}
        >
          {dict.assistantConfirm.warning}
        </div>

        <div>
          <div className="row-desc" style={{ marginBottom: 4 }}>
            {dict.assistantConfirm.sourceSite}
          </div>
          <div className="mono" style={{ fontSize: 13.5, fontWeight: 600 }}>
            {current.domain}
          </div>
        </div>

        {isAllowlist ? (
          <div>
            <div className="row-desc" style={{ marginBottom: 4 }}>
              {dict.assistantConfirm.actionLabel}
            </div>
            <div style={{ fontSize: 13.5, lineHeight: 1.5 }}>
              {allowlistWillRemove
                ? dict.assistantConfirm.allowlistRemove.replace("{domain}", current.domain)
                : dict.assistantConfirm.allowlistAdd.replace("{domain}", current.domain)}
            </div>
          </div>
        ) : (
          <div>
            <div className="row-desc" style={{ marginBottom: 6 }}>
              {dict.assistantConfirm.rulesLabel}
            </div>
            <div
              className="mono"
              style={{
                display: "flex",
                flexDirection: "column",
                gap: 6,
                padding: "10px 12px",
                borderRadius: "var(--radius-md)",
                border: "1px solid var(--border)",
                background: "var(--bg-hover)",
                fontSize: 12.5,
                wordBreak: "break-all",
              }}
            >
              {current.rulesPreview.map((rule) => (
                <div key={rule}>{rule}</div>
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="dialog-footer" style={{ gap: 8 }}>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={busy}
          onClick={() => void handleDecision(false)}
        >
          {dict.assistantConfirm.reject}
        </button>
        <button
          type="button"
          className="btn btn-primary"
          disabled={busy}
          onClick={() => void handleDecision(true)}
        >
          {dict.assistantConfirm.confirm}
        </button>
      </div>
    </dialog>
  );
}
