import { RefreshCw } from "lucide-react";
import type { Dict } from "../../i18n/zh-CN";
import type { RuleExplainReport } from "../../types/ipc";

interface RuleExplainPanelProps {
  dict: Dict;
  ruleExplain: RuleExplainReport | null;
  loading: boolean;
  onRefresh: () => void;
}

export function RuleExplainPanel({
  dict,
  ruleExplain,
  loading,
  onRefresh,
}: RuleExplainPanelProps) {
  return (
            <div className="card" style={{ marginBottom: 14 }}>
              <div className="inline-row" style={{ marginBottom: 8, alignItems: "flex-start" }}>
                <div style={{ flex: 1 }}>
                  <div className="row-title" style={{ fontSize: 13.5 }}>
                    {dict.ruleExplain.title}
                  </div>
                  <div className="row-desc">{dict.ruleExplain.desc}</div>
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={loading}
                  onClick={() => void onRefresh()}
                >
                  <RefreshCw size={13} className={loading ? "spin" : undefined} />
                  {dict.ruleExplain.refresh}
                </button>
              </div>

              {!ruleExplain ? (
                <div className="row-desc">
                  {loading ? dict.ruleExplain.loading : dict.ruleExplain.sourcesEmpty}
                </div>
              ) : (
                <div className="stack-sm">
                  <div className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                    {dict.ruleExplain.statsSummary
                      .replace("{total}", ruleExplain.stats.totalLines.toLocaleString())
                      .replace("{net}", ruleExplain.stats.networkRules.toLocaleString())
                      .replace("{cos}", ruleExplain.stats.cosmeticRules.toLocaleString())
                      .replace("{skip}", ruleExplain.stats.skippedRules.toLocaleString())}
                  </div>

                  <div className="row-title" style={{ fontSize: 12.5, marginTop: 4 }}>
                    {dict.ruleExplain.sourcesTitle}
                  </div>
                  {ruleExplain.sources.length === 0 ? (
                    <div className="row-desc">{dict.ruleExplain.sourcesEmpty}</div>
                  ) : (
                    ruleExplain.sources.map((src, idx) => (
                      <div
                        key={`${src.name}-${idx}`}
                        style={{
                          padding: "8px 10px",
                          borderRadius: "var(--radius-md)",
                          background: "var(--bg-hover)",
                        }}
                      >
                        <div className="inline-row" style={{ gap: 8, flexWrap: "wrap" }}>
                          <span className="row-title" style={{ fontSize: 12.5 }}>
                            {src.name}
                          </span>
                          {src.isPrivacy && (
                            <span className="badge badge-modified">
                              {dict.ruleExplain.privacyBadge}
                            </span>
                          )}
                          <span
                            className="mono"
                            style={{ marginLeft: "auto", fontSize: 11.5, color: "var(--text-muted)" }}
                          >
                            {dict.ruleExplain.sourceMeta
                              .replace("{net}", src.networkRules.toLocaleString())
                              .replace("{cos}", src.cosmeticRules.toLocaleString())
                              .replace("{invalid}", src.invalidRules.toLocaleString())}
                          </span>
                        </div>
                        {src.invalidSamples.length > 0 ? (
                          <div style={{ marginTop: 5 }}>
                            <div className="row-desc" style={{ fontSize: 11.5 }}>
                              {dict.ruleExplain.invalidSamples}
                            </div>
                            <div
                              className="mono"
                              style={{
                                fontSize: 11,
                                color: "var(--text-muted)",
                                marginTop: 3,
                                wordBreak: "break-all",
                              }}
                            >
                              {src.invalidSamples.slice(0, 5).map((line, i) => (
                                <div key={i}>{line}</div>
                              ))}
                            </div>
                          </div>
                        ) : (
                          <div className="row-desc" style={{ fontSize: 11.5, marginTop: 4 }}>
                            {dict.ruleExplain.noInvalid}
                          </div>
                        )}
                      </div>
                    ))
                  )}

                  <div className="row-title" style={{ fontSize: 12.5, marginTop: 6 }}>
                    {dict.ruleExplain.historyTitle}
                  </div>
                  {ruleExplain.history.length === 0 ? (
                    <div className="row-desc">{dict.ruleExplain.historyEmpty}</div>
                  ) : (
                    ruleExplain.history.slice(0, 8).map((entry, idx) => (
                      <div
                        key={`${entry.subscriptionId}-${entry.updatedAt}-${idx}`}
                        style={{
                          padding: "8px 10px",
                          borderRadius: "var(--radius-md)",
                          background: "var(--bg-hover)",
                        }}
                      >
                        <div className="inline-row" style={{ gap: 8, flexWrap: "wrap" }}>
                          <span className="row-title" style={{ fontSize: 12.5 }}>
                            {entry.name}
                          </span>
                          <span
                            className="badge"
                            style={{
                              color: entry.ok ? "var(--accent)" : "var(--danger)",
                              borderColor: entry.ok ? "var(--accent)" : "var(--danger)",
                            }}
                          >
                            {entry.ok
                              ? dict.ruleExplain.historyOk
                              : dict.ruleExplain.historyFailed}
                          </span>
                          <span
                            className="mono"
                            style={{ marginLeft: "auto", fontSize: 11, color: "var(--text-muted)" }}
                          >
                            {new Date(entry.updatedAt).toLocaleString()}
                          </span>
                        </div>
                        <div className="row-desc" style={{ fontSize: 11.5, marginTop: 4 }}>
                          {dict.ruleExplain.historyMeta
                            .replace("{before}", String(entry.beforeRules))
                            .replace("{after}", String(entry.afterRules))
                            .replace("{added}", String(entry.addedRules))
                            .replace("{removed}", String(entry.removedRules))}
                        </div>
                        {entry.error && (
                          <div
                            className="row-desc"
                            style={{ fontSize: 11.5, color: "var(--danger)", marginTop: 3 }}
                          >
                            {entry.error}
                          </div>
                        )}
                        {entry.addedSamples.length > 0 && (
                          <div style={{ marginTop: 4 }}>
                            <div className="row-desc" style={{ fontSize: 11.5 }}>
                              {dict.ruleExplain.addedSamples}
                            </div>
                            <div
                              className="mono"
                              style={{
                                fontSize: 11,
                                color: "var(--text-muted)",
                                wordBreak: "break-all",
                              }}
                            >
                              {entry.addedSamples.slice(0, 3).map((line, i) => (
                                <div key={i}>{line}</div>
                              ))}
                            </div>
                          </div>
                        )}
                        {entry.removedSamples.length > 0 && (
                          <div style={{ marginTop: 4 }}>
                            <div className="row-desc" style={{ fontSize: 11.5 }}>
                              {dict.ruleExplain.removedSamples}
                            </div>
                            <div
                              className="mono"
                              style={{
                                fontSize: 11,
                                color: "var(--text-muted)",
                                wordBreak: "break-all",
                              }}
                            >
                              {entry.removedSamples.slice(0, 3).map((line, i) => (
                                <div key={i}>{line}</div>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    ))
                  )}
                </div>
              )}
            </div>
  );
}
