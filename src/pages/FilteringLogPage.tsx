import { useEffect, useMemo, useRef, useState } from "react";
import { Pause, Play, Search, Trash2, ScrollText, ChevronLeft } from "lucide-react";
import type { Dict } from "../i18n/zh-CN";
import type { FilterLogEvent } from "../types/ipc";
import { RequestDetailDialog } from "../components/RequestDetailDialog";
import {
  setFilterLogsPaused,
  useFilterLogs,
  useFilterLogsPaused,
} from "../store/filterLogStore";

interface FilteringLogPageProps {
  dict: Dict;
  onClear: () => void;
  onQuickRule: (rule: string, comment?: string) => void;
  onBack?: () => void;
}

type LogFilter = "all" | "blocked" | "allowed" | "modified" | "threat" | "dns";

const ROW_HEIGHT = 36;
const OVERSCAN = 12;

export function FilteringLogPage({
  dict,
  onClear,
  onQuickRule,
  onBack,
}: FilteringLogPageProps) {
  const logs = useFilterLogs();
  const paused = useFilterLogsPaused();
  const [filter, setFilter] = useState<LogFilter>("all");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<FilterLogEvent | null>(null);
  const scrollContainerRef = useRef<HTMLDivElement | null>(null);
  const scrollRafRef = useRef<number | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(560);

  useEffect(() => {
    const el = scrollContainerRef.current;
    if (!el) return;
    setViewportHeight(el.clientHeight || 560);
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver((entries) => {
      const h = entries[0]?.contentRect.height;
      if (h && h > 0) setViewportHeight(h);
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    return () => {
      if (scrollRafRef.current !== null) {
        cancelAnimationFrame(scrollRafRef.current);
      }
    };
  }, []);

  const visibleLogs = useMemo(() => {
    const q = search.trim().toLowerCase();
    return logs.filter((item) => {
      if (filter === "dns" && item.requestType !== "dns") return false;
      if (filter !== "all" && filter !== "dns" && item.status !== filter) return false;
      if (!q) return true;
      return (
        item.url.toLowerCase().includes(q) ||
        item.domain.toLowerCase().includes(q) ||
        item.appName.toLowerCase().includes(q) ||
        (item.rule ?? "").toLowerCase().includes(q) ||
        item.company.toLowerCase().includes(q)
      );
    });
  }, [logs, filter, search]);

  useEffect(() => {
    const el = scrollContainerRef.current;
    if (!el) return;
    const maxScroll = Math.max(0, visibleLogs.length * ROW_HEIGHT - viewportHeight);
    if (el.scrollTop > maxScroll) {
      el.scrollTop = 0;
      setScrollTop(0);
    }
  }, [filter, search, visibleLogs.length, viewportHeight]);

  const handleScroll = () => {
    if (scrollRafRef.current !== null) return;
    scrollRafRef.current = requestAnimationFrame(() => {
      scrollRafRef.current = null;
      const el = scrollContainerRef.current;
      if (el) setScrollTop(el.scrollTop);
    });
  };

  const totalRows = visibleLogs.length;
  const startIndex = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
  const endIndex = Math.min(
    totalRows,
    Math.ceil((scrollTop + viewportHeight) / ROW_HEIGHT) + OVERSCAN
  );
  const topSpacerHeight = startIndex * ROW_HEIGHT;
  const bottomSpacerHeight = Math.max(0, (totalRows - endIndex) * ROW_HEIGHT);
  const renderedRows = visibleLogs.slice(startIndex, endIndex);

  const statusBadge = (item: FilterLogEvent) => {
    if (item.status === "blocked") {
      return <span className="badge badge-blocked">{dict.log.blocked}</span>;
    }
    if (item.status === "threat") {
      return <span className="badge badge-threat">{dict.log.threat}</span>;
    }
    if (item.status === "modified") {
      return <span className="badge badge-modified">{dict.log.modified}</span>;
    }
    if (item.status === "bypassed") {
      return <span className="badge badge-bypassed">{dict.log.bypassed}</span>;
    }
    return <span className="badge badge-allowed">{dict.log.allowed}</span>;
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "calc(100vh - 72px)" }}>
      {onBack && (
        <button type="button" className="subpage-back" onClick={onBack} style={{ alignSelf: "flex-start" }}>
          <ChevronLeft size={15} />
          <span>{dict.stats.title}</span>
        </button>
      )}
      <div className="page-header" style={{ marginBottom: 12 }}>
        <div>
          <h1 className="page-title">{dict.log.title}</h1>
          <p className="page-subtitle">{dict.log.subtitle}</p>
        </div>
        <div className="inline-row">
          <button
            type="button"
            className={`btn btn-sm${paused ? " btn-primary" : ""}`}
            onClick={() => setFilterLogsPaused(!paused)}
          >
            {paused ? <Play size={14} /> : <Pause size={14} />}
            {paused ? dict.log.resume : dict.log.pause}
          </button>
          <button type="button" className="btn btn-sm" onClick={onClear}>
            <Trash2 size={14} />
            {dict.log.clear}
          </button>
        </div>
      </div>

      <div className="inline-row" style={{ gap: 8, marginBottom: 12, flexWrap: "wrap" }}>
        <div style={{ position: "relative", minWidth: 240, flex: 1, maxWidth: 340 }}>
          <Search
            size={14}
            style={{
              position: "absolute",
              left: 10,
              top: "50%",
              transform: "translateY(-50%)",
              color: "var(--text-muted)",
            }}
          />
          <input
            type="text"
            className="input"
            style={{ width: "100%", paddingLeft: 32 }}
            placeholder={dict.log.search}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        {(
          [
            ["all", dict.log.all],
            ["blocked", dict.log.blocked],
            ["modified", dict.log.modified],
            ["allowed", dict.log.allowed],
            ["threat", dict.log.threat],
            ["dns", dict.log.dns],
          ] as Array<[LogFilter, string]>
        ).map(([k, label]) => (
          <button
            key={k}
            type="button"
            className={`filter-pill${filter === k ? " active" : ""}`}
            onClick={() => setFilter(k)}
          >
            {label}
          </button>
        ))}

        <div className="spacer" />
        <span className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
          {visibleLogs.length} entries
        </span>
      </div>

      <div
        ref={scrollContainerRef}
        className="table-scroll"
        style={{ flex: 1, minHeight: 0 }}
        onScroll={handleScroll}
      >
        {visibleLogs.length === 0 ? (
          <div className="empty-state">
            <ScrollText size={30} style={{ opacity: 0.4 }} />
            <p>{dict.log.empty}</p>
          </div>
        ) : (
          <table className="data-table log-table">
            <thead>
              <tr>
                <th>{dict.log.cols.time}</th>
                <th>{dict.log.cols.status}</th>
                <th>{dict.log.cols.proto}</th>
                <th>{dict.log.cols.target}</th>
                <th>{dict.log.cols.type}</th>
                <th>{dict.log.cols.app}</th>
                <th>{dict.log.cols.rule}</th>
                <th>{dict.log.cols.duration}</th>
              </tr>
            </thead>
            <tbody>
              {topSpacerHeight > 0 && (
                <tr className="virtual-spacer" aria-hidden="true">
                  <td colSpan={8} style={{ height: topSpacerHeight }} />
                </tr>
              )}
              {renderedRows.map((item) => (
                <tr key={item.id} onClick={() => setSelected(item)}>
                  <td className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                    {new Date(item.timestampMs).toLocaleTimeString()}
                  </td>
                  <td>{statusBadge(item)}</td>
                  <td>
                    <span className={item.requestType === "dns" ? "badge badge-dns" : "mono"} style={{ fontSize: 11 }}>
                      {item.protocol}
                    </span>
                  </td>
                  <td className="mono truncate" title={item.url}>
                    {item.url.replace(/^https?:\/\//, "")}
                  </td>
                  <td className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
                    {item.requestType}
                  </td>
                  <td style={{ fontSize: 12, maxWidth: 120 }} className="truncate">
                    {item.appName}
                  </td>
                  <td
                    className="mono truncate"
                    style={{ fontSize: 11.5, maxWidth: 180, color: item.rule ? "var(--danger)" : "var(--text-muted)" }}
                    title={item.rule ?? ""}
                  >
                    {item.rule ?? (item.stealthActions[0] ?? "—")}
                  </td>
                  <td className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                    {item.durationMs}ms
                  </td>
                </tr>
              ))}
              {bottomSpacerHeight > 0 && (
                <tr className="virtual-spacer" aria-hidden="true">
                  <td colSpan={8} style={{ height: bottomSpacerHeight }} />
                </tr>
              )}
            </tbody>
          </table>
        )}
      </div>

      <RequestDetailDialog
        entry={selected}
        onClose={() => setSelected(null)}
        onQuickRule={onQuickRule}
        dict={dict}
      />
    </div>
  );
}
