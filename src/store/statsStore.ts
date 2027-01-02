import { useSyncExternalStore } from "react";
import type { StatisticsBundle } from "../types/ipc";

/**
 * Live 24h statistics pushed by the backend `stats-tick` event. Kept outside
 * the main dashboard state so a statistics tick only re-renders HomePage
 * (the sole consumer) instead of the whole application tree.
 */
let liveStats: StatisticsBundle | null = null;
const listeners = new Set<() => void>();

function emit() {
  for (const listener of listeners) listener();
}

export function subscribeLiveStats(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function getLiveStats(): StatisticsBundle | null {
  return liveStats;
}

export function publishLiveStats(next: StatisticsBundle) {
  if (next === liveStats) return;
  liveStats = next;
  emit();
}

export function useLiveStats(): StatisticsBundle | null {
  return useSyncExternalStore(subscribeLiveStats, getLiveStats, getLiveStats);
}
