import { useSyncExternalStore } from "react";
import type { FilterLogEvent } from "../types/ipc";

/**
 * High-frequency filtering log stream kept outside React state in App.
 * Only FilteringLogPage subscribes, so incoming log batches no longer
 * re-render the entire application shell and every active page.
 */
let logs: FilterLogEvent[] = [];
let paused = false;
const listeners = new Set<() => void>();

function emit() {
  for (const listener of listeners) listener();
}

export function subscribeFilterLogs(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function getFilterLogs(): FilterLogEvent[] {
  return logs;
}

export function getFilterLogsPaused(): boolean {
  return paused;
}

export function replaceFilterLogs(next: FilterLogEvent[]) {
  logs = next;
  emit();
}

export function appendFilterLogBatch(incoming: FilterLogEvent[]) {
  if (paused || !incoming || incoming.length === 0) return;
  const merged = [...[...incoming].reverse(), ...logs];
  logs = merged.length > 2000 ? merged.slice(0, 2000) : merged;
  emit();
}

export function clearStoredFilterLogs() {
  logs = [];
  emit();
}

export function setFilterLogsPaused(next: boolean) {
  if (paused === next) return;
  paused = next;
  emit();
}

export function useFilterLogs(): FilterLogEvent[] {
  return useSyncExternalStore(subscribeFilterLogs, getFilterLogs, getFilterLogs);
}

export function useFilterLogsPaused(): boolean {
  return useSyncExternalStore(
    subscribeFilterLogs,
    getFilterLogsPaused,
    getFilterLogsPaused
  );
}
