import { compileFilterText, parseCosmeticRule } from "../shared/adblockParser";
import { lookupCompany } from "../shared/companyDb";
import {
  buildCosmeticIndexFromTexts,
  lookupHostInCosmeticIndex,
  type CompiledSubCosmeticIndex,
} from "../shared/cosmeticIndex";
import { executeScriptletsInMainWorld, normalizeScriptletName } from "../shared/scriptlets";
import {
  clearLogs,
  defaultSettings,
  emptyDesktopState,
  emptyStats,
  getDesktopState,
  getLogs,
  getSettings,
  getStats,
  getTabStats,
  incrementTabStat,
  isDomainAllowlisted,
  pushLog,
  resetTabStat,
  saveDesktopState,
  saveSettings,
  saveStats,
} from "../shared/storage";
import type { DesktopBridgeState, ExtensionSettings, RuntimeMessage } from "../shared/types";
import {
  openDesktopPage,
  probeDesktopStatus,
  pushDesktopRuleDetailed,
  setDesktopAllowlistDetailed,
  setDesktopProtectionDetailed,
  syncWithDesktopApiDetailed,
  type BridgeStatusApiResponse,
} from "./desktopBridge";
import {
  addSessionBypass,
  cleanupExpiredBypasses,
  syncDynamicRules,
  syncRulesets,
} from "./dnrManager";
import { isUserScriptsAvailable, syncUserScripts } from "./userScriptsManager";

const SUB_TEXT_KEY = "rg_sub_texts";
const PENDING_DESKTOP_SYNC_KEY = "rg_pending_desktop_sync";

let desktopOpChain: Promise<void> = Promise.resolve();

function withDesktopLock<T>(fn: () => Promise<T>): Promise<T> {
  const run = desktopOpChain.then(fn, fn);
  desktopOpChain = run.then(
    () => {},
    () => {}
  );
  return run;
}

async function getPendingDesktopSync(): Promise<boolean> {
  try {
    const res = await chrome.storage.local.get(PENDING_DESKTOP_SYNC_KEY);
    return Boolean(res[PENDING_DESKTOP_SYNC_KEY]);
  } catch {
    return false;
  }
}

async function setPendingDesktopSync(pending: boolean): Promise<void> {
  try {
    await chrome.storage.local.set({ [PENDING_DESKTOP_SYNC_KEY]: pending });
  } catch {
    // ignore storage errors
  }
}

function normalizeAllowlistDomain(raw: string): string {
  let cur = raw.trim();
  while (true) {
    const next = cur.replace(/^(?:\*\.|\.)+/, "").replace(/\.+$/, "");
    if (next.length === cur.length) {
      const normalized = next.toLowerCase();
      return normalized === "*" ? "" : normalized;
    }
    cur = next;
  }
}

const HAS_ACTION_COUNT_BADGE =
  typeof chrome.declarativeNetRequest.setExtensionActionOptions === "function";

let subTextsVersion = 0;
let cachedSubCosmeticIndex: { key: string; index: CompiledSubCosmeticIndex } | null = null;

async function getStoredSubTexts(): Promise<Record<string, string>> {
  const res = await chrome.storage.local.get(SUB_TEXT_KEY);
  return (res[SUB_TEXT_KEY] as Record<string, string> | undefined) ?? {};
}

async function saveStoredSubTexts(map: Record<string, string>): Promise<void> {
  await chrome.storage.local.set({ [SUB_TEXT_KEY]: map });
  subTextsVersion++;
  cachedSubCosmeticIndex = null;
}

async function getSubCosmeticIndex(
  settings: ExtensionSettings
): Promise<CompiledSubCosmeticIndex | null> {
  const enabledSubs = settings.subscriptions.filter((s) => s.enabled);
  if (enabledSubs.length === 0) return null;
  const cacheKey = `${subTextsVersion}|${enabledSubs.map((s) => `${s.id}:${s.lastUpdated ?? ""}`).join(",")}`;
  if (cachedSubCosmeticIndex?.key === cacheKey) {
    return cachedSubCosmeticIndex.index;
  }
  const subTexts = await getStoredSubTexts();
  const texts: string[] = [];
  for (const sub of enabledSubs) {
    const text = subTexts[sub.id];
    if (typeof text === "string" && text) texts.push(text);
  }
  const index = buildCosmeticIndexFromTexts(texts);
  cachedSubCosmeticIndex = { key: cacheKey, index };
  return index;
}

function makeIconPaths(active: boolean): Record<string, string> {
  return active
    ? {
        "16": "icons/icon-16.png",
        "32": "icons/icon-32.png",
        "48": "icons/icon-48.png",
        "128": "icons/icon-128.png",
      }
    : {
        "16": "icons/icon-paused-16.png",
        "32": "icons/icon-paused-32.png",
        "48": "icons/icon-paused-48.png",
        "128": "icons/icon-paused-128.png",
      };
}

async function syncTabBadge(tabId: number, count: number, showBadge: boolean): Promise<void> {
  if (HAS_ACTION_COUNT_BADGE || tabId < 0) return;
  try {
    const text = showBadge && count > 0 ? (count > 999 ? "999+" : String(count)) : "";
    await chrome.action.setBadgeText({ tabId, text });
    if (text) {
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#4e9f60" });
    }
  } catch {
    // ignore closed/invalid tab errors
  }
}

async function updateTabIcon(tabId?: number, url?: string): Promise<void> {
  try {
    const [settings, desktopState] = await Promise.all([getSettings(), getDesktopState()]);
    const isIntegrated = settings.desktop.mode === "auto" && desktopState.connected;
    let active = isIntegrated ? desktopState.protectionEnabled : settings.protectionEnabled;
    if (active && url && /^https?:\/\//i.test(url)) {
      const host = new URL(url).hostname;
      if (isDomainAllowlisted(host, settings)) active = false;
    }
    const target: chrome.action.TabIconDetails = {
      path: makeIconPaths(active),
      ...(tabId !== undefined && tabId >= 0 ? { tabId } : {}),
    };
    await chrome.action.setIcon(target);
  } catch {
    // ignore invalid tab errors
  }
}

function statusResponseToState(
  resp: BridgeStatusApiResponse,
  lastSyncMs: number | null,
  autoMode: boolean
): DesktopBridgeState {
  // Older desktops do not report the live Windows proxy route.
  const managingNetwork = autoMode && resp.online && resp.protectionEnabled &&
    (resp.managingNetwork ?? true);
  return {
    connected: resp.online,
    managingNetwork,
    lastCheckedMs: Date.now(),
    lastSyncMs,
    version: resp.version,
    bridgePort: resp.bridgePort,
    protectionEnabled: resp.protectionEnabled,
    chainedUpstream: resp.chainedUpstream ?? null,
    totalAdRules: resp.totalAdRules,
    totalDnsRules: resp.totalDnsRules,
    userRulesCount: resp.userRulesCount,
    allowlistCount: resp.allowlistCount,
    siteAllowlisted: resp.siteAllowlisted,
    stats24h: resp.stats24h,
  };
}

function mergeDesktopSyncIntoSettings(
  settings: ExtensionSettings,
  remoteRules: Array<{ id?: string; rule: string; enabled: boolean; comment?: string | null }>,
  remoteAllowlist: string[]
): { changed: boolean; addedExtRules: number; addedExtAllowlist: number } {
  let addedExtRules = 0;
  let addedExtAllowlist = 0;
  const usedIds = new Set(settings.userRules.map((cur) => cur.id.trim()));
  const seenRules = new Set(settings.userRules.map((cur) => cur.rule.trim()));
  const seenDomains = new Set(settings.allowlist.map(normalizeAllowlistDomain));
  if (Array.isArray(remoteRules)) {
    for (const r of remoteRules) {
      const clean = (r?.rule || "").trim();
      if (!clean) continue;
      if (!seenRules.has(clean)) {
        seenRules.add(clean);
        const candidateId = r.id && r.id.trim() ? r.id.trim() : "";
        let finalId = candidateId && !usedIds.has(candidateId) ? candidateId : `desk-${Date.now()}-${addedExtRules}`;
        while (usedIds.has(finalId)) {
          finalId = `${finalId}-${Math.random().toString(36).slice(2, 6)}`;
        }
        usedIds.add(finalId);
        settings.userRules.push({
          id: finalId,
          rule: clean,
          enabled: r.enabled !== false,
          comment: r.comment ?? undefined,
        });
        addedExtRules++;
      }
    }
  }
  if (Array.isArray(remoteAllowlist)) {
    for (const raw of remoteAllowlist) {
      if (typeof raw !== "string") continue;
      const dom = normalizeAllowlistDomain(raw);
      if (!dom) continue;
      if (!seenDomains.has(dom)) {
        seenDomains.add(dom);
        settings.allowlist.push(dom);
        addedExtAllowlist++;
      }
    }
  }
  return {
    changed: addedExtRules > 0 || addedExtAllowlist > 0,
    addedExtRules,
    addedExtAllowlist,
  };
}

async function markDesktopOfflineLocked(
  settings: ExtensionSettings,
  prevDesktop: DesktopBridgeState,
  opts?: { deferFullSync?: boolean }
): Promise<DesktopBridgeState> {
  const off: DesktopBridgeState = {
    ...emptyDesktopState(settings.desktop.bridgePort),
    lastCheckedMs: Date.now(),
    lastSyncMs: prevDesktop.lastSyncMs,
  };
  await saveDesktopState(off);
  if (!opts?.deferFullSync) {
    if (prevDesktop.managingNetwork) {
      await fullSync(settings, false);
    } else if (prevDesktop.connected) {
      await updateTabIcon();
    }
  }
  return off;
}

async function performBidirectionalSyncLocked(opts?: {
  deferFullSync?: boolean;
}): Promise<{
  ok: boolean;
  reachable: boolean;
  changed: boolean;
  settings: ExtensionSettings;
  desktopState: DesktopBridgeState;
  summary: {
    addedToDesktopRules: number;
    addedToDesktopAllowlist: number;
    addedToExtRules: number;
    addedToExtAllowlist: number;
  };
}> {
  const snapshot = await getSettings();
  const prevDesktop = await getDesktopState(snapshot.desktop.bridgePort);
  const apiRes = await syncWithDesktopApiDetailed(
    snapshot.desktop.bridgePort,
    snapshot.desktop.mode,
    snapshot.userRules,
    snapshot.allowlist
  );
  const latestSettings = await getSettings();
  const res = apiRes.data;
  if (!apiRes.ok || !res || !res.ok) {
    let nextDesktop = prevDesktop;
    if (latestSettings.desktop.mode === "auto") {
      await setPendingDesktopSync(true);
      if (!apiRes.reachable && prevDesktop.connected) {
        nextDesktop = await markDesktopOfflineLocked(latestSettings, prevDesktop, {
          deferFullSync: opts?.deferFullSync,
        });
      }
    }
    return {
      ok: false,
      reachable: apiRes.reachable,
      changed: false,
      settings: latestSettings,
      desktopState: nextDesktop,
      summary: {
        addedToDesktopRules: 0,
        addedToDesktopAllowlist: 0,
        addedToExtRules: 0,
        addedToExtAllowlist: 0,
      },
    };
  }
  const remoteRules = Array.isArray(res.userRules) ? res.userRules : [];
  const remoteAllowlist = Array.isArray(res.allowlist) ? res.allowlist : [];
  const merged = mergeDesktopSyncIntoSettings(latestSettings, remoteRules, remoteAllowlist);
  if (merged.changed) {
    await saveSettings(latestSettings);
  }
  await setPendingDesktopSync(false);
  const isAutoMode = latestSettings.desktop.mode === "auto";
  const nextDesktop: DesktopBridgeState = {
    ...(isAutoMode ? prevDesktop : emptyDesktopState(latestSettings.desktop.bridgePort)),
    connected: isAutoMode,
    managingNetwork: isAutoMode ? prevDesktop.managingNetwork : false,
    lastCheckedMs: Date.now(),
    lastSyncMs: res.syncedAtMs || Date.now(),
    userRulesCount: remoteRules.length,
    allowlistCount: remoteAllowlist.length,
  };
  await saveDesktopState(nextDesktop);
  if (merged.changed && !opts?.deferFullSync) {
    await fullSync(latestSettings, nextDesktop.managingNetwork);
  }
  return {
    ok: true,
    reachable: true,
    changed: merged.changed,
    settings: latestSettings,
    desktopState: nextDesktop,
    summary: {
      addedToDesktopRules: res.addedToDesktopRules ?? 0,
      addedToDesktopAllowlist: res.addedToDesktopAllowlist ?? 0,
      addedToExtRules: merged.addedExtRules,
      addedToExtAllowlist: merged.addedExtAllowlist,
    },
  };
}

async function refreshDesktopAndReconcileLocked(opts?: {
  domain?: string;
  force?: boolean;
  autoSyncOnConnect?: boolean;
  forceFullSync?: boolean;
}): Promise<DesktopBridgeState> {
  const settings = await getSettings();
  const prev = await getDesktopState(settings.desktop.bridgePort);
  if (settings.desktop.mode === "standalone") {
    const off = await markDesktopOfflineLocked(settings, prev, { deferFullSync: true });
    if (opts?.forceFullSync || prev.managingNetwork) {
      await fullSync(settings, false);
    } else if (prev.connected) {
      await updateTabIcon();
    }
    return off;
  }

  const elapsed = Date.now() - prev.lastCheckedMs;
  if (!opts?.force && elapsed >= 0 && elapsed < 8000) {
    if (opts?.forceFullSync) {
      await fullSync(settings, prev.managingNetwork);
    }
    return prev;
  }

  const resp = await probeDesktopStatus(
    settings.desktop.bridgePort,
    settings.desktop.mode,
    opts?.domain
  );
  const latestSettings = await getSettings();
  if (latestSettings.desktop.mode === "standalone") {
    const off = await markDesktopOfflineLocked(latestSettings, prev, { deferFullSync: true });
    if (opts?.forceFullSync || prev.managingNetwork) {
      await fullSync(latestSettings, false);
    } else if (prev.connected) {
      await updateTabIcon();
    }
    return off;
  }

  if (!resp || !resp.online) {
    const off = await markDesktopOfflineLocked(latestSettings, prev, { deferFullSync: true });
    if (opts?.forceFullSync || prev.managingNetwork) {
      await fullSync(latestSettings, false);
    } else if (prev.connected) {
      await updateTabIcon();
    }
    return off;
  }

  let next = statusResponseToState(resp, prev.lastSyncMs, true);
  await saveDesktopState(next);

  let syncChanged = false;
  const pendingSync = await getPendingDesktopSync();
  const shouldAutoSync =
    latestSettings.desktop.autoSyncRules &&
    opts?.autoSyncOnConnect !== false &&
    (!prev.connected || pendingSync);

  if (shouldAutoSync) {
    const synced = await performBidirectionalSyncLocked({ deferFullSync: true });
    if (synced.ok) {
      syncChanged = synced.changed;
      next = {
        ...next,
        lastCheckedMs: synced.desktopState.lastCheckedMs,
        lastSyncMs: synced.desktopState.lastSyncMs,
        userRulesCount: synced.desktopState.userRulesCount,
        allowlistCount: synced.desktopState.allowlistCount,
      };
      if (opts?.domain && synced.summary.addedToDesktopAllowlist > 0) {
        const postSyncResp = await probeDesktopStatus(
          latestSettings.desktop.bridgePort,
          latestSettings.desktop.mode,
          opts.domain
        );
        if (postSyncResp?.online) {
          next = statusResponseToState(postSyncResp, synced.desktopState.lastSyncMs, true);
        }
      }
      await saveDesktopState(next);
    } else if (!synced.reachable) {
      const postFailSettings = await getSettings();
      const off = await markDesktopOfflineLocked(postFailSettings, prev, { deferFullSync: true });
      if (opts?.forceFullSync || prev.managingNetwork) {
        await fullSync(postFailSettings, false);
      } else if (prev.connected) {
        await updateTabIcon();
      }
      return off;
    }
  }

  const finalSettings = await getSettings();
  if (
    opts?.forceFullSync ||
    syncChanged ||
    prev.managingNetwork !== next.managingNetwork ||
    prev.protectionEnabled !== next.protectionEnabled
  ) {
    await fullSync(finalSettings, next.managingNetwork);
  } else if (prev.connected !== next.connected) {
    await updateTabIcon();
  }
  return next;
}

async function refreshDesktopAndReconcile(
  _settings?: ExtensionSettings,
  opts?: {
    domain?: string;
    force?: boolean;
    autoSyncOnConnect?: boolean;
    forceFullSync?: boolean;
  }
): Promise<DesktopBridgeState> {
  return withDesktopLock(() => refreshDesktopAndReconcileLocked(opts));
}

async function pushRuleToDesktopLocked(
  settings: ExtensionSettings,
  rule: string,
  comment?: string
): Promise<{ desktopState: DesktopBridgeState; ranFullSync: boolean }> {
  let desktopState = await getDesktopState(settings.desktop.bridgePort);
  let ranFullSync = false;
  if (settings.desktop.mode === "auto") {
    if (desktopState.connected) {
      const res = await pushDesktopRuleDetailed(
        settings.desktop.bridgePort,
        settings.desktop.mode,
        rule,
        comment
      );
      if (res.ok && res.data?.ok) {
        desktopState = {
          ...desktopState,
          lastCheckedMs: Date.now(),
          userRulesCount: res.data.totalUserRules,
        };
        await saveDesktopState(desktopState);
      } else {
        await setPendingDesktopSync(true);
        if (!res.reachable) {
          const wasManaging = desktopState.managingNetwork;
          desktopState = await markDesktopOfflineLocked(settings, desktopState);
          ranFullSync = wasManaging;
        }
      }
    } else {
      await setPendingDesktopSync(true);
    }
  }
  return { desktopState, ranFullSync };
}

async function toggleSiteAllowlistLocked(
  rawDomain: string,
  allowlisted: boolean
): Promise<{ settings: ExtensionSettings; desktopState: DesktopBridgeState }> {
  const domain = normalizeAllowlistDomain(rawDomain);
  const settings = await getSettings();
  if (domain) {
    if (!allowlisted) {
      settings.allowlist = settings.allowlist.filter(
        (d) => normalizeAllowlistDomain(d) !== domain
      );
    } else if (!settings.allowlist.some((d) => normalizeAllowlistDomain(d) === domain)) {
      settings.allowlist.push(domain);
    }
    await saveSettings(settings);
  }
  let desktopState = await getDesktopState(settings.desktop.bridgePort);
  if (domain && settings.desktop.mode === "auto") {
    if (desktopState.connected) {
      const allowRes = await setDesktopAllowlistDetailed(
        settings.desktop.bridgePort,
        settings.desktop.mode,
        domain,
        allowlisted
      );
      if (allowRes.ok && allowRes.data?.ok) {
        desktopState = {
          ...desktopState,
          lastCheckedMs: Date.now(),
          siteAllowlisted: allowRes.data.siteAllowlisted,
          allowlistCount: allowRes.data.allowlist.length,
        };
        await saveDesktopState(desktopState);
      } else {
        if (allowlisted) {
          await setPendingDesktopSync(true);
        }
        if (!allowRes.reachable) {
          desktopState = await markDesktopOfflineLocked(settings, desktopState, {
            deferFullSync: true,
          });
        }
      }
    } else if (allowlisted) {
      await setPendingDesktopSync(true);
    }
  }
  await fullSync(settings, desktopState.managingNetwork);
  return { settings, desktopState };
}

async function createContextMenus(): Promise<void> {
  try {
    await chrome.contextMenus.removeAll();
    chrome.contextMenus.create({
      id: "rg-pick",
      title: "AdGod: 屏蔽此页面广告（元素选择器）",
      contexts: ["page"],
    });
    chrome.contextMenus.create({
      id: "rg-block-target",
      title: "AdGod: 屏蔽此链接/图片地址",
      contexts: ["link", "image", "video", "audio"],
    });
    chrome.contextMenus.create({
      id: "rg-toggle-site",
      title: "AdGod: 在此网站暂停 / 恢复保护",
      contexts: ["page"],
    });
    chrome.contextMenus.create({
      id: "rg-open-log",
      title: "AdGod: 打开实时过滤日志",
      contexts: ["page", "action"],
    });
  } catch (err) {
    console.warn("[AdGod] contextMenus init error:", err);
  }
}

async function notifyTabToast(
  tabId: number,
  text: string,
  kind: "ok" | "err" | "info" = "ok"
): Promise<void> {
  try {
    await chrome.tabs.sendMessage(tabId, { type: "SHOW_TOAST", text, kind });
  } catch {
    try {
      await chrome.action.setBadgeText({ tabId, text: "OK" });
      await chrome.action.setBadgeBackgroundColor({ tabId, color: "#4e9f60" });
    } catch {
      // ignore
    }
  }
}

async function notifyTabRefreshCosmetic(tabId?: number): Promise<void> {
  if (tabId !== undefined && tabId >= 0) {
    try {
      await chrome.tabs.sendMessage(tabId, { type: "REFRESH_COSMETIC" });
    } catch {
      // ignore
    }
    return;
  }
  const tabs = await chrome.tabs.query({ url: ["http://*/*", "https://*/*"] });
  for (const t of tabs) {
    if (t.id !== undefined) {
      try {
        await chrome.tabs.sendMessage(t.id, { type: "REFRESH_COSMETIC" });
      } catch {
        // ignore
      }
    }
  }
}

async function refreshAllSubscriptions(): Promise<ExtensionSettings> {
  const settings = await getSettings();
  const subTexts = await getStoredSubTexts();
  for (const sub of settings.subscriptions) {
    if (!sub.enabled || !/^https?:\/\//i.test(sub.url)) continue;
    try {
      const resp = await fetch(sub.url, { cache: "no-cache" });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const text = await resp.text();
      subTexts[sub.id] = text;
      const compiled = compileFilterText(text, 35000, 14000);
      sub.ruleCount = compiled.dnrRules.length + compiled.cosmeticCount;
      sub.lastUpdated = new Date().toISOString();
      sub.lastError = null;
    } catch (err) {
      sub.lastError = String(err);
    }
  }
  await saveStoredSubTexts(subTexts);
  await saveSettings(settings);
  const desktopState = await getDesktopState(settings.desktop.bridgePort);
  const desktopManaged = settings.desktop.mode === "auto" && desktopState.managingNetwork;
  const networkEnabled = desktopManaged ? false : settings.protectionEnabled;
  await syncDynamicRules(settings, subTexts, networkEnabled);
  await notifyTabRefreshCosmetic();
  return settings;
}

async function recordBlockedEvent(params: {
  tabId: number;
  url: string;
  initiator: string;
  resourceType: string;
  ruleId: number;
  rulesetId: string;
  dedupeWithRecent?: boolean;
}): Promise<void> {
  const { tabId, url, initiator, resourceType, ruleId, rulesetId, dedupeWithRecent } = params;

  if (dedupeWithRecent) {
    const recent = await getLogs();
    const now = Date.now();
    const dup = recent.find(
      (entry) =>
        entry.tabId === tabId &&
        entry.url === url &&
        now - entry.timestampMs < 1500
    );
    if (dup) return;
  }

  let domain = "";
  try {
    domain = new URL(url).hostname;
  } catch {
    domain = url;
  }
  const { company, category } = lookupCompany(domain);
  const isThreat = rulesetId === "ruleset_security";
  const isStealth = rulesetId === "ruleset_stealth";
  const isTracker =
    rulesetId === "ruleset_privacy" ||
    category === "Analytics" ||
    category === "Telemetry";
  const saved = isStealth ? 0 : resourceType === "image" ? 48000 : 28000;

  await pushLog({
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    timestampMs: Date.now(),
    tabId,
    url,
    domain,
    initiator,
    resourceType,
    action: isThreat ? "threat" : isStealth ? "redirected" : "blocked",
    ruleId,
    rulesetId,
    company,
    category,
    bytesSaved: saved,
  });

  if (!isStealth) {
    const [nextTabCount, settings, stats] = await Promise.all([
      incrementTabStat(tabId, saved),
      getSettings(),
      getStats(),
    ]);
    await syncTabBadge(tabId, nextTabCount, settings.general.showBadge);

    stats.totalBlocked++;
    stats.bytesSaved += saved;
    if (isThreat) stats.threatsBlocked++;
    else if (isTracker) stats.trackersBlocked++;
    else stats.adsBlocked++;

    const hour = Math.floor(Date.now() / 3600000);
    let bucket = stats.hourly.find((h) => h.hour === hour);
    if (!bucket) {
      bucket = { hour, ads: 0, trackers: 0, threats: 0, bytesSaved: 0 };
      stats.hourly.push(bucket);
      if (stats.hourly.length > 72) stats.hourly.shift();
    }
    if (isThreat) bucket.threats++;
    else if (isTracker) bucket.trackers++;
    else bucket.ads++;
    bucket.bytesSaved += saved;

    const cEntry = stats.companies[company] ?? {
      company,
      category,
      blocked: 0,
      bytesSaved: 0,
    };
    cEntry.blocked++;
    cEntry.bytesSaved += saved;
    stats.companies[company] = cEntry;

    const dEntry = stats.domains[domain] ?? { domain, blocked: 0, bytesSaved: 0 };
    dEntry.blocked++;
    dEntry.bytesSaved += saved;
    stats.domains[domain] = dEntry;

    await saveStats(stats);
  }
}

async function fullSync(
  settings: ExtensionSettings,
  desktopManagingNetwork?: boolean
): Promise<void> {
  const effectiveDesktopManaged =
    desktopManagingNetwork ??
    (settings.desktop.mode === "auto" && (await getDesktopState(settings.desktop.bridgePort)).managingNetwork);
  const networkEnabled = effectiveDesktopManaged ? false : settings.protectionEnabled;
  const subTexts = await getStoredSubTexts();
  await syncRulesets(settings, networkEnabled);
  await syncDynamicRules(settings, subTexts, networkEnabled);
  if (effectiveDesktopManaged) {
    if (HAS_ACTION_COUNT_BADGE) {
      await chrome.declarativeNetRequest.setExtensionActionOptions({
        displayActionCountAsBadgeText: false,
      });
    } else {
      const tabs = await chrome.tabs.query({});
      for (const t of tabs) {
        if (t.id !== undefined) {
          try {
            await chrome.action.setBadgeText({ tabId: t.id, text: "" });
          } catch {
            // ignore
          }
        }
      }
    }
    try {
      await chrome.action.setBadgeText({ text: settings.general.showBadge ? "PC" : "" });
      await chrome.action.setBadgeBackgroundColor({ color: "#4e9f60" });
    } catch {
      // ignore
    }
  } else if (HAS_ACTION_COUNT_BADGE) {
    await chrome.declarativeNetRequest.setExtensionActionOptions({
      displayActionCountAsBadgeText: settings.general.showBadge,
    });
    try {
      await chrome.action.setBadgeText({ text: "" });
    } catch {
      // ignore
    }
  } else {
    try {
      await chrome.action.setBadgeText({ text: "" });
    } catch {
      // ignore
    }
    const tabs = await chrome.tabs.query({});
    const tabStats = await getTabStats();
    for (const t of tabs) {
      if (t.id !== undefined) {
        const count = tabStats[String(t.id)]?.blocked ?? 0;
        await syncTabBadge(t.id, count, settings.general.showBadge);
      }
    }
  }
  await updateTabIcon();
  await notifyTabRefreshCosmetic();
}

chrome.runtime.onInstalled.addListener(async ({ reason }) => {
  const fresh = reason === chrome.runtime.OnInstalledReason.INSTALL;
  const settings = fresh ? defaultSettings() : await getSettings();
  if (fresh) {
    // Initialize the manifest defaults before menu creation and bridge I/O.
    const initialRules = syncRulesets(settings).catch(error => {
      console.warn('Initial static rules unavailable; retrying during full sync', error);
    });
    await Promise.all([saveSettings(settings), initialRules]);
  }
  await createContextMenus();
  await refreshDesktopAndReconcile(settings, { force: true, forceFullSync: true });
  const latestSettings = await getSettings();
  await syncUserScripts(latestSettings.userScripts);
  await chrome.alarms.create("rg-desktop-heartbeat", { periodInMinutes: 1 });
  await chrome.alarms.create("rg-periodic-update", { periodInMinutes: 720 });
  await chrome.alarms.create("rg-cleanup-bypasses", { periodInMinutes: 5 });
});

chrome.runtime.onStartup.addListener(async () => {
  const settings = await getSettings();
  await createContextMenus();
  await refreshDesktopAndReconcile(settings, { force: true, forceFullSync: true });
  const latestSettings = await getSettings();
  await syncUserScripts(latestSettings.userScripts);
  await chrome.alarms.create("rg-desktop-heartbeat", { periodInMinutes: 1 });
});

chrome.permissions?.onAdded?.addListener(async (perms) => {
  if (perms.permissions?.includes("userScripts")) {
    const settings = await getSettings();
    await syncUserScripts(settings.userScripts);
  }
});

chrome.permissions?.onRemoved?.addListener(async (perms) => {
  if (perms.permissions?.includes("userScripts")) {
    const settings = await getSettings();
    await syncUserScripts(settings.userScripts);
  }
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === "rg-desktop-heartbeat") {
    const settings = await getSettings();
    await refreshDesktopAndReconcile(settings, { force: true });
  } else if (alarm.name === "rg-periodic-update") {
    await refreshAllSubscriptions();
  } else if (alarm.name === "rg-cleanup-bypasses") {
    await cleanupExpiredBypasses();
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const [tab, settings, tabStats] = await Promise.all([
      chrome.tabs.get(tabId),
      getSettings(),
      getTabStats(),
    ]);
    let domain: string | undefined;
    if (tab.url && /^https?:\/\//i.test(tab.url)) {
      domain = new URL(tab.url).hostname.toLowerCase();
    }
    const desktopState = await refreshDesktopAndReconcile(settings, { domain, force: false });
    await updateTabIcon(tabId, tab.url);
    if (!desktopState.managingNetwork) {
      await syncTabBadge(tabId, tabStats[String(tabId)]?.blocked ?? 0, settings.general.showBadge);
    }
  } catch {
    // ignore
  }
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === "loading" && changeInfo.url) {
    await resetTabStat(tabId);
    const settings = await getSettings();
    await syncTabBadge(tabId, 0, settings.general.showBadge);
  }
  if (changeInfo.status === "loading" || changeInfo.url) {
    await updateTabIcon(tabId, changeInfo.url ?? tab.url);
  }
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const tabId = tab?.id;
  if (info.menuItemId === "rg-open-log") {
    await chrome.tabs.create({ url: chrome.runtime.getURL("log/log.html") });
    return;
  }
  if (tabId === undefined) return;

  if (info.menuItemId === "rg-pick") {
    try {
      await chrome.scripting.executeScript({
        target: { tabId },
        files: ["content/element-picker.js"],
      });
    } catch (err) {
      await notifyTabToast(tabId, `无法在此页面启动选择器: ${err}`, "err");
    }
    return;
  }

  if (info.menuItemId === "rg-block-target") {
    const targetUrl = info.srcUrl || info.linkUrl;
    if (!targetUrl) return;
    try {
      const parsed = new URL(targetUrl);
      const rule = `||${parsed.hostname}${parsed.pathname}`;
      await withDesktopLock(async () => {
        const settings = await getSettings();
        if (!settings.userRules.some((r) => r.rule.trim() === rule)) {
          settings.userRules.unshift({
            id: `ur-${Date.now()}`,
            rule,
            enabled: true,
            comment: "Added from context menu",
          });
          await saveSettings(settings);
          const { desktopState, ranFullSync } = await pushRuleToDesktopLocked(
            settings,
            rule,
            "Added from browser context menu"
          );
          if (!ranFullSync && !desktopState.managingNetwork) {
            await syncDynamicRules(settings, await getStoredSubTexts(), settings.protectionEnabled);
          }
        }
      });
      await notifyTabToast(tabId, `AdGod 已添加屏蔽规则: ${parsed.hostname}`, "ok");
    } catch (err) {
      await notifyTabToast(tabId, `添加规则失败: ${err}`, "err");
    }
    return;
  }

  if (info.menuItemId === "rg-toggle-site" && tab?.url && /^https?:\/\//i.test(tab.url)) {
    const host = normalizeAllowlistDomain(new URL(tab.url).hostname);
    if (!host) return;
    let existed = false;
    await withDesktopLock(async () => {
      const settings = await getSettings();
      existed = settings.allowlist.some((d) => normalizeAllowlistDomain(d) === host);
      await toggleSiteAllowlistLocked(host, !existed);
    });
    await updateTabIcon(tabId, tab.url);
    await notifyTabToast(
      tabId,
      existed ? `AdGod 已恢复保护 ${host}` : `AdGod 已在此网站暂停 (${host})`,
      "info"
    );
  }
});

// Track matched DNR rules (Chrome unpacked / Firefox with extensions.dnr.feedback=true)
if (chrome.declarativeNetRequest.onRuleMatchedDebug) {
  chrome.declarativeNetRequest.onRuleMatchedDebug.addListener(async (info) => {
    try {
      await recordBlockedEvent({
        tabId: info.request.tabId,
        url: info.request.url,
        initiator: info.request.initiator ?? "",
        resourceType: info.request.type,
        ruleId: info.rule.ruleId,
        rulesetId: info.rule.rulesetId ?? "dynamic",
      });
    } catch (err) {
      console.warn("[AdGod] onRuleMatchedDebug err:", err);
    }
  });
}

// Firefox MV3 telemetry fallback: DNR blocks surface as NS_ERROR_ABORT on webRequest.onErrorOccurred
if (chrome.webRequest?.onErrorOccurred) {
  chrome.webRequest.onErrorOccurred.addListener(
    async (details) => {
      if (details.error !== "NS_ERROR_ABORT") return;
      try {
        const settings = await getSettings();
        if (!settings.protectionEnabled) return;
        const firefoxDetails = details as chrome.webRequest.OnErrorOccurredDetails & {
          originUrl?: string;
        };
        const initiatorUrl = firefoxDetails.originUrl ?? details.initiator ?? "";
        if (initiatorUrl && /^https?:\/\//i.test(initiatorUrl)) {
          const host = new URL(initiatorUrl).hostname;
          if (isDomainAllowlisted(host, settings)) return;
        }
        await recordBlockedEvent({
          tabId: details.tabId,
          url: details.url,
          initiator: initiatorUrl,
          resourceType: details.type,
          ruleId: 0,
          rulesetId: "dnr-firefox",
          dedupeWithRecent: true,
        });
      } catch {
        // ignore telemetry errors
      }
    },
    { urls: ["http://*/*", "https://*/*"] }
  );
}

chrome.runtime.onMessage.addListener((message: RuntimeMessage, sender, sendResponse) => {
  (async () => {
    try {
      switch (message.type) {
        case "GET_STATE": {
          const [stats, tabStats] = await Promise.all([getStats(), getTabStats()]);
          const desktopState = await refreshDesktopAndReconcile(undefined, {
            domain: message.domain,
            force: true,
          });
          const settings = await getSettings();
          const tabStat =
            message.tabId !== undefined
              ? (tabStats[String(message.tabId)] ?? { blocked: 0, bytesSaved: 0 })
              : { blocked: 0, bytesSaved: 0 };
          sendResponse({
            ok: true,
            settings,
            stats,
            tabStat,
            desktopState,
            userScriptsAvailable: isUserScriptsAvailable(),
          });
          break;
        }
        case "TOGGLE_GLOBAL": {
          const result = await withDesktopLock(async () => {
            const settings = await getSettings();
            let desktopState = await getDesktopState(settings.desktop.bridgePort);
            settings.protectionEnabled = message.enabled;
            await saveSettings(settings);
            if (settings.desktop.mode === "auto" && desktopState.connected) {
              const resp = await setDesktopProtectionDetailed(
                settings.desktop.bridgePort,
                settings.desktop.mode,
                message.enabled
              );
              if (resp.ok && resp.data) {
                desktopState = {
                  ...statusResponseToState(resp.data, desktopState.lastSyncMs, true),
                  siteAllowlisted: desktopState.siteAllowlisted,
                };
                await saveDesktopState(desktopState);
              } else if (!resp.reachable) {
                desktopState = await markDesktopOfflineLocked(settings, desktopState, {
                  deferFullSync: true,
                });
              }
            }
            await fullSync(settings, desktopState.managingNetwork);
            return { settings, desktopState };
          });
          sendResponse({ ok: true, ...result });
          break;
        }
        case "TOGGLE_SITE": {
          const result = await withDesktopLock(() =>
            toggleSiteAllowlistLocked(message.domain, !message.enabled)
          );
          sendResponse({ ok: true, ...result });
          break;
        }
        case "UPDATE_SETTINGS": {
          const result = await withDesktopLock(async () => {
            const prevSettings = await getSettings();
            await saveSettings(message.settings);
            const switchingToAuto =
              prevSettings.desktop.mode === "standalone" &&
              message.settings.desktop.mode === "auto";
            const rulesOrAllowlistShrank =
              message.settings.userRules.length < prevSettings.userRules.length ||
              message.settings.allowlist.length < prevSettings.allowlist.length;
            const desktopState = await refreshDesktopAndReconcileLocked({
              force: true,
              autoSyncOnConnect: switchingToAuto || !rulesOrAllowlistShrank,
              forceFullSync: true,
            });
            const settings = await getSettings();
            return { settings, desktopState };
          });
          sendResponse({ ok: true, ...result });
          break;
        }
        case "ADD_QUICK_RULE": {
          const result = await withDesktopLock(async () => {
            const settings = await getSettings();
            let desktopState = await getDesktopState(settings.desktop.bridgePort);
            const clean = message.rule.trim();
            if (clean && !settings.userRules.some((r) => r.rule.trim() === clean)) {
              settings.userRules.unshift({
                id: `ur-${Date.now()}`,
                rule: clean,
                enabled: true,
                comment: message.comment,
              });
              await saveSettings(settings);
              const pushed = await pushRuleToDesktopLocked(settings, clean, message.comment);
              desktopState = pushed.desktopState;
              if (parseCosmeticRule(clean)) {
                if (!pushed.ranFullSync) {
                  await notifyTabRefreshCosmetic();
                }
              } else if (!pushed.ranFullSync && !desktopState.managingNetwork) {
                await syncDynamicRules(
                  settings,
                  await getStoredSubTexts(),
                  settings.protectionEnabled
                );
              }
            }
            return { settings, desktopState };
          });
          sendResponse({ ok: true, ...result });
          break;
        }
        case "ADD_COSMETIC_RULE": {
          const rule = `${message.domain}##${message.selector}`;
          const result = await withDesktopLock(async () => {
            const settings = await getSettings();
            let desktopState = await getDesktopState(settings.desktop.bridgePort);
            let ranFullSync = false;
            if (!settings.userRules.some((r) => r.rule.trim() === rule)) {
              settings.userRules.unshift({
                id: `cos-${Date.now()}`,
                rule,
                enabled: true,
                comment: "Created via Element Picker",
              });
              await saveSettings(settings);
              const pushed = await pushRuleToDesktopLocked(
                settings,
                rule,
                "Created via Element Picker"
              );
              desktopState = pushed.desktopState;
              ranFullSync = pushed.ranFullSync;
            }
            if (!ranFullSync) {
              await notifyTabRefreshCosmetic();
            }
            return { rule, desktopState };
          });
          sendResponse({ ok: true, ...result });
          break;
        }
        case "SYNC_WITH_DESKTOP": {
          const response = await withDesktopLock(async () => {
            const settings = await getSettings();
            const prevDesktop = await getDesktopState(settings.desktop.bridgePort);
            const isAuto = settings.desktop.mode === "auto";
            const synced = await performBidirectionalSyncLocked({ deferFullSync: isAuto });
            if (!synced.ok) {
              if (isAuto && !synced.reachable && prevDesktop.connected) {
                const latest = await getSettings();
                if (prevDesktop.managingNetwork) {
                  await fullSync(latest, false);
                } else {
                  await updateTabIcon();
                }
              }
              return {
                ok: false,
                error: "Desktop client unreachable",
                desktopState: synced.desktopState,
              };
            }
            if (synced.settings.desktop.mode === "auto") {
              const refreshed = await refreshDesktopAndReconcileLocked({
                force: true,
                autoSyncOnConnect: false,
                forceFullSync: synced.changed,
              });
              const latest = await getSettings();
              return {
                ok: true,
                settings: latest,
                desktopState: refreshed,
                summary: synced.summary,
              };
            }
            return {
              ok: true,
              settings: synced.settings,
              desktopState: synced.desktopState,
              summary: synced.summary,
            };
          });
          sendResponse(response);
          break;
        }
        case "OPEN_DESKTOP_PAGE": {
          const settings = await getSettings();
          const opened = await openDesktopPage(
            settings.desktop.bridgePort,
            settings.desktop.mode,
            message.page
          );
          sendResponse({ ok: opened });
          break;
        }
        case "REFRESH_DESKTOP_STATUS": {
          const settings = await getSettings();
          const desktopState = await refreshDesktopAndReconcile(settings, {
            domain: message.domain,
            force: true,
          });
          sendResponse({ ok: true, desktopState });
          break;
        }
        case "UPDATE_SUBSCRIPTIONS": {
          const settings = await refreshAllSubscriptions();
          sendResponse({ ok: true, settings });
          break;
        }
        case "LAUNCH_PICKER": {
          let tabId = message.tabId;
          if (tabId === undefined) {
            const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
            tabId = tab?.id;
          }
          if (tabId !== undefined) {
            await chrome.scripting.executeScript({
              target: { tabId },
              files: ["content/element-picker.js"],
            });
          }
          sendResponse({ ok: true });
          break;
        }
        case "GET_PAGE_COSMETICS": {
          const settings = await getSettings();
          const index = await getSubCosmeticIndex(settings);
          if (!index) {
            sendResponse({
              ok: true,
              selectors: [],
              exceptions: [],
              scriptlets: [],
              scriptletExceptionRules: [],
            });
            break;
          }
          const result = lookupHostInCosmeticIndex(index, message.hostname);
          sendResponse({ ok: true, ...result });
          break;
        }
        case "INJECT_SCRIPTLETS": {
          const tabId = sender.tab?.id;
          if (tabId !== undefined && Array.isArray(message.calls)) {
            const validated = message.calls
              .slice(0, 32)
              .map((c) => {
                const name = typeof c?.name === "string" ? normalizeScriptletName(c.name) : null;
                if (!name) return null;
                const args = Array.isArray(c.args)
                  ? c.args.slice(0, 4).map((a) => String(a))
                  : [];
                return { name, args };
              })
              .filter((c): c is { name: NonNullable<ReturnType<typeof normalizeScriptletName>>; args: string[] } => c !== null);
            if (validated.length > 0) {
              try {
                await chrome.scripting.executeScript({
                  target:
                    sender.frameId !== undefined
                      ? { tabId, frameIds: [sender.frameId] }
                      : { tabId },
                  world: "MAIN",
                  injectImmediately: true,
                  func: executeScriptletsInMainWorld,
                  args: [validated],
                });
              } catch {
                // ignore restricted/closed tabs or frames
              }
            }
          }
          sendResponse({ ok: true });
          break;
        }
        case "GET_LOGS": {
          sendResponse({ ok: true, logs: await getLogs() });
          break;
        }
        case "CLEAR_LOGS": {
          await clearLogs();
          sendResponse({ ok: true });
          break;
        }
        case "CLEAR_STATS": {
          await saveStats(emptyStats());
          sendResponse({ ok: true });
          break;
        }
        case "BYPASS_THREAT": {
          await addSessionBypass(message.domain);
          sendResponse({ ok: true });
          break;
        }
        case "SYNC_USERSCRIPTS": {
          const settings = await getSettings();
          const res = await syncUserScripts(settings.userScripts);
          sendResponse({ ok: true, ...res });
          break;
        }
        case "CHECK_USERSCRIPTS_API": {
          sendResponse({ ok: true, available: isUserScriptsAvailable() });
          break;
        }
        default:
          sendResponse({ ok: false, error: "Unknown message type" });
      }
    } catch (err) {
      sendResponse({ ok: false, error: String(err) });
    }
  })();
  return true;
});
