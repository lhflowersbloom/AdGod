import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build as esbuild } from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(__dirname, "..");

let bundleCache = null;
let moduleCounter = 0;

async function getBundles() {
  if (bundleCache) return bundleCache;
  const [swBundle, bridgeBundle] = await Promise.all([
    esbuild({
      entryPoints: [path.join(extDir, "src/background/service-worker.ts")],
      bundle: true,
      format: "esm",
      platform: "node",
      write: false,
    }),
    esbuild({
      entryPoints: [path.join(extDir, "src/background/desktopBridge.ts")],
      bundle: true,
      format: "esm",
      platform: "node",
      write: false,
    }),
  ]);
  bundleCache = {
    serviceWorkerCode: swBundle.outputFiles[0].text,
    desktopBridgeCode: bridgeBundle.outputFiles[0].text,
  };
  return bundleCache;
}

async function importFreshModule(code, label) {
  const id = ++moduleCounter;
  const tagged = `${code}\n// instance:${label}:${id}\n`;
  const url = `data:text/javascript;base64,${Buffer.from(tagged, "utf8").toString("base64")}`;
  return import(url);
}

function normalizeDomain(raw) {
  let cur = String(raw || "").trim();
  while (true) {
    const next = cur.replace(/^(?:\*\.|\.)+/, "").replace(/\.+$/, "");
    if (next.length === cur.length) {
      const normalized = next.toLowerCase();
      return normalized === "*" ? "" : normalized;
    }
    cur = next;
  }
}

function clone(val) {
  return val === undefined ? undefined : JSON.parse(JSON.stringify(val));
}

function makeStorageArea(backing = {}) {
  return {
    _data: backing,
    async get(keys) {
      if (keys == null) return clone(backing);
      if (typeof keys === "string") {
        return keys in backing ? { [keys]: clone(backing[keys]) } : {};
      }
      if (Array.isArray(keys)) {
        const out = {};
        for (const k of keys) {
          if (k in backing) out[k] = clone(backing[k]);
        }
        return out;
      }
      const out = {};
      for (const [k, fallback] of Object.entries(keys)) {
        out[k] = k in backing ? clone(backing[k]) : clone(fallback);
      }
      return out;
    },
    async set(items) {
      for (const [k, v] of Object.entries(items)) {
        backing[k] = clone(v);
      }
    },
    async remove(keys) {
      for (const k of Array.isArray(keys) ? keys : [keys]) {
        delete backing[k];
      }
    },
    async clear() {
      for (const k of Object.keys(backing)) delete backing[k];
    },
  };
}

/**
 * Reusable in-memory Desktop Bridge simulator matching src-tauri/src/bridge.rs
 * and src-tauri/src/native_bridge.rs semantics.
 */
export class MockDesktopBridge {
  constructor(initial = {}) {
    this.online = initial.online ?? true;
    this.protectionEnabled = initial.protectionEnabled ?? true;
    this.version = initial.version ?? "1.2.0";
    this.bridgePort = initial.bridgePort ?? 18081;
    this.userRules = clone(initial.userRules ?? []);
    this.allowlist = clone(initial.allowlist ?? []);
    this.allowlistInverted = initial.allowlistInverted ?? false;
    this.requests = [];
    this.faults = new Map(); // pathname -> handler(req, defaultHandle) | "hang" | "offline" | number
    this.delayMs = 0;
    this.usePromiseStyle = false;
  }

  setFault(pathname, fault) {
    if (fault == null) this.faults.delete(pathname);
    else this.faults.set(pathname, fault);
  }

  isDomainAllowlisted(domain) {
    const clean = normalizeDomain(domain);
    if (!clean) return false;
    if (this.allowlist.length === 0 && !this.allowlistInverted) return false;
    const matched = this.allowlist.some((entry) => {
      const e = normalizeDomain(entry);
      return Boolean(e) && (clean === e || clean.endsWith(`.${e}`));
    });
    return this.allowlistInverted ? !matched : matched;
  }

  buildStatus(domain) {
    return {
      online: true,
      version: this.version,
      bridgePort: this.bridgePort,
      protectionEnabled: this.protectionEnabled,
      managingNetwork: this.managingNetwork,
      chainedUpstream: null,
      adBlockerEnabled: true,
      stealthEnabled: true,
      browsingSecurityEnabled: true,
      totalAdRules: 1000 + this.userRules.length,
      totalDnsRules: 500,
      userRulesCount: this.userRules.length,
      allowlistCount: this.allowlist.length,
      siteAllowlisted: domain ? this.isDomainAllowlisted(domain) : false,
      stats24h: {
        totalBlocked: 42,
        adsBlocked: 30,
        trackersBlocked: 10,
        threatsBlocked: 2,
        dnsBlocked: 0,
        bytesSaved: 102400,
      },
    };
  }

  handleNativeEnvelope(message) {
    const parsedUrl = new URL(message.path, "http://127.0.0.1");
    const pathname = parsedUrl.pathname;
    const req = {
      method: message.method,
      path: message.path,
      pathname,
      searchParams: parsedUrl.searchParams,
      headers: message.headers ?? {},
      body: message.body ? JSON.parse(message.body) : null,
    };
    this.requests.push(req);

    const defaultHandle = () => {
      if (!this.online) {
        return {
          status: 502,
          body: JSON.stringify({ ok: false, error: "Desktop offline" }),
        };
      }
      if (req.method === "GET" && pathname === "/api/v1/status") {
        const domain = req.searchParams.get("domain") || undefined;
        return { status: 200, body: JSON.stringify(this.buildStatus(domain)) };
      }
      if (req.method === "POST" && pathname === "/api/v1/protection") {
        this.protectionEnabled = Boolean(req.body?.enabled);
        return { status: 200, body: JSON.stringify(this.buildStatus(undefined)) };
      }
      if (req.method === "POST" && pathname === "/api/v1/allowlist") {
        const domain = normalizeDomain(req.body?.domain);
        if (!domain) {
          return { status: 400, body: JSON.stringify({ ok: false, error: "empty domain" }) };
        }
        if (req.body?.allowlisted) {
          if (!this.allowlist.some((d) => normalizeDomain(d) === domain)) {
            this.allowlist.push(domain);
          }
        } else {
          this.allowlist = this.allowlist.filter((d) => normalizeDomain(d) !== domain);
        }
        return {
          status: 200,
          body: JSON.stringify({
            ok: true,
            allowlist: clone(this.allowlist),
            siteAllowlisted: this.isDomainAllowlisted(domain),
          }),
        };
      }
      if (req.method === "POST" && pathname === "/api/v1/rules") {
        const trimmed = String(req.body?.rule ?? "").trim();
        if (!trimmed) {
          return { status: 400, body: JSON.stringify({ ok: false, error: "empty rule" }) };
        }
        const exists = this.userRules.some((r) => r.rule.trim() === trimmed);
        if (!exists) {
          this.userRules.unshift({
            id: `desk-push-${Date.now()}-${this.userRules.length}`,
            rule: trimmed,
            enabled: true,
            comment: req.body?.comment ?? null,
          });
        }
        return {
          status: 200,
          body: JSON.stringify({
            ok: true,
            added: !exists,
            totalUserRules: this.userRules.length,
          }),
        };
      }
      if (req.method === "POST" && pathname === "/api/v1/sync") {
        let addedRules = 0;
        for (const incoming of req.body?.userRules ?? []) {
          const clean = String(incoming?.rule ?? "").trim();
          if (!clean) continue;
          if (!this.userRules.some((r) => r.rule.trim() === clean)) {
            this.userRules.push({
              id: incoming.id && String(incoming.id).trim() ? String(incoming.id).trim() : `d-${addedRules}`,
              rule: clean,
              enabled: incoming.enabled !== false,
              comment: incoming.comment ?? null,
            });
            addedRules++;
          }
        }
        let addedAllowlist = 0;
        for (const rawDom of req.body?.allowlist ?? []) {
          const dom = normalizeDomain(rawDom);
          if (!dom) continue;
          if (!this.allowlist.some((d) => normalizeDomain(d) === dom)) {
            this.allowlist.push(dom);
            addedAllowlist++;
          }
        }
        return {
          status: 200,
          body: JSON.stringify({
            ok: true,
            userRules: clone(this.userRules),
            allowlist: clone(this.allowlist),
            addedToDesktopRules: addedRules,
            addedToDesktopAllowlist: addedAllowlist,
            syncedAtMs: Date.now(),
          }),
        };
      }
      if (req.method === "POST" && pathname === "/api/v1/open") {
        return { status: 200, body: JSON.stringify({ ok: true }) };
      }
      return { status: 404, body: JSON.stringify({ ok: false, error: "not found" }) };
    };

    const fault = this.faults.get(pathname);
    if (fault === "hang") return { __hang: true };
    if (fault === "offline") return { error: "Specified native messaging host not found." };
    if (typeof fault === "number") {
      return { status: fault, body: JSON.stringify({ ok: false, error: `HTTP ${fault}` }) };
    }
    if (typeof fault === "function") {
      return fault(req, defaultHandle);
    }
    return defaultHandle();
  }
}

/**
 * Reusable Chrome/Firefox MV3 background simulation harness.
 */
export async function createBackgroundTestHarness(options = {}) {
  const {
    bridge = new MockDesktopBridge(),
    browser = "chrome",
    localData = {},
    sessionData = {},
    tabs = [{ id: 1, url: "https://example.com/page", active: true }],
  } = options;

  const localStore = makeStorageArea(localData);
  const sessionStore = makeStorageArea(sessionData);

  const listeners = {
    onInstalled: [],
    onStartup: [],
    onAlarm: [],
    onMessage: [],
    onTabActivated: [],
    onTabUpdated: [],
    onContextMenuClicked: [],
  };

  const state = {
    enabledRulesets: new Set(),
    dynamicRules: new Map(),
    sessionRules: new Map(),
    displayActionCountAsBadgeText: null,
    globalBadgeText: "",
    tabBadgeText: new Map(),
    lastIcon: null,
    tabIcons: new Map(),
    tabMessages: [],
    alarms: new Map(),
    updateDynamicCalls: 0,
  };

  const runtime = {
    OnInstalledReason: { INSTALL: "install", UPDATE: "update" },
    lastError: undefined,
    getManifest: () => ({ version: "1.0.0" }),
    getURL: (p) => `chrome-extension://test/${p}`,
    onInstalled: { addListener: (fn) => listeners.onInstalled.push(fn) },
    onStartup: { addListener: (fn) => listeners.onStartup.push(fn) },
    onMessage: { addListener: (fn) => listeners.onMessage.push(fn) },
    sendNativeMessage: (hostName, message, callback) => {
      assert.equal(hostName, "com.adgod.bridge");
      const deliver = () => {
        const res = bridge.handleNativeEnvelope(message);
        if (res?.__hang) return null;
        return res;
      };
      if (bridge.usePromiseStyle) {
        return new Promise((resolve, reject) => {
          const run = () => {
            const res = deliver();
            if (!res) return;
            if (res.error) reject(new Error(res.error));
            else resolve(res);
          };
          if (bridge.delayMs > 0) setTimeout(run, bridge.delayMs);
          else queueMicrotask(run);
        });
      }
      const run = () => {
        const res = deliver();
        if (!res) return;
        if (res.error) {
          runtime.lastError = { message: res.error };
          try {
            callback?.(undefined);
          } finally {
            runtime.lastError = undefined;
          }
        } else {
          runtime.lastError = undefined;
          callback?.(res);
        }
      };
      if (bridge.delayMs > 0) setTimeout(run, bridge.delayMs);
      else queueMicrotask(run);
      return undefined;
    },
  };

  const declarativeNetRequest = {
    async getEnabledRulesets() { return [...state.enabledRulesets]; },
    async updateEnabledRulesets({ enableRulesetIds = [], disableRulesetIds = [] }) {
      for (const id of disableRulesetIds) state.enabledRulesets.delete(id);
      for (const id of enableRulesetIds) state.enabledRulesets.add(id);
    },
    async getDynamicRules() {
      return [...state.dynamicRules.values()].map(clone);
    },
    async updateDynamicRules({ removeRuleIds = [], addRules = [] }) {
      state.updateDynamicCalls++;
      for (const id of removeRuleIds) state.dynamicRules.delete(id);
      for (const r of addRules) {
        if (state.dynamicRules.has(r.id)) {
          throw new Error(`Rule with id ${r.id} does not have a unique ID.`);
        }
        state.dynamicRules.set(r.id, clone(r));
      }
    },
    async updateSessionRules({ removeRuleIds = [], addRules = [] }) {
      for (const id of removeRuleIds) state.sessionRules.delete(id);
      for (const r of addRules) state.sessionRules.set(r.id, clone(r));
    },
  };

  if (browser === "chrome") {
    declarativeNetRequest.setExtensionActionOptions = async ({ displayActionCountAsBadgeText }) => {
      state.displayActionCountAsBadgeText = displayActionCountAsBadgeText;
    };
  }

  const mockChrome = {
    runtime,
    storage: {
      local: localStore,
      session: sessionStore,
    },
    declarativeNetRequest,
    action: {
      async setBadgeText({ tabId, text }) {
        if (tabId !== undefined) state.tabBadgeText.set(tabId, text);
        else state.globalBadgeText = text;
      },
      async setBadgeBackgroundColor() {},
      async setIcon(details) {
        if (details.tabId !== undefined) state.tabIcons.set(details.tabId, details.path);
        else state.lastIcon = details.path;
      },
    },
    tabs: {
      async query() {
        return clone(tabs);
      },
      async get(tabId) {
        const found = tabs.find((t) => t.id === tabId);
        if (!found) throw new Error(`No tab ${tabId}`);
        return clone(found);
      },
      async sendMessage(tabId, msg) {
        state.tabMessages.push({ tabId, msg: clone(msg) });
      },
      async create() {},
      onActivated: { addListener: (fn) => listeners.onTabActivated.push(fn) },
      onUpdated: { addListener: (fn) => listeners.onTabUpdated.push(fn) },
    },
    alarms: {
      async create(name, info) {
        state.alarms.set(name, info);
      },
      onAlarm: { addListener: (fn) => listeners.onAlarm.push(fn) },
    },
    contextMenus: {
      async removeAll() {},
      create() {},
      onClicked: { addListener: (fn) => listeners.onContextMenuClicked.push(fn) },
    },
    scripting: {
      async executeScript() {},
    },
    permissions: {
      onAdded: { addListener() {} },
      onRemoved: { addListener() {} },
    },
    userScripts: undefined,
  };

  globalThis.chrome = mockChrome;
  const bundles = await getBundles();
  await importFreshModule(bundles.serviceWorkerCode, `sw-${browser}`);

  async function sendMessage(msg) {
    assert.equal(listeners.onMessage.length, 1);
    return new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error(`Message timed out: ${msg.type}`)), 4000);
      listeners.onMessage[0](msg, {}, (resp) => {
        clearTimeout(timeout);
        resolve(resp);
      });
    });
  }

  async function triggerAlarm(name) {
    for (const fn of listeners.onAlarm) {
      await fn({ name });
    }
  }

  async function triggerStartup() {
    for (const fn of listeners.onStartup) {
      await fn();
    }
  }

  async function triggerContextMenu(info, tab) {
    for (const fn of listeners.onContextMenuClicked) {
      await fn(info, tab);
    }
  }

  return {
    bridge,
    chrome: mockChrome,
    localData,
    sessionData,
    state,
    sendMessage,
    triggerAlarm,
    triggerStartup,
    triggerInstall: () => Promise.all(listeners.onInstalled.map(fn => fn({ reason: 'install' }))),
    triggerContextMenu,
  };
}

// ======================= Test Cases =======================

const tests = [];
function test(name, fn) {
  tests.push({ name, fn });
}

test('Fresh install enables missing static rules before probing the desktop and skips redundant updates', async () => {
  const h = await createBackgroundTestHarness({bridge: new MockDesktopBridge({online:false})});
  const dnr = h.chrome.declarativeNetRequest;
  const update = dnr.updateEnabledRulesets;
  const send = h.chrome.runtime.sendNativeMessage;
  const events = [];
  h.state.enabledRulesets.clear();
  h.state.enabledRulesets.add('ruleset_ads');
  dnr.updateEnabledRulesets = async delta => {
    events.push('rules');
    assert.equal(delta.enableRulesetIds.length, 4);
    assert.ok(!delta.enableRulesetIds.includes('ruleset_ads'));
    return update(delta);
  };
  h.chrome.runtime.sendNativeMessage = (...args) => {
    events.push('probe');
    return send(...args);
  };
  await h.triggerInstall();
  assert.deepEqual(events.slice(0,2), ['rules','probe']);
  assert.equal(events.filter(e => e === 'rules').length, 1);
  assert.equal(h.state.enabledRulesets.size, 5);
});

test("1. desktopBridge timeout aborts hung native host & classifies reachable vs unreachable", async () => {
  const bridge = new MockDesktopBridge({ online: true });
  await createBackgroundTestHarness({ bridge });
  const { desktopBridgeCode } = await getBundles();
  const db = await importFreshModule(desktopBridgeCode, "bridge-unit");

  // Hung native host must abort promptly instead of hanging forever
  bridge.setFault("/api/v1/status", "hang");
  const t0 = Date.now();
  const hungRes = await db.probeDesktopStatus(18081, "auto", undefined, 80);
  const elapsed = Date.now() - t0;
  assert.equal(hungRes, null);
  assert.ok(elapsed < 1000, `Expected prompt timeout, got ${elapsed}ms`);

  // HTTP 502 -> unreachable
  bridge.setFault("/api/v1/sync", 502);
  const res502 = await db.syncWithDesktopApiDetailed(18081, "auto", [], [], 500);
  assert.equal(res502.ok, false);
  assert.equal(res502.reachable, false);

  // HTTP 500 -> reachable but failed
  bridge.setFault("/api/v1/sync", 500);
  const res500 = await db.syncWithDesktopApiDetailed(18081, "auto", [], [], 500);
  assert.equal(res500.ok, false);
  assert.equal(res500.reachable, true);
  assert.equal(res500.status, 500);

  // Promise-style sendNativeMessage works
  bridge.setFault("/api/v1/status", null);
  bridge.usePromiseStyle = true;
  const okStatus = await db.probeDesktopStatus(18081, "auto", "example.com", 500);
  assert.equal(okStatus?.online, true);
  assert.equal(okStatus?.version, "1.2.0");
});

test("2. Initial connect bidirectional incremental merge, domain normalization, counts & siteAllowlisted", async () => {
  const bridge = new MockDesktopBridge({
    online: true,
    protectionEnabled: true,
    userRules: [
      { id: "d1", rule: "||desk-ad.example^", enabled: true, comment: "from desktop" },
      { id: "dup-id", rule: "||shared.example^", enabled: false, comment: "desktop version" },
    ],
    allowlist: ["desk-safe.example", "Example.COM", "*", ".."],
  });

  const localData = {
    rg_settings: {
      protectionEnabled: true,
      userRules: [
        { id: "dup-id", rule: "||shared.example^", enabled: true, comment: "local version" },
        { id: "e1", rule: "||ext-ad.example^", enabled: true, comment: "from ext" },
      ],
      allowlist: ["*.*.example.com.", "ext-safe.example"],
      desktop: { mode: "auto", bridgePort: 18081, autoSyncRules: true },
    },
  };

  const h = await createBackgroundTestHarness({ bridge, localData });
  const res = await h.sendMessage({ type: "GET_STATE", domain: "ext-safe.example", tabId: 1 });
  assert.equal(res.ok, true);
  assert.equal(res.desktopState.connected, true);
  assert.equal(res.desktopState.managingNetwork, true);

  // Incremental merge semantics: union in both directions, existing local rule NOT overwritten
  const extRules = res.settings.userRules.map((r) => r.rule);
  assert.deepEqual(extRules.sort(), [
    "||desk-ad.example^",
    "||ext-ad.example^",
    "||shared.example^",
  ]);
  const sharedRule = res.settings.userRules.find((r) => r.rule === "||shared.example^");
  assert.equal(sharedRule.enabled, true, "Existing local rule enabled state must be preserved");
  assert.equal(sharedRule.comment, "local version", "Existing local rule comment must be preserved");

  // Allowlist normalized deduplication (*.example.com. == Example.COM)
  assert.equal(res.settings.allowlist.length, 3, `Unexpected allowlist: ${res.settings.allowlist}`);
  assert.ok(res.settings.allowlist.includes("desk-safe.example"));
  assert.ok(res.settings.allowlist.includes("ext-safe.example"));

  // Desktop received extension rules & allowlist (initial 4 incl. '*' & '..' + ext-safe.example)
  assert.equal(bridge.userRules.length, 3);
  assert.equal(bridge.allowlist.length, 5);

  // Post-sync counts & siteAllowlisted must NOT be overwritten by stale pre-sync status!
  assert.equal(res.desktopState.userRulesCount, 3);
  assert.equal(res.desktopState.allowlistCount, 5);
  assert.equal(res.desktopState.siteAllowlisted, true);
  assert.ok(res.desktopState.lastSyncMs > 0);

  // Extension DNR disabled while desktop manages network; badge is "PC"
  assert.equal(h.state.enabledRulesets.size, 0);
  assert.equal(h.state.dynamicRules.size, 0);
  assert.equal(h.state.globalBadgeText, "PC");
});

test("3. Offline fallback via heartbeat restores DNR, clears PC badge, preserves lastSyncMs", async () => {
  const bridge = new MockDesktopBridge({
    online: true,
    protectionEnabled: true,
    userRules: [{ id: "d1", rule: "||desk-ad.example^", enabled: true }],
    allowlist: ["trusted.example"],
  });
  const h = await createBackgroundTestHarness({ bridge });

  const connected = await h.sendMessage({ type: "GET_STATE", tabId: 1 });
  assert.equal(connected.desktopState.managingNetwork, true);
  const savedSyncMs = connected.desktopState.lastSyncMs;
  assert.ok(savedSyncMs > 0);
  assert.equal(h.state.dynamicRules.size, 0);

  // Desktop goes offline
  bridge.online = false;
  await h.triggerAlarm("rg-desktop-heartbeat");

  const desktopState = h.sessionData.rg_desktop_state;
  assert.equal(desktopState.connected, false);
  assert.equal(desktopState.managingNetwork, false);
  assert.equal(desktopState.lastSyncMs, savedSyncMs);

  // Local DNR rulesets and dynamic rules restored (including synced desktop rule & allowlist)
  assert.equal(h.state.enabledRulesets.size, 5);
  const dynRules = [...h.state.dynamicRules.values()];
  assert.ok(dynRules.some((r) => r.condition?.urlFilter === "||desk-ad.example^"));
  assert.ok(dynRules.some((r) => r.condition?.requestDomains?.includes("trusted.example")));
  assert.equal(h.state.globalBadgeText, "");
  assert.equal(h.state.displayActionCountAsBadgeText, true);
});

test("4. Silent desktop crash during TOGGLE_SITE / ADD_QUICK_RULE / ADD_COSMETIC_RULE / contextMenus / SYNC_WITH_DESKTOP falls back offline", async () => {
  // 4a: TOGGLE_SITE offline fallback
  {
    const bridge = new MockDesktopBridge({ online: true, protectionEnabled: true });
    const h = await createBackgroundTestHarness({ bridge });
    await h.sendMessage({ type: "GET_STATE" });
    assert.equal(h.state.enabledRulesets.size, 0);

    bridge.online = false;
    const res = await h.sendMessage({ type: "TOGGLE_SITE", domain: "*.News.Example.", enabled: false });
    assert.equal(res.ok, true);
    assert.equal(res.desktopState.connected, false);
    assert.equal(res.desktopState.managingNetwork, false);
    assert.deepEqual(res.settings.allowlist, ["news.example"]);
    assert.equal(h.state.enabledRulesets.size, 5);
    assert.ok(
      [...h.state.dynamicRules.values()].some((r) =>
        r.condition?.requestDomains?.includes("news.example")
      )
    );
    assert.equal(h.localData.rg_pending_desktop_sync, true);
  }

  // 4b: ADD_QUICK_RULE offline fallback
  {
    const bridge = new MockDesktopBridge({ online: true, protectionEnabled: true });
    const h = await createBackgroundTestHarness({ bridge });
    await h.sendMessage({ type: "GET_STATE" });
    assert.equal(h.state.enabledRulesets.size, 0);

    bridge.online = false;
    const res = await h.sendMessage({ type: "ADD_QUICK_RULE", rule: "||tracker.example^" });
    assert.equal(res.ok, true);
    assert.equal(res.desktopState.connected, false);
    assert.equal(h.state.enabledRulesets.size, 5);
    assert.ok(
      [...h.state.dynamicRules.values()].some((r) => r.condition?.urlFilter === "||tracker.example^")
    );
    assert.equal(h.localData.rg_pending_desktop_sync, true);
  }

  // 4c: ADD_COSMETIC_RULE & context menu rg-block-target offline fallback
  {
    const bridge = new MockDesktopBridge({ online: true, protectionEnabled: true });
    const h = await createBackgroundTestHarness({ bridge });
    await h.sendMessage({ type: "GET_STATE" });
    bridge.online = false;

    const cosRes = await h.sendMessage({
      type: "ADD_COSMETIC_RULE",
      domain: "shop.example",
      selector: ".ad-box",
    });
    assert.equal(cosRes.ok, true);
    assert.equal(cosRes.desktopState.connected, false);
    assert.equal(h.state.enabledRulesets.size, 5);
    assert.equal(h.localData.rg_pending_desktop_sync, true);
  }

  // 4d: Context menu rg-block-target & rg-toggle-site offline fallback
  {
    const bridge = new MockDesktopBridge({ online: true, protectionEnabled: true });
    const h = await createBackgroundTestHarness({ bridge });
    await h.sendMessage({ type: "GET_STATE" });
    bridge.online = false;

    await h.triggerContextMenu(
      { menuItemId: "rg-block-target", srcUrl: "https://cdn.ads.example/banner.png" },
      { id: 1, url: "https://site.example/home" }
    );
    assert.equal(h.sessionData.rg_desktop_state.connected, false);
    assert.equal(h.state.enabledRulesets.size, 5);
    assert.ok(
      [...h.state.dynamicRules.values()].some(
        (r) => r.condition?.urlFilter === "||cdn.ads.example/banner.png"
      )
    );
  }

  {
    const bridge = new MockDesktopBridge({ online: true, protectionEnabled: true });
    const h = await createBackgroundTestHarness({ bridge });
    await h.sendMessage({ type: "GET_STATE" });
    assert.equal(h.state.enabledRulesets.size, 0);
    bridge.online = false;
    await h.triggerContextMenu({ menuItemId: "rg-toggle-site" }, { id: 1, url: "https://site.example/home" });
    assert.equal(h.sessionData.rg_desktop_state.connected, false);
    assert.equal(h.localData.rg_pending_desktop_sync, true);
    assert.equal(h.state.enabledRulesets.size, 5);
    assert.ok([...h.state.dynamicRules.values()].some(r => r.condition?.requestDomains?.includes("site.example")));
    assert.deepEqual((await h.sendMessage({ type: "GET_STATE" })).settings.allowlist, ["site.example"]);
  }

  // 4e: SYNC_WITH_DESKTOP offline fallback when previously connected
  {
    const bridge = new MockDesktopBridge({ online: true, protectionEnabled: true });
    const h = await createBackgroundTestHarness({ bridge });
    await h.sendMessage({ type: "GET_STATE" });
    assert.equal(h.state.enabledRulesets.size, 0);

    bridge.online = false;
    const syncRes = await h.sendMessage({ type: "SYNC_WITH_DESKTOP" });
    assert.equal(syncRes.ok, false);
    assert.equal(syncRes.desktopState.connected, false);
    assert.equal(syncRes.desktopState.managingNetwork, false);
    assert.equal(h.state.enabledRulesets.size, 5);
  }
});

test("5. TOGGLE_GLOBAL preserves siteAllowlisted when online and falls back when offline", async () => {
  const bridge = new MockDesktopBridge({
    online: true,
    protectionEnabled: true,
    allowlist: ["allowed.example"],
  });
  const h = await createBackgroundTestHarness({ bridge });
  const initial = await h.sendMessage({ type: "GET_STATE", domain: "allowed.example" });
  assert.equal(initial.desktopState.siteAllowlisted, true);

  // Toggle protection off -> siteAllowlisted must NOT be clobbered to false
  const toggled = await h.sendMessage({ type: "TOGGLE_GLOBAL", enabled: false });
  assert.equal(toggled.ok, true);
  assert.equal(toggled.desktopState.connected, true);
  assert.equal(toggled.desktopState.protectionEnabled, false);
  assert.equal(toggled.desktopState.managingNetwork, false);
  assert.equal(toggled.desktopState.siteAllowlisted, true);

  // Re-enable then crash desktop -> TOGGLE_GLOBAL falls back offline
  await h.sendMessage({ type: "TOGGLE_GLOBAL", enabled: true });
  bridge.online = false;
  const offToggle = await h.sendMessage({ type: "TOGGLE_GLOBAL", enabled: true });
  assert.equal(offToggle.desktopState.connected, false);
  assert.equal(h.state.enabledRulesets.size, 5);
});

test("6. Transient HTTP 500 on reconnect sync sets pendingSync and retries on next heartbeat", async () => {
  const bridge = new MockDesktopBridge({
    online: false,
    protectionEnabled: true,
    userRules: [{ id: "d-late", rule: "||desk-offline.example^", enabled: true }],
  });
  const h = await createBackgroundTestHarness({ bridge });

  // Add rule while offline
  await h.sendMessage({ type: "ADD_QUICK_RULE", rule: "||ext-offline.example^" });
  assert.equal(h.localData.rg_pending_desktop_sync, true);

  // Desktop comes online, but /api/v1/sync returns transient HTTP 500 once
  bridge.online = true;
  bridge.setFault("/api/v1/sync", 500);
  const firstCheck = await h.sendMessage({ type: "REFRESH_DESKTOP_STATUS" });
  assert.equal(firstCheck.desktopState.connected, true);
  assert.equal(h.localData.rg_pending_desktop_sync, true);
  assert.equal(bridge.userRules.length, 1);

  // Clear fault -> next heartbeat MUST retry sync even though prev.connected is already true!
  bridge.setFault("/api/v1/sync", null);
  await h.triggerAlarm("rg-desktop-heartbeat");

  assert.equal(h.localData.rg_pending_desktop_sync, false);
  assert.equal(bridge.userRules.length, 2);
  assert.ok(bridge.userRules.some((r) => r.rule === "||ext-offline.example^"));
  assert.ok(
    h.localData.rg_settings.userRules.some((r) => r.rule === "||desk-offline.example^")
  );
  assert.equal(h.sessionData.rg_desktop_state.userRulesCount, 2);
});

test("7. Mid-reconnect crash (status 200 -> sync 502) keeps local DNR active and recovers later", async () => {
  const bridge = new MockDesktopBridge({
    online: true,
    protectionEnabled: true,
    userRules: [{ id: "d1", rule: "||from-desk.example^", enabled: true }],
  });
  bridge.setFault("/api/v1/sync", 502);

  const h = await createBackgroundTestHarness({ bridge });
  const res1 = await h.sendMessage({ type: "GET_STATE" });
  assert.equal(res1.desktopState.connected, false);
  assert.equal(res1.desktopState.managingNetwork, false);
  assert.equal(h.localData.rg_pending_desktop_sync, true);

  // Recover -> next check connects and syncs
  bridge.setFault("/api/v1/sync", null);
  const res2 = await h.sendMessage({ type: "GET_STATE" });
  assert.equal(res2.desktopState.connected, true);
  assert.equal(res2.desktopState.managingNetwork, true);
  assert.equal(h.localData.rg_pending_desktop_sync, false);
  assert.ok(res2.settings.userRules.some((r) => r.rule === "||from-desk.example^"));
});

test("8. Desktop online with protectionEnabled=false applies merged DNR rules and updates icons", async () => {
  const bridge = new MockDesktopBridge({
    online: true,
    protectionEnabled: false,
    userRules: [{ id: "d1", rule: "||desk-net.example^", enabled: true }],
  });
  const h = await createBackgroundTestHarness({ bridge });

  const res = await h.sendMessage({ type: "GET_STATE" });
  assert.equal(res.desktopState.connected, true);
  assert.equal(res.desktopState.protectionEnabled, false);
  assert.equal(res.desktopState.managingNetwork, false);

  // Merged network rule MUST be applied to extension DNR immediately
  assert.ok(
    [...h.state.dynamicRules.values()].some((r) => r.condition?.urlFilter === "||desk-net.example^")
  );
  // Integrated with desktop protection OFF -> icon is paused
  assert.ok(h.state.lastIcon?.["16"]?.includes("paused"));

  // Desktop goes offline -> icon switches back to active (standalone protectionEnabled=true)
  bridge.online = false;
  await h.triggerAlarm("rg-desktop-heartbeat");
  assert.ok(h.state.lastIcon?.["16"] && !h.state.lastIcon["16"].includes("paused"));
});

test("9. Standalone mode manual sync updates DNR without setting connected=true; standalone->auto triggers auto-sync", async () => {
  const bridge = new MockDesktopBridge({
    online: true,
    protectionEnabled: true,
    userRules: [{ id: "d1", rule: "||desk-only.example^", enabled: true }],
    allowlist: ["desk-allow.example"],
  });
  const localData = {
    rg_settings: {
      protectionEnabled: true,
      userRules: [{ id: "e1", rule: "||standalone-rule.example^", enabled: true }],
      allowlist: [],
      desktop: { mode: "standalone", bridgePort: 18081, autoSyncRules: true },
    },
  };
  const h = await createBackgroundTestHarness({ bridge, localData });

  const syncRes = await h.sendMessage({ type: "SYNC_WITH_DESKTOP" });
  assert.equal(syncRes.ok, true);
  assert.equal(syncRes.desktopState.connected, false);
  assert.equal(syncRes.desktopState.managingNetwork, false);
  assert.ok(syncRes.desktopState.lastSyncMs > 0);
  // Standalone DNR rules must include newly synced desktop rule & allowlist
  assert.ok(
    [...h.state.dynamicRules.values()].some((r) => r.condition?.urlFilter === "||desk-only.example^")
  );
  assert.ok(
    [...h.state.dynamicRules.values()].some((r) =>
      r.condition?.requestDomains?.includes("desk-allow.example")
    )
  );

  // Add another rule on desktop, then switch extension from standalone -> auto via UPDATE_SETTINGS
  bridge.userRules.push({ id: "d2", rule: "||after-switch.example^", enabled: true });
  const nextSettings = clone(syncRes.settings);
  nextSettings.desktop.mode = "auto";
  const updRes = await h.sendMessage({ type: "UPDATE_SETTINGS", settings: nextSettings });
  assert.equal(updRes.ok, true);
  assert.equal(updRes.desktopState.connected, true);
  assert.equal(updRes.desktopState.managingNetwork, true);
  assert.ok(
    updRes.settings.userRules.some((r) => r.rule === "||after-switch.example^"),
    "Switching standalone -> auto must auto-sync on connect"
  );

  // Deleting a rule while already connected must NOT resurrect it immediately
  const trimmedSettings = clone(updRes.settings);
  trimmedSettings.userRules = trimmedSettings.userRules.filter(
    (r) => r.rule !== "||after-switch.example^"
  );
  const delRes = await h.sendMessage({ type: "UPDATE_SETTINGS", settings: trimmedSettings });
  assert.ok(!delRes.settings.userRules.some((r) => r.rule === "||after-switch.example^"));
});

test("10. Concurrency: simultaneous reconnects dedupe sync & slow probe cannot clobber standalone switch", async () => {
  const bridge = new MockDesktopBridge({
    online: true,
    protectionEnabled: true,
    userRules: [{ id: "d1", rule: "||race-desk.example^", enabled: true }],
  });
  bridge.delayMs = 40;
  const h = await createBackgroundTestHarness({ bridge });

  // Fire heartbeat + GET_STATE concurrently while disconnected
  const [, stateRes] = await Promise.all([
    h.triggerAlarm("rg-desktop-heartbeat"),
    h.sendMessage({ type: "GET_STATE" }),
  ]);
  assert.equal(stateRes.desktopState.connected, true);
  const syncCalls = bridge.requests.filter((r) => r.pathname === "/api/v1/sync");
  assert.equal(syncCalls.length, 1, `Expected 1 sync call, got ${syncCalls.length}`);

  // Start a slow heartbeat while user switches to standalone mode
  const nextSettings = clone(stateRes.settings);
  nextSettings.desktop.mode = "standalone";
  const [updRes] = await Promise.all([
    h.sendMessage({ type: "UPDATE_SETTINGS", settings: nextSettings }),
    h.triggerAlarm("rg-desktop-heartbeat"),
  ]);
  assert.equal(updRes.desktopState.connected, false);
  assert.equal(h.sessionData.rg_desktop_state.connected, false);
  assert.equal(h.sessionData.rg_desktop_state.managingNetwork, false);
  assert.equal(h.state.enabledRulesets.size, 5);
});

test("11. autoSyncRules=false skips auto-sync on connect but allows manual sync", async () => {
  const bridge = new MockDesktopBridge({
    online: true,
    protectionEnabled: true,
    userRules: [{ id: "d1", rule: "||manual-only.example^", enabled: true }],
  });
  const localData = {
    rg_settings: {
      protectionEnabled: true,
      userRules: [],
      allowlist: [],
      desktop: { mode: "auto", bridgePort: 18081, autoSyncRules: false },
    },
  };
  const h = await createBackgroundTestHarness({ bridge, localData });

  const stateRes = await h.sendMessage({ type: "GET_STATE" });
  assert.equal(stateRes.desktopState.connected, true);
  assert.equal(stateRes.settings.userRules.length, 0);
  assert.equal(bridge.requests.filter((r) => r.pathname === "/api/v1/sync").length, 0);

  const manual = await h.sendMessage({ type: "SYNC_WITH_DESKTOP" });
  assert.equal(manual.ok, true);
  assert.equal(manual.settings.userRules.length, 1);
  assert.equal(manual.settings.userRules[0].rule, "||manual-only.example^");
});

test("12. Firefox badge transitions clear per-tab badges on PC mode & clear global PC badge offline", async () => {
  const bridge = new MockDesktopBridge({ online: true, protectionEnabled: true });
  const h = await createBackgroundTestHarness({
    bridge,
    browser: "firefox",
    sessionData: { rg_tab_stats: { "1": { blocked: 7, bytesSaved: 1000 } } },
  });
  h.state.tabBadgeText.set(1, "7");

  await h.sendMessage({ type: "GET_STATE", tabId: 1 });
  assert.equal(h.state.globalBadgeText, "PC");
  assert.equal(h.state.tabBadgeText.get(1), "");

  bridge.online = false;
  await h.triggerAlarm("rg-desktop-heartbeat");
  assert.equal(h.state.globalBadgeText, "");
  assert.equal(h.state.tabBadgeText.get(1), "7");
});

test("13. Browser restart (cleared session storage) triggers onStartup reconnect & auto-sync", async () => {
  const bridge = new MockDesktopBridge({
    online: false,
    protectionEnabled: true,
    userRules: [{ id: "d-restart", rule: "||from-desktop-restart.example^", enabled: true }],
  });
  const sharedLocal = {};

  // Session 1: offline edit
  const h1 = await createBackgroundTestHarness({ bridge, localData: sharedLocal, sessionData: {} });
  await h1.sendMessage({ type: "ADD_QUICK_RULE", rule: "||before-restart.example^" });
  assert.equal(sharedLocal.rg_pending_desktop_sync, true);

  // Session 2: desktop comes online, browser restarts (fresh sessionData, preserved localData)
  bridge.online = true;
  const h2 = await createBackgroundTestHarness({ bridge, localData: sharedLocal, sessionData: {} });
  await h2.triggerStartup();

  assert.equal(h2.sessionData.rg_desktop_state.connected, true);
  assert.equal(h2.sessionData.rg_desktop_state.managingNetwork, true);
  assert.equal(sharedLocal.rg_pending_desktop_sync, false);
  assert.ok(bridge.userRules.some((r) => r.rule === "||before-restart.example^"));
  assert.ok(
    sharedLocal.rg_settings.userRules.some((r) => r.rule === "||from-desktop-restart.example^")
  );
});

test("14. A connected desktop without the active proxy keeps browser filtering enabled", async () => {
  const bridge = new MockDesktopBridge({ online: true, protectionEnabled: true });
  bridge.managingNetwork = false;
  const h = await createBackgroundTestHarness({ bridge });
  await h.triggerStartup();
  assert.equal(h.sessionData.rg_desktop_state.connected, true);
  assert.equal(h.sessionData.rg_desktop_state.managingNetwork, false);
  bridge.managingNetwork = true;
  await h.triggerAlarm("rg-desktop-heartbeat");
  assert.equal(h.sessionData.rg_desktop_state.managingNetwork, true);
  bridge.managingNetwork = false;
  await h.triggerAlarm("rg-desktop-heartbeat");
  assert.equal(h.sessionData.rg_desktop_state.managingNetwork, false);
});

test("15. GET_PAGE_COSMETICS serves pre-indexed rules and invalidates on subscription update", async () => {
  const localData = {
    rg_settings: {
      protectionEnabled: true,
      subscriptions: [
        {
          id: "sub-1",
          name: "Test Sub",
          url: "https://example.com/sub.txt",
          enabled: true,
          ruleCount: 3,
          lastUpdated: "2027-01-01T00:00:00.000Z",
          lastError: null,
        },
      ],
      userRules: [],
      allowlist: [],
      desktop: { mode: "standalone", bridgePort: 18081, autoSyncRules: false },
    },
    rg_sub_texts: {
      "sub-1": [
        "example.com,~news.example.com##.sub-banner",
        "example.com##+js(set-constant, __subFlag, true)",
        "other.example##.other-only",
      ].join("\n"),
    },
  };
  const h = await createBackgroundTestHarness({ localData });

  const hit = await h.sendMessage({ type: "GET_PAGE_COSMETICS", hostname: "www.example.com" });
  assert.equal(hit.ok, true);
  assert.deepEqual(hit.selectors, [".sub-banner"]);
  assert.deepEqual(hit.scriptlets, [{ name: "set-constant", args: ["__subFlag", "true"] }]);

  const excluded = await h.sendMessage({ type: "GET_PAGE_COSMETICS", hostname: "news.example.com" });
  assert.deepEqual(excluded.selectors, []);

  // Update subscription text & lastUpdated -> cache must invalidate
  localData.rg_sub_texts["sub-1"] = "example.com##.refreshed-banner\n";
  localData.rg_settings.subscriptions[0].lastUpdated = "2027-01-01T01:00:00.000Z";
  const refreshed = await h.sendMessage({ type: "GET_PAGE_COSMETICS", hostname: "www.example.com" });
  assert.deepEqual(refreshed.selectors, [".refreshed-banner"]);
  assert.deepEqual(refreshed.scriptlets, []);

  // Disabling all subscriptions returns empty immediately
  localData.rg_settings.subscriptions[0].enabled = false;
  const disabled = await h.sendMessage({ type: "GET_PAGE_COSMETICS", hostname: "www.example.com" });
  assert.deepEqual(disabled.selectors, []);
  assert.deepEqual(disabled.scriptlets, []);
});

async function runAll() {
  let passed = 0;
  for (const t of tests) {
    try {
      await t.fn();
      console.log(`PASS: ${t.name}`);
      passed++;
    } catch (err) {
      console.error(`FAIL: ${t.name}`);
      console.error(err);
      process.exitCode = 1;
      break;
    }
  }
  if (!process.exitCode) {
    console.log(`\n✅ All ${passed}/${tests.length} background sync/offline/reconnect simulation tests PASSED!`);
  }
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  await runAll();
}
