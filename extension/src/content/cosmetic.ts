import { cosmeticMatchesHost, parseCosmeticRule } from "../shared/adblockParser";
import { resolveHostScriptlets } from "../shared/scriptlets";
import { getSettings, isDomainAllowlisted } from "../shared/storage";
import type { PageCosmeticsResponse } from "../shared/types";

interface StarterCosmetic {
  globalSelectors: string[];
  domainSelectors: Record<string, string[]>;
}

const STYLE_ID = "adgod-ext-cosmetic";
const TOAST_HOST_ID = "adgod-ext-toast-host";
const PICKER_HOST_ID = "adgod-picker-host";
const WEBRTC_GUARD_ID = "adgod-ext-webrtc-guard";

let cachedStarterCosmetic: StarterCosmetic | null = null;

let shieldObserver: MutationObserver | null = null;
let shieldFrame: number | null = null;
let shieldTimer: ReturnType<typeof setTimeout> | null = null;
let shieldLastRun = 0;
const SHIELD_THROTTLE_MS = 150;
let revision = 0;
const hidden = new Map<HTMLElement | SVGElement, { value: string; priority: string }>();
let shieldApplying = false;
let activeEnforcedSelectors: string[] = [];
let activeHostname = "";

function hostMatches(hostname: string, target: string): boolean {
  const h = hostname.toLowerCase();
  const t = target.toLowerCase();
  return h === t || h.endsWith(`.${t}`);
}

function isExtensionOwned(el: Element): boolean {
  if (el.id === PICKER_HOST_ID || el.id === TOAST_HOST_ID || el.id === STYLE_ID) {
    return true;
  }
  const picker = document.getElementById(PICKER_HOST_ID);
  if (picker && picker.contains(el)) return true;
  const toast = document.getElementById(TOAST_HOST_ID);
  if (toast && toast.contains(el)) return true;
  return false;
}

function isThirdPartyUrl(rawUrl: string, hostname: string): boolean {
  if (!rawUrl || !/^https?:\/\//i.test(rawUrl)) return false;
  try {
    const u = new URL(rawUrl, location.href);
    const targetHost = u.hostname.toLowerCase();
    const cur = hostname.toLowerCase();
    return targetHost !== cur && !targetHost.endsWith(`.${cur}`) && !cur.endsWith(`.${targetHost}`);
  } catch {
    return false;
  }
}

function restoreElement(el: HTMLElement | SVGElement): void {
  const saved = hidden.get(el);
  if (!saved) return;
  if (el.style.display === "none" && el.style.getPropertyPriority("display") === "important") {
    if (saved.value) el.style.setProperty("display", saved.value, saved.priority);
    else el.style.removeProperty("display");
  }
  hidden.delete(el);
}

function forceHideElement(el: Element): void {
  if (isExtensionOwned(el)) return;
  if (el instanceof HTMLElement || el instanceof SVGElement) {
    if (el.style.getPropertyValue("display") !== "none" || el.style.getPropertyPriority("display") !== "important") {
      hidden.set(el, { value: el.style.display, priority: el.style.getPropertyPriority("display") });
      el.style.setProperty("display", "none", "important");
    }
  }
}

function enforceDomShield(): void {
  if (shieldApplying || !document.documentElement || !activeEnforcedSelectors.length) return;
  shieldApplying = true;
  try {
    const matches = new Set<Element>();
    if (hostMatches(activeHostname, "pan.huang1111.cn")) {
      document.querySelectorAll("meta#cloudreve-vignette-original, script[data-cloudreve-ad-script]").forEach((el) => {
        if (activeEnforcedSelectors.some((s) => el.matches(s))) el.remove();
      });
      if (activeEnforcedSelectors.includes("script[data-zone]")) {
        document.querySelectorAll("script[data-zone]").forEach((el) => {
          const src = el.getAttribute("src") || "";
          const isKnownAdScript = /vignette\.min\.js|tag\.min\.js|nap5k\.com|n6wxm\.com|monetag|propeller|rtmark\.net|ldrws\.com|jhnwr\.com/i.test(src);
          if (isKnownAdScript || isThirdPartyUrl(src, activeHostname)) el.remove();
        });
      }
    }

    // Enforce domain-specific and user selectors, restoring recycled DOM nodes.
    for (const selector of activeEnforcedSelectors) {
      try {
        document.querySelectorAll(selector).forEach((el) => {
          matches.add(el);
        });
      } catch {
        // ignore invalid user selector syntax
      }
    }
    for (const el of hidden.keys()) {
      if (!matches.has(el)) restoreElement(el);
    }
    matches.forEach(forceHideElement);
  } finally {
    shieldApplying = false;
  }
}

function scheduleShieldEnforce(): void {
  if (shieldFrame !== null || shieldTimer !== null) return;
  const elapsed = Date.now() - shieldLastRun;
  const wait = elapsed >= SHIELD_THROTTLE_MS ? 0 : SHIELD_THROTTLE_MS - elapsed;
  const queueFrame = () => {
    shieldTimer = null;
    shieldFrame = requestAnimationFrame(() => {
      shieldFrame = null;
      shieldLastRun = Date.now();
      enforceDomShield();
    });
  };
  if (wait === 0) queueFrame();
  else shieldTimer = setTimeout(queueFrame, wait);
}

function ensureShieldObserver(): void {
  if (shieldObserver || !document.documentElement) return;
  shieldObserver = new MutationObserver(() => {
    if (!shieldApplying) {
      scheduleShieldEnforce();
    }
  });
  shieldObserver.observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ["style", "class"],
  });
}

function disconnectShieldObserver(): void {
  if (shieldObserver) {
    shieldObserver.disconnect();
    shieldObserver = null;
  }
  activeEnforcedSelectors = [];
  if (shieldTimer !== null) clearTimeout(shieldTimer);
  shieldTimer = null;
  if (shieldFrame !== null) cancelAnimationFrame(shieldFrame);
  shieldFrame = null;
  for (const el of hidden.keys()) restoreElement(el);
}

async function applyCosmeticStyles(): Promise<void> {
  const current = ++revision;
  try {
    const settings = await getSettings();
    if (current !== revision) return;
    const existing = document.getElementById(STYLE_ID);
    const hostname = location.hostname;

    if (!settings.protectionEnabled || isDomainAllowlisted(hostname, settings)) {
      if (existing) existing.remove();
      disconnectShieldObserver();
      document.getElementById(WEBRTC_GUARD_ID)?.remove();
      return;
    }

    const selectors = new Set<string>();
    const enforced = new Set<string>();
    const exceptions = new Set<string>();

    // Load bundled cosmetic starter selectors (cached after first read)
    try {
      let starter = cachedStarterCosmetic;
      if (!starter) {
        const resp = await fetch(chrome.runtime.getURL("rules/cosmetic_starter.json"));
        if (resp.ok) {
          starter = (await resp.json()) as StarterCosmetic;
          cachedStarterCosmetic = starter;
        }
      }
      if (starter) {
        for (const s of starter.globalSelectors ?? []) selectors.add(s);
        for (const [dom, list] of Object.entries(starter.domainSelectors ?? {})) {
          if (hostMatches(hostname, dom)) {
            for (const s of list) {
              selectors.add(s);
              enforced.add(s);
            }
          }
        }
      }
    } catch {
      // ignore fetch errors on restricted frames
    }

    function addRule(rule: string, inline: boolean): void {
      const parsed = parseCosmeticRule(rule);
      if (!parsed || !cosmeticMatchesHost(parsed.domains, hostname)) return;
      if (parsed.isException) exceptions.add(parsed.selector);
      else {
        selectors.add(parsed.selector);
        if (inline) enforced.add(parsed.selector);
      }
    }
    const userScriptletLines: string[] = [];
    const subScriptlets: { name: string; args: string[] }[] = [];
    const subScriptletExceptions: string[] = [];
    const hasEnabledSubs = settings.subscriptions.some((s) => s.enabled);
    if (hasEnabledSubs) {
      try {
        const resp = (await chrome.runtime.sendMessage({
          type: "GET_PAGE_COSMETICS",
          hostname,
        })) as ({ ok?: boolean } & Partial<PageCosmeticsResponse>) | undefined;
        if (resp?.ok) {
          for (const sel of resp.selectors ?? []) selectors.add(sel);
          for (const exc of resp.exceptions ?? []) exceptions.add(exc);
          for (const call of resp.scriptlets ?? []) subScriptlets.push(call);
          for (const excRule of resp.scriptletExceptionRules ?? []) {
            subScriptletExceptions.push(excRule);
          }
        }
      } catch {
        // ignore background unavailable during teardown
      }
    }
    for (const entry of settings.userRules) {
      if (!entry.enabled) continue;
      if (entry.rule.includes("##+js(") || entry.rule.includes("#@#+js(")) {
        userScriptletLines.push(entry.rule);
      } else {
        addRule(entry.rule, true);
      }
    }
    if (current !== revision) return;

    const mergedScriptletRules = [
      ...subScriptletExceptions,
      ...subScriptlets.map((c) => `${hostname}##+js(${[c.name, ...c.args].join(", ")})`),
      ...userScriptletLines,
    ];
    const scriptlets =
      mergedScriptletRules.length > 0
        ? resolveHostScriptlets(mergedScriptletRules, hostname)
        : [];
    if (scriptlets.length > 0) {
      chrome.runtime
        .sendMessage({ type: "INJECT_SCRIPTLETS", calls: scriptlets })
        .catch(() => {});
    }

    for (const exc of exceptions) {
      selectors.delete(exc);
      enforced.delete(exc);
    }

    // Parse each selector independently: unsupported syntax must not invalidate
    // neighboring rules. Do not interpret scriptlets or declarations as CSS.
    const finalList = Array.from(selectors).filter((s) => {
      try {
        if (/[{}]/.test(s)) return false;
        document.documentElement.matches(s);
        return true;
      } catch { return false; }
    });
    disconnectShieldObserver();
    activeHostname = hostname;
    activeEnforcedSelectors = finalList.filter((s) => enforced.has(s));

    if (finalList.length > 0) {
      let styleEl = existing as HTMLStyleElement | null;
      if (!styleEl) {
        styleEl = document.createElement("style");
        styleEl.id = STYLE_ID;
        (document.head || document.documentElement).appendChild(styleEl);
      }
      styleEl.textContent = finalList.map((s) => `${s} { display: none !important; }`).join("\n");
    } else if (existing) {
      existing.remove();
    }

    // Start active inline-!important enforcer + MutationObserver
    if (activeEnforcedSelectors.length) {
      enforceDomShield();
      ensureShieldObserver();
    }

    // Optional WebRTC marker
    if (!settings.stealth.blockWebrtc) document.getElementById(WEBRTC_GUARD_ID)?.remove();
    else if (!document.getElementById(WEBRTC_GUARD_ID)) {
      const marker = document.createElement("meta");
      marker.id = WEBRTC_GUARD_ID;
      marker.setAttribute("name", "adgod-webrtc-shield");
      marker.setAttribute("content", "active");
      (document.head || document.documentElement).appendChild(marker);
    }
  } catch {
    // ignore errors on detached/restricted documents
  }
}

function showShadowToast(text: string, kind: "ok" | "err" | "info" = "ok"): void {
  if (!document.documentElement) return;
  let host = document.getElementById(TOAST_HOST_ID);
  if (!host) {
    host = document.createElement("div");
    host.id = TOAST_HOST_ID;
    host.style.cssText = "all: initial; position: fixed; top: 18px; right: 18px; z-index: 2147483647;";
    host.attachShadow({ mode: "open" });
    document.documentElement.appendChild(host);
  }
  const shadow = host.shadowRoot!;
  const accent = kind === "err" ? "#f26860" : kind === "info" ? "#60a5fa" : "#6ed084";
  const box = document.createElement("div");
  box.style.cssText = `
    font-family: "Segoe UI", system-ui, sans-serif;
    font-size: 13px;
    font-weight: 500;
    color: #f3f4f6;
    background: rgba(24, 25, 30, 0.94);
    border: 1px solid ${accent};
    border-radius: 10px;
    padding: 10px 14px;
    margin-bottom: 8px;
    box-shadow: 0 12px 32px rgba(0,0,0,0.4);
  `;
  box.textContent = text;
  shadow.appendChild(box);
  window.setTimeout(() => {
    box.remove();
    if (shadow.children.length === 0) host?.remove();
  }, 3000);
}

void applyCosmeticStyles();

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type === "SHOW_TOAST") {
    showShadowToast(String(msg.text ?? ""), msg.kind ?? "ok");
    sendResponse({ ok: true });
    return true;
  }
  if (msg?.type === "REFRESH_COSMETIC") {
    void applyCosmeticStyles();
    sendResponse({ ok: true });
    return true;
  }
  return false;
});
