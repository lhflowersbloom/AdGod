import { cosmeticMatchesHost } from "./adblockParser";

export type CanonicalScriptletName =
  | "noopjs"
  | "set-constant"
  | "abort-on-property-read"
  | "abort-on-property-write"
  | "no-setTimeout-if"
  | "no-setInterval-if"
  | "no-window-open-if"
  | "remove-attr"
  | "remove-class"
  | "addEventListener-defuser";

export interface ScriptletCall {
  name: CanonicalScriptletName;
  args: string[];
}

export interface ParsedScriptletRule {
  domains: string[];
  name: CanonicalScriptletName | "";
  args: string[];
  isException: boolean;
}

const SCRIPTLET_ALIASES: Record<string, CanonicalScriptletName> = {
  noopjs: "noopjs",
  noop: "noopjs",
  "noop.js": "noopjs",
  "ubo-noop.js": "noopjs",
  "set-constant": "set-constant",
  set: "set-constant",
  "set.js": "set-constant",
  "set-constant.js": "set-constant",
  "ubo-set-constant.js": "set-constant",
  "abort-on-property-read": "abort-on-property-read",
  aopr: "abort-on-property-read",
  "aopr.js": "abort-on-property-read",
  "abort-on-property-read.js": "abort-on-property-read",
  "abort-on-property-write": "abort-on-property-write",
  aopw: "abort-on-property-write",
  "aopw.js": "abort-on-property-write",
  "abort-on-property-write.js": "abort-on-property-write",
  "no-settimeout-if": "no-setTimeout-if",
  nostif: "no-setTimeout-if",
  "nostif.js": "no-setTimeout-if",
  "no-settimeout-if.js": "no-setTimeout-if",
  "settimeout-defuser.js": "no-setTimeout-if",
  "no-setinterval-if": "no-setInterval-if",
  nosiif: "no-setInterval-if",
  "nosiif.js": "no-setInterval-if",
  "no-setinterval-if.js": "no-setInterval-if",
  "setinterval-defuser.js": "no-setInterval-if",
  "no-window-open-if": "no-window-open-if",
  nowoif: "no-window-open-if",
  "nowoif.js": "no-window-open-if",
  "no-window-open-if.js": "no-window-open-if",
  "window.open-defuser.js": "no-window-open-if",
  "remove-attr": "remove-attr",
  ra: "remove-attr",
  "ra.js": "remove-attr",
  "remove-attr.js": "remove-attr",
  "remove-class": "remove-class",
  rc: "remove-class",
  "rc.js": "remove-class",
  "remove-class.js": "remove-class",
  "addeventlistener-defuser": "addEventListener-defuser",
  aeld: "addEventListener-defuser",
  "aeld.js": "addEventListener-defuser",
  "addeventlistener-defuser.js": "addEventListener-defuser",
};

export function normalizeScriptletName(raw: string): CanonicalScriptletName | null {
  const key = raw.trim().toLowerCase();
  return SCRIPTLET_ALIASES[key] ?? null;
}

function splitScriptletArgs(inner: string): string[] {
  const out: string[] = [];
  let current = "";
  let quote: string | null = null;
  let escape = false;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (escape) {
      current += ch;
      escape = false;
      continue;
    }
    if (ch === "\\") {
      escape = true;
      continue;
    }
    if (quote) {
      if (ch === quote) quote = null;
      else current += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === ",") {
      out.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  const tail = current.trim();
  if (tail.length > 0 || out.length > 0) out.push(tail);
  return out;
}

export function parseScriptletRule(rawRule: string): ParsedScriptletRule | null {
  const line = rawRule.trim();
  if (!line || line.startsWith("!")) return null;

  let isException = false;
  let idx = line.indexOf("#@#+js(");
  let markerLen = 7;
  if (idx >= 0) {
    isException = true;
  } else {
    idx = line.indexOf("##+js(");
    markerLen = 6;
    if (idx < 0) return null;
  }
  if (!line.endsWith(")")) return null;

  const domains = line
    .slice(0, idx)
    .split(",")
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean);
  const inner = line.slice(idx + markerLen, -1).trim();
  if (!inner) {
    return isException ? { domains, name: "", args: [], isException: true } : null;
  }
  const parts = splitScriptletArgs(inner);
  if (parts.length === 0 || !parts[0]) return null;
  const canonical = normalizeScriptletName(parts[0]);
  if (!canonical) return null;
  return {
    domains,
    name: canonical,
    args: parts.slice(1, 5),
    isException,
  };
}

export function resolveHostScriptlets(
  rules: string[],
  hostname: string,
  maxCalls = 32
): ScriptletCall[] {
  const active: ScriptletCall[] = [];
  const seen = new Set<string>();
  const blanketDisabled = { all: false };
  const disabledNames = new Set<string>();
  const disabledExact = new Set<string>();

  for (const raw of rules) {
    const parsed = parseScriptletRule(raw);
    if (!parsed || !cosmeticMatchesHost(parsed.domains, hostname)) continue;
    if (parsed.isException) {
      if (!parsed.name) {
        blanketDisabled.all = true;
      } else if (parsed.args.length === 0) {
        disabledNames.add(parsed.name);
      } else {
        disabledExact.add(`${parsed.name}\0${parsed.args.join("\0")}`);
      }
      continue;
    }
    if (!parsed.name) continue;
    const key = `${parsed.name}\0${parsed.args.join("\0")}`;
    if (seen.has(key)) continue;
    seen.add(key);
    active.push({ name: parsed.name, args: parsed.args });
  }

  if (blanketDisabled.all) return [];
  const filtered: ScriptletCall[] = [];
  for (const call of active) {
    const exactKey = `${call.name}\0${call.args.join("\0")}`;
    if (disabledNames.has(call.name) || disabledExact.has(exactKey)) continue;
    filtered.push(call);
    if (filtered.length >= maxCalls) break;
  }
  return filtered;
}

/**
 * Self-contained MAIN-world executor passed to `chrome.scripting.executeScript`.
 * IMPORTANT: Do NOT reference any outer imports or closures in this function.
 */
export function executeScriptletsInMainWorld(calls: { name: string; args: string[] }[]): void {
  const win = window as unknown as Record<string, unknown>;
  let applied = win.__adgodAppliedScriptlets as Set<string> | undefined;
  if (!(applied instanceof Set)) {
    applied = new Set<string>();
    try {
      Object.defineProperty(win, "__adgodAppliedScriptlets", {
        value: applied,
        configurable: true,
        writable: false,
        enumerable: false,
      });
    } catch {
      // ignore
    }
  }

  function resolveParent(chain: string): { target: Record<string, unknown>; leaf: string } | null {
    const parts = chain.split(".");
    let target = window as unknown as Record<string, unknown>;
    for (let i = 0; i < parts.length - 1; i++) {
      const p = parts[i];
      if (!p || p === "__proto__" || p === "constructor" || p === "prototype") return null;
      if (target[p] === undefined || target[p] === null) target[p] = {};
      target = target[p] as Record<string, unknown>;
      if (typeof target !== "object" && typeof target !== "function") return null;
    }
    const leaf = parts[parts.length - 1];
    if (!leaf || leaf === "__proto__" || leaf === "constructor" || leaf === "prototype") return null;
    return { target, leaf };
  }

  for (let i = 0; i < calls.length; i++) {
    const call = calls[i];
    if (!call || typeof call.name !== "string") continue;
    const args = Array.isArray(call.args) ? call.args : [];
    const dedupeKey = `${call.name}\0${args.join("\0")}`;
    if (applied.has(dedupeKey)) continue;
    applied.add(dedupeKey);

    try {
      switch (call.name) {
        case "noopjs":
          break;
        case "set-constant": {
          const chain = args[0] || "";
          const rawVal = args[1] ?? "";
          if (!chain) break;
          let value: unknown;
          if (rawVal === "undefined") value = undefined;
          else if (rawVal === "false") value = false;
          else if (rawVal === "true") value = true;
          else if (rawVal === "null") value = null;
          else if (rawVal === "''" || rawVal === "emptyStr") value = "";
          else if (rawVal === "emptyObj") value = {};
          else if (rawVal === "emptyArr") value = [];
          else if (rawVal === "noopFunc") value = function () {};
          else if (rawVal === "trueFunc") value = function () { return true; };
          else if (rawVal === "falseFunc") value = function () { return false; };
          else if (/^-?\d+(\.\d+)?$/.test(rawVal)) {
            const num = Number(rawVal);
            if (!isFinite(num)) break;
            value = num;
          } else {
            break;
          }
          const loc = resolveParent(chain);
          if (!loc) break;
          Object.defineProperty(loc.target, loc.leaf, {
            configurable: true,
            get() { return value; },
            set() {},
          });
          break;
        }
        case "abort-on-property-read": {
          const chain = args[0] || "";
          if (!chain) break;
          const loc = resolveParent(chain);
          if (!loc) break;
          const marker = "adgod-abort-" + Math.random().toString(36).slice(2);
          Object.defineProperty(loc.target, loc.leaf, {
            configurable: true,
            get() { throw new ReferenceError(marker); },
            set() {},
          });
          break;
        }
        case "abort-on-property-write": {
          const chain = args[0] || "";
          if (!chain) break;
          const loc = resolveParent(chain);
          if (!loc) break;
          const marker = "adgod-abort-" + Math.random().toString(36).slice(2);
          const current = loc.target[loc.leaf];
          Object.defineProperty(loc.target, loc.leaf, {
            configurable: true,
            get() { return current; },
            set() { throw new ReferenceError(marker); },
          });
          break;
        }
        case "no-setTimeout-if": {
          const needle = args[0] || "";
          const delayArg = args[1] || "";
          if (!needle) break;
          const targetDelay = /^\d+$/.test(delayArg) ? Number(delayArg) : null;
          const orig = window.setTimeout;
          if (typeof orig !== "function") break;
          window.setTimeout = function (this: unknown, fn: TimerHandler, delay?: number, ...rest: unknown[]) {
            try {
              const matchNeedle = String(fn).indexOf(needle) !== -1;
              const matchDelay = targetDelay === null || Number(delay) === targetDelay;
              if (matchNeedle && matchDelay) return 0 as unknown as number;
            } catch {
              // ignore
            }
            return orig.call(this, fn, delay, ...rest);
          } as typeof window.setTimeout;
          break;
        }
        case "no-setInterval-if": {
          const needle = args[0] || "";
          const delayArg = args[1] || "";
          if (!needle) break;
          const targetDelay = /^\d+$/.test(delayArg) ? Number(delayArg) : null;
          const orig = window.setInterval;
          if (typeof orig !== "function") break;
          window.setInterval = function (this: unknown, fn: TimerHandler, delay?: number, ...rest: unknown[]) {
            try {
              const matchNeedle = String(fn).indexOf(needle) !== -1;
              const matchDelay = targetDelay === null || Number(delay) === targetDelay;
              if (matchNeedle && matchDelay) return 0 as unknown as number;
            } catch {
              // ignore
            }
            return orig.call(this, fn, delay, ...rest);
          } as typeof window.setInterval;
          break;
        }
        case "no-window-open-if": {
          const needle = args[0] || "";
          const orig = window.open;
          if (typeof orig !== "function") break;
          window.open = function (this: unknown, url?: string | URL, target?: string, features?: string) {
            try {
              const s = String(url || "");
              if (!needle || s.indexOf(needle) !== -1) return null;
            } catch {
              // ignore
            }
            return orig.call(this, url, target, features);
          };
          break;
        }
        case "remove-attr": {
          const attrsRaw = args[0] || "";
          if (!attrsRaw) break;
          const attrs = attrsRaw.split("|").map((s) => s.trim()).filter(Boolean);
          const sel = args[1] || attrs.map((a) => `[${a}]`).join(",");
          if (!sel) break;
          const apply = () => {
            try {
              const nodes = document.querySelectorAll(sel);
              for (let n = 0; n < nodes.length; n++) {
                for (let a = 0; a < attrs.length; a++) nodes[n].removeAttribute(attrs[a]);
              }
            } catch {
              // ignore
            }
          };
          apply();
          document.addEventListener("DOMContentLoaded", apply, { once: true });
          break;
        }
        case "remove-class": {
          const classesRaw = args[0] || "";
          if (!classesRaw) break;
          const classes = classesRaw.split("|").map((s) => s.trim()).filter(Boolean);
          const sel = args[1] || classes.map((c) => `.${c}`).join(",");
          if (!sel) break;
          const apply = () => {
            try {
              const nodes = document.querySelectorAll(sel);
              for (let n = 0; n < nodes.length; n++) {
                for (let c = 0; c < classes.length; c++) nodes[n].classList.remove(classes[c]);
              }
            } catch {
              // ignore
            }
          };
          apply();
          document.addEventListener("DOMContentLoaded", apply, { once: true });
          break;
        }
        case "addEventListener-defuser": {
          const typeNeedle = args[0] || "";
          const bodyNeedle = args[1] || "";
          if (!typeNeedle && !bodyNeedle) break;
          const orig = EventTarget.prototype.addEventListener;
          if (typeof orig !== "function") break;
          EventTarget.prototype.addEventListener = function (
            this: EventTarget,
            type: string,
            listener: EventListenerOrEventListenerObject | null,
            options?: boolean | AddEventListenerOptions
          ) {
            try {
              const t = String(type || "");
              const matchType = !typeNeedle || t === typeNeedle || t.indexOf(typeNeedle) !== -1;
              const matchBody = !bodyNeedle || String(listener || "").indexOf(bodyNeedle) !== -1;
              if (matchType && matchBody) return;
            } catch {
              // ignore
            }
            return orig.call(this, type, listener, options);
          };
          break;
        }
      }
    } catch {
      // ignore per-scriptlet failures
    }
  }
}
