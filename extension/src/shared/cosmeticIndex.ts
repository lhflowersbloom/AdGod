import { parseCosmeticRule } from "./adblockParser";
import { parseScriptletRule, type CanonicalScriptletName, type ScriptletCall } from "./scriptlets";

export interface IndexedCosmeticEntry {
  selector: string;
  excludes?: string[];
}

export interface IndexedScriptletEntry {
  name: CanonicalScriptletName | "";
  args: string[];
  excludes?: string[];
  raw: string;
}

export interface CompiledSubCosmeticIndex {
  byDomain: Record<string, IndexedCosmeticEntry[]>;
  excByDomain: Record<string, IndexedCosmeticEntry[]>;
  global: IndexedCosmeticEntry[];
  globalExc: IndexedCosmeticEntry[];
  scriptletsByDomain: Record<string, IndexedScriptletEntry[]>;
  scriptletExcByDomain: Record<string, IndexedScriptletEntry[]>;
  globalScriptlets: IndexedScriptletEntry[];
  globalScriptletExc: IndexedScriptletEntry[];
}

export interface HostCosmeticLookup {
  selectors: string[];
  exceptions: string[];
  scriptlets: ScriptletCall[];
  scriptletExceptionRules: string[];
}

function splitDomains(domains: string[]): { positives: string[]; excludes: string[] } {
  const positives: string[] = [];
  const excludes: string[] = [];
  for (const d of domains) {
    if (d.startsWith("~")) {
      const clean = d.slice(1);
      if (clean) excludes.push(clean);
    } else if (d) {
      positives.push(d);
    }
  }
  return { positives, excludes };
}

function pushMap<T>(map: Record<string, T[]>, key: string, value: T): void {
  let bucket = map[key];
  if (!bucket) {
    bucket = [];
    map[key] = bucket;
  }
  bucket.push(value);
}

export function buildCosmeticIndexFromTexts(texts: string[]): CompiledSubCosmeticIndex {
  const index: CompiledSubCosmeticIndex = {
    byDomain: Object.create(null) as Record<string, IndexedCosmeticEntry[]>,
    excByDomain: Object.create(null) as Record<string, IndexedCosmeticEntry[]>,
    global: [],
    globalExc: [],
    scriptletsByDomain: Object.create(null) as Record<string, IndexedScriptletEntry[]>,
    scriptletExcByDomain: Object.create(null) as Record<string, IndexedScriptletEntry[]>,
    globalScriptlets: [],
    globalScriptletExc: [],
  };

  for (const text of texts) {
    if (typeof text !== "string" || !text) continue;
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (!line || line[0] === "!") continue;

      if (line.includes("##+js(") || line.includes("#@#+js(")) {
        const parsed = parseScriptletRule(line);
        if (!parsed) continue;
        const { positives, excludes } = splitDomains(parsed.domains);
        const entry: IndexedScriptletEntry = {
          name: parsed.name,
          args: parsed.args,
          raw: line,
          ...(excludes.length > 0 ? { excludes } : {}),
        };
        if (positives.length === 0) {
          if (parsed.isException) index.globalScriptletExc.push(entry);
          else index.globalScriptlets.push(entry);
        } else {
          const targetMap = parsed.isException
            ? index.scriptletExcByDomain
            : index.scriptletsByDomain;
          for (const dom of positives) pushMap(targetMap, dom, entry);
        }
        continue;
      }

      if (line.includes("##") || line.includes("#@#")) {
        const parsed = parseCosmeticRule(line);
        if (!parsed) continue;
        const { positives, excludes } = splitDomains(parsed.domains);
        const entry: IndexedCosmeticEntry = {
          selector: parsed.selector,
          ...(excludes.length > 0 ? { excludes } : {}),
        };
        if (positives.length === 0) {
          if (parsed.isException) index.globalExc.push(entry);
          else index.global.push(entry);
        } else {
          const targetMap = parsed.isException ? index.excByDomain : index.byDomain;
          for (const dom of positives) pushMap(targetMap, dom, entry);
        }
      }
    }
  }

  return index;
}

function isExcluded(host: string, excludes?: string[]): boolean {
  if (!excludes || excludes.length === 0) return false;
  for (let i = 0; i < excludes.length; i++) {
    const ex = excludes[i];
    if (host === ex || host.endsWith(`.${ex}`)) return true;
  }
  return false;
}

function hostnameSuffixes(hostname: string): string[] {
  const clean = hostname.trim().replace(/\.$/, "").toLowerCase();
  if (!clean) return [];
  const out: string[] = [clean];
  let dot = clean.indexOf(".");
  while (dot >= 0 && dot < clean.length - 1) {
    out.push(clean.slice(dot + 1));
    dot = clean.indexOf(".", dot + 1);
  }
  return out;
}

export function lookupHostInCosmeticIndex(
  index: CompiledSubCosmeticIndex,
  hostname: string,
  maxScriptlets = 32
): HostCosmeticLookup {
  const host = hostname.trim().replace(/\.$/, "").toLowerCase();
  if (!host) {
    return { selectors: [], exceptions: [], scriptlets: [], scriptletExceptionRules: [] };
  }
  const suffixes = hostnameSuffixes(host);

  const selectorSet = new Set<string>();
  const exceptionSet = new Set<string>();

  for (const entry of index.global) {
    if (!isExcluded(host, entry.excludes)) selectorSet.add(entry.selector);
  }
  for (const entry of index.globalExc) {
    if (!isExcluded(host, entry.excludes)) exceptionSet.add(entry.selector);
  }
  for (const suffix of suffixes) {
    const list = index.byDomain[suffix];
    if (list) {
      for (const entry of list) {
        if (!isExcluded(host, entry.excludes)) selectorSet.add(entry.selector);
      }
    }
    const excList = index.excByDomain[suffix];
    if (excList) {
      for (const entry of excList) {
        if (!isExcluded(host, entry.excludes)) exceptionSet.add(entry.selector);
      }
    }
  }
  for (const exc of exceptionSet) {
    selectorSet.delete(exc);
  }

  let blanketDisabled = false;
  const disabledNames = new Set<string>();
  const disabledExact = new Set<string>();
  const scriptletExceptionRules: string[] = [];
  const excRuleSeen = new Set<string>();

  const collectScriptletExc = (entries?: IndexedScriptletEntry[]) => {
    if (!entries) return;
    for (const entry of entries) {
      if (isExcluded(host, entry.excludes)) continue;
      if (!entry.name) {
        blanketDisabled = true;
      } else if (entry.args.length === 0) {
        disabledNames.add(entry.name);
      } else {
        disabledExact.add(`${entry.name}\0${entry.args.join("\0")}`);
      }
      if (!excRuleSeen.has(entry.raw)) {
        excRuleSeen.add(entry.raw);
        scriptletExceptionRules.push(entry.raw);
      }
    }
  };

  collectScriptletExc(index.globalScriptletExc);
  for (const suffix of suffixes) {
    collectScriptletExc(index.scriptletExcByDomain[suffix]);
  }

  const scriptlets: ScriptletCall[] = [];
  const callSeen = new Set<string>();
  if (!blanketDisabled) {
    const collectScriptlets = (entries?: IndexedScriptletEntry[]) => {
      if (!entries || scriptlets.length >= maxScriptlets) return;
      for (const entry of entries) {
        if (scriptlets.length >= maxScriptlets) return;
        if (!entry.name || isExcluded(host, entry.excludes)) continue;
        const exactKey = `${entry.name}\0${entry.args.join("\0")}`;
        if (
          callSeen.has(exactKey) ||
          disabledNames.has(entry.name) ||
          disabledExact.has(exactKey)
        ) {
          continue;
        }
        callSeen.add(exactKey);
        scriptlets.push({ name: entry.name, args: entry.args });
      }
    };

    collectScriptlets(index.globalScriptlets);
    for (const suffix of suffixes) {
      collectScriptlets(index.scriptletsByDomain[suffix]);
    }
  }

  return {
    selectors: Array.from(selectorSet),
    exceptions: Array.from(exceptionSet),
    scriptlets,
    scriptletExceptionRules,
  };
}
