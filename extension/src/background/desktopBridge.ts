import { getOrCreateClientId } from "../shared/storage";
import type {
  DesktopIntegrationMode,
  DesktopStats24h,
  UserRule,
} from "../shared/types";

export interface BridgeStatusApiResponse {
  online: boolean;
  version: string;
  bridgePort: number;
  protectionEnabled: boolean;
  managingNetwork?: boolean;
  chainedUpstream: string | null;
  adBlockerEnabled: boolean;
  stealthEnabled: boolean;
  browsingSecurityEnabled: boolean;
  totalAdRules: number;
  totalDnsRules: number;
  userRulesCount: number;
  allowlistCount: number;
  siteAllowlisted: boolean;
  stats24h: DesktopStats24h;
}

export interface BridgeSyncApiResponse {
  ok: boolean;
  userRules: Array<{
    id?: string;
    rule: string;
    enabled: boolean;
    comment?: string | null;
  }>;
  allowlist: string[];
  addedToDesktopRules: number;
  addedToDesktopAllowlist: number;
  syncedAtMs: number;
}

export interface BridgeRequestResult<T> {
  ok: boolean;
  data: T | null;
  reachable: boolean;
  status?: number;
}

function detectBrowserTag(): "chrome" | "edge" | "firefox" {
  const ua = typeof navigator !== "undefined" ? navigator.userAgent : "";
  if (/firefox/i.test(ua)) return "firefox";
  if (/edg\//i.test(ua)) return "edge";
  return "chrome";
}

function getExtensionVersion(): string {
  try {
    return chrome.runtime.getManifest().version || "unknown";
  } catch {
    return "unknown";
  }
}

async function requestBridgeJson<T>(
  port: number,
  mode: DesktopIntegrationMode,
  path: string,
  init: RequestInit = {},
  timeoutMs = 1200
): Promise<BridgeRequestResult<T>> {
  void port;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const clientId = await getOrCreateClientId();
    if (controller.signal.aborted) {
      return { ok: false, data: null, reachable: false };
    }
    const browser = detectBrowserTag();
    const version = getExtensionVersion();
    const headers: Record<string, string> = {
      "X-AdGod-Client": `${browser}:${version}:${clientId}`,
      "X-AdGod-Mode": mode,
    };
    const response = await new Promise<{ status: number; body: string }>((resolve, reject) => {
      if (controller.signal.aborted) {
        reject(new Error("Bridge request timed out"));
        return;
      }
      const runtime = chrome.runtime as typeof chrome.runtime & {
        sendNativeMessage?: (
          hostName: string,
          message: unknown,
          callback: (response: { status?: number; body?: string; error?: string }) => void
        ) => unknown;
        lastError?: { message?: string };
      };
      if (!runtime.sendNativeMessage) {
        reject(new Error("Native Messaging 不可用"));
        return;
      }
      let settled = false;
      const onAbort = () => {
        settle(() => reject(new Error("Bridge request timed out")));
      };
      const settle = (fn: () => void) => {
        if (settled) return;
        settled = true;
        controller.signal.removeEventListener("abort", onAbort);
        fn();
      };
      controller.signal.addEventListener("abort", onAbort, { once: true });

      const handleResult = (result?: { status?: number; body?: string; error?: string }) => {
        const error = runtime.lastError?.message ?? result?.error;
        settle(() => {
          if (error) reject(new Error(error));
          else resolve({ status: result?.status ?? 502, body: result?.body ?? "{}" });
        });
      };

      try {
        const maybePromise = runtime.sendNativeMessage(
          "com.adgod.bridge",
          {
            method: init.method ?? "GET",
            path,
            headers,
            body: typeof init.body === "string" ? init.body : "",
          },
          handleResult
        );
        if (maybePromise && typeof (maybePromise as PromiseLike<unknown>).then === "function") {
          (
            maybePromise as PromiseLike<{ status?: number; body?: string; error?: string }>
          ).then(
            (result) => handleResult(result),
            (err) => settle(() => reject(err instanceof Error ? err : new Error(String(err))))
          );
        }
      } catch (err) {
        settle(() => reject(err instanceof Error ? err : new Error(String(err))));
      }
    });

    if (response.status === 502 || response.status === 503 || response.status === 504) {
      return { ok: false, data: null, reachable: false, status: response.status };
    }
    if (response.status < 200 || response.status >= 300) {
      return { ok: false, data: null, reachable: true, status: response.status };
    }
    try {
      const parsed = JSON.parse(response.body) as T;
      if (parsed === null || typeof parsed !== "object") {
        return { ok: false, data: null, reachable: true, status: response.status };
      }
      return { ok: true, data: parsed, reachable: true, status: response.status };
    } catch {
      return { ok: false, data: null, reachable: true, status: response.status };
    }
  } catch {
    return { ok: false, data: null, reachable: false };
  } finally {
    clearTimeout(timer);
  }
}

async function fetchBridgeJson<T>(
  port: number,
  mode: DesktopIntegrationMode,
  path: string,
  init: RequestInit = {},
  timeoutMs = 1200
): Promise<T | null> {
  const res = await requestBridgeJson<T>(port, mode, path, init, timeoutMs);
  return res.ok ? res.data : null;
}

export async function probeDesktopStatus(
  port: number,
  mode: DesktopIntegrationMode,
  domain?: string,
  timeoutMs = 1200
): Promise<BridgeStatusApiResponse | null> {
  const qs = domain ? `?domain=${encodeURIComponent(domain)}` : "";
  return fetchBridgeJson<BridgeStatusApiResponse>(
    port,
    mode,
    `/api/v1/status${qs}`,
    {},
    timeoutMs
  );
}

export async function setDesktopProtectionDetailed(
  port: number,
  mode: DesktopIntegrationMode,
  enabled: boolean,
  timeoutMs = 5000
): Promise<BridgeRequestResult<BridgeStatusApiResponse>> {
  return requestBridgeJson<BridgeStatusApiResponse>(
    port,
    mode,
    "/api/v1/protection",
    {
      method: "POST",
      body: JSON.stringify({ enabled }),
    },
    timeoutMs
  );
}

export async function setDesktopProtection(
  port: number,
  mode: DesktopIntegrationMode,
  enabled: boolean,
  timeoutMs = 5000
): Promise<BridgeStatusApiResponse | null> {
  const res = await setDesktopProtectionDetailed(port, mode, enabled, timeoutMs);
  return res.ok ? res.data : null;
}

export async function setDesktopAllowlistDetailed(
  port: number,
  mode: DesktopIntegrationMode,
  domain: string,
  allowlisted: boolean,
  timeoutMs = 4000
): Promise<BridgeRequestResult<{ ok: boolean; allowlist: string[]; siteAllowlisted: boolean }>> {
  return requestBridgeJson(
    port,
    mode,
    "/api/v1/allowlist",
    {
      method: "POST",
      body: JSON.stringify({ domain, allowlisted }),
    },
    timeoutMs
  );
}

export async function setDesktopAllowlist(
  port: number,
  mode: DesktopIntegrationMode,
  domain: string,
  allowlisted: boolean,
  timeoutMs = 4000
): Promise<{ ok: boolean; allowlist: string[]; siteAllowlisted: boolean } | null> {
  const res = await setDesktopAllowlistDetailed(port, mode, domain, allowlisted, timeoutMs);
  return res.ok ? res.data : null;
}

export async function pushDesktopRuleDetailed(
  port: number,
  mode: DesktopIntegrationMode,
  rule: string,
  comment?: string,
  timeoutMs = 4000
): Promise<BridgeRequestResult<{ ok: boolean; added: boolean; totalUserRules: number }>> {
  return requestBridgeJson(
    port,
    mode,
    "/api/v1/rules",
    {
      method: "POST",
      body: JSON.stringify({ rule, comment: comment ?? null }),
    },
    timeoutMs
  );
}

export async function pushDesktopRule(
  port: number,
  mode: DesktopIntegrationMode,
  rule: string,
  comment?: string,
  timeoutMs = 4000
): Promise<{ ok: boolean; added: boolean; totalUserRules: number } | null> {
  const res = await pushDesktopRuleDetailed(port, mode, rule, comment, timeoutMs);
  return res.ok ? res.data : null;
}

export async function syncWithDesktopApiDetailed(
  port: number,
  mode: DesktopIntegrationMode,
  userRules: UserRule[],
  allowlist: string[],
  timeoutMs = 6000
): Promise<BridgeRequestResult<BridgeSyncApiResponse>> {
  return requestBridgeJson<BridgeSyncApiResponse>(
    port,
    mode,
    "/api/v1/sync",
    {
      method: "POST",
      body: JSON.stringify({
        userRules: userRules.map((r) => ({
          id: r.id,
          rule: r.rule,
          enabled: r.enabled,
          comment: r.comment ?? null,
        })),
        allowlist,
      }),
    },
    timeoutMs
  );
}

export async function syncWithDesktopApi(
  port: number,
  mode: DesktopIntegrationMode,
  userRules: UserRule[],
  allowlist: string[],
  timeoutMs = 6000
): Promise<BridgeSyncApiResponse | null> {
  const res = await syncWithDesktopApiDetailed(port, mode, userRules, allowlist, timeoutMs);
  return res.ok ? res.data : null;
}

export async function openDesktopPage(
  port: number,
  mode: DesktopIntegrationMode,
  page?: string,
  timeoutMs = 1200
): Promise<boolean> {
  const res = await fetchBridgeJson<{ ok: boolean }>(
    port,
    mode,
    "/api/v1/open",
    {
      method: "POST",
      body: JSON.stringify({ page: page ?? null }),
    },
    timeoutMs
  );
  return Boolean(res?.ok);
}
