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

function detectBrowserTag(): "chrome" | "edge" | "firefox" {
  const ua = typeof navigator !== "undefined" ? navigator.userAgent : "";
  if (/firefox/i.test(ua)) return "firefox";
  if (/edg\//i.test(ua)) return "edge";
  return "chrome";
}

function getExtensionVersion(): string {
  try {
    return chrome.runtime.getManifest().version || "1.0.0";
  } catch {
    return "1.0.0";
  }
}

async function fetchBridgeJson<T>(
  port: number,
  mode: DesktopIntegrationMode,
  path: string,
  init: RequestInit = {},
  timeoutMs = 1200
): Promise<T | null> {
  void port;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const clientId = await getOrCreateClientId();
    const browser = detectBrowserTag();
    const version = getExtensionVersion();
    const headers: Record<string, string> = {
      "X-AdGod-Client": `${browser}:${version}:${clientId}`,
      "X-AdGod-Mode": mode,
    };
    const response = await new Promise<{ status: number; body: string }>((resolve, reject) => {
      const runtime = chrome.runtime as typeof chrome.runtime & {
        sendNativeMessage?: (
          hostName: string,
          message: unknown,
          callback: (response: { status?: number; body?: string; error?: string }) => void
        ) => void;
        lastError?: { message?: string };
      };
      if (!runtime.sendNativeMessage) {
        reject(new Error("Native Messaging 不可用"));
        return;
      }
      runtime.sendNativeMessage(
        "com.adgod.bridge",
        {
          method: init.method ?? "GET",
          path,
          headers,
          body: typeof init.body === "string" ? init.body : "",
        },
        (result) => {
          const error = runtime.lastError?.message ?? result?.error;
          if (error) reject(new Error(error));
          else resolve({ status: result?.status ?? 502, body: result?.body ?? "{}" });
        }
      );
    });
    if (response.status < 200 || response.status >= 300) return null;
    return JSON.parse(response.body) as T;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function probeDesktopStatus(
  port: number,
  mode: DesktopIntegrationMode,
  domain?: string
): Promise<BridgeStatusApiResponse | null> {
  const qs = domain ? `?domain=${encodeURIComponent(domain)}` : "";
  return fetchBridgeJson<BridgeStatusApiResponse>(port, mode, `/api/v1/status${qs}`);
}

export async function setDesktopProtection(
  port: number,
  mode: DesktopIntegrationMode,
  enabled: boolean
): Promise<BridgeStatusApiResponse | null> {
  return fetchBridgeJson<BridgeStatusApiResponse>(
    port,
    mode,
    "/api/v1/protection",
    {
      method: "POST",
      body: JSON.stringify({ enabled }),
    },
    5000
  );
}

export async function setDesktopAllowlist(
  port: number,
  mode: DesktopIntegrationMode,
  domain: string,
  allowlisted: boolean
): Promise<{ ok: boolean; allowlist: string[]; siteAllowlisted: boolean } | null> {
  return fetchBridgeJson(
    port,
    mode,
    "/api/v1/allowlist",
    {
      method: "POST",
      body: JSON.stringify({ domain, allowlisted }),
    },
    4000
  );
}

export async function pushDesktopRule(
  port: number,
  mode: DesktopIntegrationMode,
  rule: string,
  comment?: string
): Promise<{ ok: boolean; added: boolean; totalUserRules: number } | null> {
  return fetchBridgeJson(
    port,
    mode,
    "/api/v1/rules",
    {
      method: "POST",
      body: JSON.stringify({ rule, comment: comment ?? null }),
    },
    4000
  );
}

export async function syncWithDesktopApi(
  port: number,
  mode: DesktopIntegrationMode,
  userRules: UserRule[],
  allowlist: string[]
): Promise<BridgeSyncApiResponse | null> {
  return fetchBridgeJson<BridgeSyncApiResponse>(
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
    6000
  );
}

export async function openDesktopPage(
  port: number,
  mode: DesktopIntegrationMode,
  page?: string
): Promise<boolean> {
  const res = await fetchBridgeJson<{ ok: boolean }>(port, mode, "/api/v1/open", {
    method: "POST",
    body: JSON.stringify({ page: page ?? null }),
  });
  return Boolean(res?.ok);
}
