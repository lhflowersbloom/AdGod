import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const IS_RELEASE = process.argv.includes('--release');
const live = process.argv.includes('--live');
const direct = process.argv.includes('--direct');
if (direct && !live) throw new Error('--direct requires --live');
const PROFILE = IS_RELEASE ? 'release' : 'debug';
const browserArg = process.argv.find(a => a.startsWith('--browser='))?.slice(10);
if (browserArg !== undefined && !['chrome', 'edge', 'firefox', 'zen'].includes(browserArg)) {
  throw new Error('Expected --browser=chrome, --browser=edge, --browser=firefox, or --browser=zen');
}

const SITES = [
  {
    domain: 'www.baidu.com',
    expectScriptletFlag: true,
    expectedHidden: ['#ad-baidu-promo-1', '#ad-baidu-promo-2', '#ad-baidu-spa'],
    expectedVisible: ['#organic-baidu-1'],
    expectedBlockedUrls: ['https://pos.baidu.com/ad.js'],
    expectedAllowedUrls: ['https://www.baidu.com/app-main.js'],
  },
  {
    domain: 'www.bilibili.com',
    expectedHidden: ['#ad-bili-card', '#ad-bili-generic'],
    expectedVisible: ['#legit-bili-video', '#legit-bili-player'],
    expectedBlockedUrls: ['https://cm.bilibili.com/ad.js'],
    expectedAllowedUrls: ['https://www.bilibili.com/app-main.js'],
  },
  {
    domain: 'news.163.com',
    expectedHidden: ['#ad-163-col', '#ad-163-top', '#ad-163-toutu'],
    expectedVisible: ['#legit-163-article'],
    expectedBlockedUrls: ['https://nex.163.com/q?v=1'],
    expectedAllowedUrls: ['https://news.163.com/app-main.js'],
  },
  {
    domain: 'news.sina.com.cn',
    expectedHidden: ['#hot_list_ad', '#ad-sina-generic', '#ad-sina-ext-spa'],
    expectedVisible: ['#legit-sina-article'],
    expectedBlockedUrls: ['https://sax.sina.com.cn/impress?v=1'],
    expectedAllowedUrls: ['https://news.sina.com.cn/app-main.js'],
  },
  {
    domain: 'pan.huang1111.cn',
    expectedHidden: [
      '#ad-cloudreve-vignette',
      '#ad-cloudreve-region',
      '#ad-cloudreve-popup-iframe',
      '#ad-cloudreve-script',
    ],
    expectedVisible: ['#legit-cloudreve-files'],
    expectedBlockedUrls: ['https://nap5k.com/tag.min.js', 'https://monetag.com/tag.js'],
    expectedAllowedUrls: ['https://pan.huang1111.cn/app-main.js'],
  },
  {
    domain: 'clean.example.test',
    expectDomShield: false,
    expectedHidden: [],
    expectedVisible: ['#legit-nav', '#legit-hero', '#legit-article', '#legit-sidebar', '#legit-footer'],
    expectedBlockedUrls: [],
    expectedAllowedUrls: ['https://clean.example.test/app-main.js'],
  },
];

function findBrowser() {
  if (browserArg === 'zen') {
    const candidates = [
      process.env.ADGOD_BROWSER_PATH,
      process.env.ZEN_BIN,
      'C:\\Program Files\\Zen Browser\\zen.exe',
      path.join(os.homedir(), 'AppData', 'Local', 'Zen Browser', 'zen.exe'),
    ].filter(Boolean);
    for (const exe of candidates) {
      if (fs.existsSync(exe)) return exe;
    }
    throw new Error('No Zen Browser executable found.');
  }
  if (browserArg === 'firefox') {
    const candidates = [
      process.env.ADGOD_BROWSER_PATH,
      process.env.FIREFOX_BIN,
      'C:\\Program Files\\Mozilla Firefox\\firefox.exe',
      'C:\\Program Files (x86)\\Mozilla Firefox\\firefox.exe',
    ].filter(Boolean);
    for (const exe of candidates) {
      if (fs.existsSync(exe)) return exe;
    }
    throw new Error('No Firefox executable found.');
  }
  const candidates = [
    process.env.ADGOD_BROWSER_PATH,
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  ].filter(Boolean);
  for (const exe of candidates) {
    if (browserArg && path.basename(exe).toLowerCase() !== (browserArg === 'chrome' ? 'chrome.exe' : 'msedge.exe')) continue;
    if (fs.existsSync(exe)) return exe;
  }
  throw new Error('No Chrome or Edge executable found.');
}

function spkiSha256Base64(certPath) {
  const pem = fs.readFileSync(certPath);
  const cert = new crypto.X509Certificate(pem);
  const der = cert.publicKey.export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(der).digest('base64');
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

class CdpClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener('open', resolve, { once: true });
      this.ws.addEventListener('error', (e) => reject(e.error || new Error('WebSocket error')), {
        once: true,
      });
    });
    this.ws.addEventListener('message', (event) => {
      const msg = JSON.parse(String(event.data));
      if (msg.id) {
        const entry = this.pending.get(msg.id);
        if (entry) {
          this.pending.delete(msg.id);
          if (msg.error) entry.reject(new Error(JSON.stringify(msg.error)));
          else entry.resolve(msg.result);
        }
      } else if (msg.method) {
        const list = this.listeners.get(msg.method);
        if (list) {
          for (const fn of list) fn(msg.params || {});
        }
      }
    });
  }

  on(method, fn) {
    let list = this.listeners.get(method);
    if (!list) {
      list = [];
      this.listeners.set(method, list);
    }
    list.push(fn);
    return () => {
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    };
  }

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  close() {
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

class BiDiClient {
  constructor(bidiUrl) {
    this.ws = new WebSocket(new URL('/session', bidiUrl));
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener('open', resolve, { once: true });
      this.ws.addEventListener('error', (e) => reject(e.error || new Error('WebSocket error')), {
        once: true,
      });
    });
    this.ws.addEventListener('message', (event) => {
      const msg = JSON.parse(String(event.data));
      if (msg.id) {
        const entry = this.pending.get(msg.id);
        if (entry) {
          this.pending.delete(msg.id);
          clearTimeout(entry.timer);
          if (msg.error) entry.reject(new Error(`${entry.method}: ${msg.message || msg.error}`));
          else entry.resolve(msg.result);
        }
      } else if (msg.method) {
        const list = this.listeners.get(msg.method);
        if (list) {
          for (const fn of list) fn(msg.params || {});
        }
      }
    });
  }

  on(method, fn) {
    let list = this.listeners.get(method);
    if (!list) {
      list = [];
      this.listeners.set(method, list);
    }
    list.push(fn);
    return () => {
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    };
  }

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`BiDi timeout waiting for ${method}`));
      }, 30000);
      this.pending.set(id, { method, resolve, reject, timer });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  close() {
    for (const entry of this.pending.values()) {
      clearTimeout(entry.timer);
    }
    this.pending.clear();
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

async function waitForFirefoxBiDiWs(browserProc) {
  return new Promise((resolve, reject) => {
    const rl = readline.createInterface({ input: browserProc.stderr });
    let settled = false;
    const finish = (fn, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rl.close();
      fn(val);
    };
    const timer = setTimeout(
      () => finish(reject, new Error('Timed out waiting for Firefox WebDriver BiDi URL')),
      30000,
    );
    browserProc.once('error', (err) => finish(reject, err));
    browserProc.once('exit', (code) =>
      finish(reject, new Error(`Firefox exited early with code ${code}`)),
    );
    rl.on('line', (line) => {
      const m = line.match(/WebDriver BiDi listening on (ws:\/\/\S+)/);
      if (m) finish(resolve, m[1]);
    });
  });
}

function buildDomCheckExpression(site) {
  return `(() => {
        const checkHidden = (sel) => {
          const el = document.querySelector(sel);
          if (!el) return { selector: sel, hidden: true, reason: 'removed' };
          const cs = getComputedStyle(el);
          return { selector: sel, hidden: cs.display === 'none', reason: cs.display };
        };
        const checkVisible = (sel) => {
          const el = document.querySelector(sel);
          if (!el || !el.isConnected) return { selector: sel, visible: false, reason: 'missing' };
          const cs = getComputedStyle(el);
          return { selector: sel, visible: cs.display !== 'none', reason: cs.display };
        };
        return {
          domShieldActive: window.__adgodDomShieldActive === true,
          assistantMounted: window.__adgodAssistantMounted === true && Boolean(document.getElementById('adgod-assistant-host')),
          cosmeticStylePresent: Boolean(document.getElementById('adgod-cosmetic')),
          scriptletFlagActive: window.__adgodScriptletFlag === true,
          legitAppLoaded: window.__legitAppLoaded === true,
          adScriptExecuted: window.__adScriptExecuted === true,
          hiddenChecks: ${JSON.stringify(site.expectedHidden)}.map(checkHidden),
          visibleChecks: ${JSON.stringify(site.expectedVisible)}.map(checkVisible),
        };
      })()`;
}

const DEVTOOLS_WAIT_MS = 45000;
const STDERR_TAIL_LINES = 40;

async function waitForDevToolsWs(browserProc, userDataDir) {
  const portFile = path.join(userDataDir, 'DevToolsActivePort');
  let fromStderr = null;
  let exitInfo = null;
  let spawnError = null;
  const stderrTail = [];
  const rl = readline.createInterface({ input: browserProc.stderr });
  rl.on('line', (line) => {
    stderrTail.push(line);
    if (stderrTail.length > STDERR_TAIL_LINES) stderrTail.shift();
    const m = line.match(/DevTools listening on (ws:\/\/\S+)/);
    if (m) fromStderr = m[1];
  });
  browserProc.once('exit', (code, signal) => {
    exitInfo = { code, signal };
  });
  browserProc.once('error', (err) => {
    spawnError = err;
  });
  const describeFailure = (reason) => {
    const stderr = stderrTail.length ? stderrTail.join('\n') : '(empty)';
    const status = spawnError
      ? `spawn error: ${spawnError.message}`
      : exitInfo
        ? `process exited (code ${exitInfo.code}, signal ${exitInfo.signal})`
        : 'process still running';
    return `${reason} [${status}] Browser stderr (last ${STDERR_TAIL_LINES} lines):\n${stderr}`;
  };
  const deadline = Date.now() + DEVTOOLS_WAIT_MS;
  while (Date.now() < deadline) {
    if (fromStderr) {
      rl.close();
      return fromStderr;
    }
    if (spawnError) {
      rl.close();
      throw new Error(describeFailure(`Failed to start browser for DevTools: ${spawnError.message}`));
    }
    if (fs.existsSync(portFile)) {
      const content = fs.readFileSync(portFile, 'utf8').trim().split(/\r?\n/);
      if (content.length >= 2 && /^\d+$/.test(content[0].trim())) {
        rl.close();
        return `ws://127.0.0.1:${content[0].trim()}${content[1].trim()}`;
      }
    }
    await sleep(100);
  }
  rl.close();
  throw new Error(describeFailure(`Timed out after ${DEVTOOLS_WAIT_MS / 1000}s waiting for DevTools URL or DevToolsActivePort`));
}

async function findPageTargetWs(browserWsUrl) {
  const u = new URL(browserWsUrl);
  const listUrl = `http://${u.host}/json/list`;
  for (let i = 0; i < 40; i++) {
    const res = await fetch(listUrl);
    if (res.ok) {
      const targets = await res.json();
      const page = targets.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
      if (page) return page.webSocketDebuggerUrl;
    }
    await sleep(100);
  }
  throw new Error('Could not find CDP page target');
}

async function buildLabExample() {
  const args = [
    'build',
    '--manifest-path',
    path.join(ROOT, 'src-tauri', 'Cargo.toml'),
    '--offline',
    '--locked',
    '--example',
    'mitm_browser_lab',
  ];
  if (IS_RELEASE) args.push('--release');
  const res = spawnSync('cargo', args, { cwd: ROOT, stdio: 'inherit' });
  if (res.status !== 0) {
    throw new Error(`cargo build failed with status ${res.status}`);
  }
  const exe = path.join(
    ROOT,
    'src-tauri',
    'target',
    PROFILE,
    'examples',
    process.platform === 'win32' ? 'mitm_browser_lab.exe' : 'mitm_browser_lab',
  );
  if (!fs.existsSync(exe)) {
    throw new Error(`Built example not found at ${exe}`);
  }
  return exe;
}

async function startLab(exe) {
  const proc = spawn(exe, live ? ['--live'] : [], { cwd: ROOT, stdio: ['pipe', 'pipe', 'inherit'] });
  const ready = await new Promise((resolve, reject) => {
    const rl = readline.createInterface({ input: proc.stdout });
    const timer = setTimeout(() => reject(new Error('Timed out waiting for mitm_browser_lab READY')), 20000);
    rl.on('line', (line) => {
      if (line.startsWith('READY ')) {
        clearTimeout(timer);
        resolve(JSON.parse(line.slice(6)));
      }
    });
    proc.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`mitm_browser_lab exited early with code ${code}`));
    });
  });
  return { proc, ready };
}

async function verifySite(cdp, site) {
  const networkEvents = new Map();
  const offReq = cdp.on('Network.requestWillBeSent', (p) => {
    networkEvents.set(p.requestId, { url: p.request.url, status: null, blockedHeader: false, failed: false });
  });
  const offResp = cdp.on('Network.responseReceived', (p) => {
    const rec = networkEvents.get(p.requestId) || { url: p.response.url };
    rec.status = p.response.status;
    const headers = p.response.headers || {};
    const key = Object.keys(headers).find((k) => k.toLowerCase() === 'x-adgod-blocked');
    rec.blockedHeader = key ? String(headers[key]) === '1' : false;
    networkEvents.set(p.requestId, rec);
  });
  const offFail = cdp.on('Network.loadingFailed', (p) => {
    const rec = networkEvents.get(p.requestId);
    if (rec) {
      rec.failed = true;
      rec.errorText = p.errorText || '';
    }
  });

  try {
    const loadDone = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`Load timeout for ${site.domain}`)), 15000);
      const off = cdp.on('Page.loadEventFired', () => {
        clearTimeout(timer);
        off();
        resolve();
      });
    });

    await cdp.send('Page.navigate', { url: `https://${site.domain}/` });
    await loadDone;
    // Wait for 120ms dynamic SPA ad injection + DOM Shield MutationObserver settlement.
    await sleep(450);

    const domEval = await cdp.send('Runtime.evaluate', {
      returnByValue: true,
      awaitPromise: true,
      expression: buildDomCheckExpression(site),
    });

    const probeUrls = [...site.expectedBlockedUrls, ...site.expectedAllowedUrls];
    if (probeUrls.length > 0) {
      await cdp.send('Runtime.evaluate', {
        returnByValue: true,
        awaitPromise: true,
        expression: `Promise.all(${JSON.stringify(probeUrls)}.map((u) => fetch(u, { mode: 'no-cors', cache: 'no-store' }).catch(() => null)))`,
      });
      await sleep(150);
    }

    const latestForUrl = (url) => {
      let match = null;
      for (const rec of networkEvents.values()) {
        if (rec.url === url) match = rec;
      }
      return match;
    };

    const blockedNetChecks = site.expectedBlockedUrls.map((url) => {
      const rec = latestForUrl(url);
      const blocked = Boolean(rec && (rec.blockedHeader || rec.status === 403 || rec.failed));
      return { url, blocked, status: rec?.status ?? null, blockedHeader: rec?.blockedHeader ?? false, failed: rec?.failed ?? false };
    });

    const allowedNetChecks = site.expectedAllowedUrls.map((url) => {
      const rec = latestForUrl(url);
      const allowed = Boolean(rec && rec.status === 200 && !rec.blockedHeader);
      return { url, allowed, status: rec?.status ?? null, blockedHeader: rec?.blockedHeader ?? false, failed: rec?.failed ?? false };
    });

    const d = domEval.result.value;
    return {
      domain: site.domain,
      expectDomShield: site.expectDomShield !== false,
      expectScriptletFlag: site.expectScriptletFlag === true,
      domShieldActive: d.domShieldActive,
      assistantMounted: d.assistantMounted,
      cosmeticStylePresent: d.cosmeticStylePresent,
      scriptletFlagActive: d.scriptletFlagActive,
      legitAppLoaded: d.legitAppLoaded,
      adScriptExecuted: d.adScriptExecuted,
      hiddenChecks: d.hiddenChecks,
      visibleChecks: d.visibleChecks,
      blockedNetChecks,
      allowedNetChecks,
    };
  } finally {
    offReq();
    offResp();
    offFail();
  }
}

async function verifySiteFirefox(bidi, context, site) {
  const networkEvents = new Map();
  const offResp = bidi.on('network.responseCompleted', (p) => {
    const url = p?.response?.url || p?.request?.url;
    if (!url) return;
    const headers = Array.isArray(p?.response?.headers) ? p.response.headers : [];
    const blockedHeader = headers.some((h) => {
      if (String(h?.name || '').toLowerCase() !== 'x-adgod-blocked') return false;
      const val = h?.value && typeof h.value === 'object' ? h.value.value : h?.value;
      return String(val) === '1';
    });
    networkEvents.set(url, {
      url,
      status: p?.response?.status ?? null,
      blockedHeader,
      failed: false,
    });
  });
  const offFail = bidi.on('network.fetchError', (p) => {
    const url = p?.request?.url;
    if (!url) return;
    networkEvents.set(url, {
      url,
      status: null,
      blockedHeader: false,
      failed: true,
      errorText: p?.errorText || '',
    });
  });

  try {
    await bidi.send('browsingContext.navigate', {
      context,
      url: `https://${site.domain}/`,
      wait: 'complete',
    });
    await sleep(450);

    const evalRes = await bidi.send('script.evaluate', {
      target: { context },
      awaitPromise: true,
      expression: `JSON.stringify(${buildDomCheckExpression(site)})`,
    });
    const d = JSON.parse(evalRes.result.value);

    const probeUrls = [...site.expectedBlockedUrls, ...site.expectedAllowedUrls];
    if (probeUrls.length > 0) {
      await bidi.send('script.evaluate', {
        target: { context },
        awaitPromise: true,
        expression: `Promise.all(${JSON.stringify(probeUrls)}.map((u) => fetch(u, { mode: 'no-cors', cache: 'no-store' }).catch(() => null))).then(() => 'ok')`,
      });
      await sleep(150);
    }

    const blockedNetChecks = site.expectedBlockedUrls.map((url) => {
      const rec = networkEvents.get(url);
      const blocked = Boolean(rec && (rec.blockedHeader || rec.status === 403 || rec.failed));
      return {
        url,
        blocked,
        status: rec?.status ?? null,
        blockedHeader: rec?.blockedHeader ?? false,
        failed: rec?.failed ?? false,
      };
    });

    const allowedNetChecks = site.expectedAllowedUrls.map((url) => {
      const rec = networkEvents.get(url);
      const allowed = Boolean(rec && rec.status === 200 && !rec.blockedHeader);
      return {
        url,
        allowed,
        status: rec?.status ?? null,
        blockedHeader: rec?.blockedHeader ?? false,
        failed: rec?.failed ?? false,
      };
    });

    return {
      domain: site.domain,
      expectDomShield: site.expectDomShield !== false,
      expectScriptletFlag: site.expectScriptletFlag === true,
      domShieldActive: d.domShieldActive,
      assistantMounted: d.assistantMounted,
      cosmeticStylePresent: d.cosmeticStylePresent,
      scriptletFlagActive: d.scriptletFlagActive,
      legitAppLoaded: d.legitAppLoaded,
      adScriptExecuted: d.adScriptExecuted,
      hiddenChecks: d.hiddenChecks,
      visibleChecks: d.visibleChecks,
      blockedNetChecks,
      allowedNetChecks,
    };
  } finally {
    offResp();
    offFail();
  }
}

async function main() {
  const browserPath = findBrowser();
  const isFirefox =
    browserArg === 'firefox' ||
    browserArg === 'zen' ||
    ['firefox.exe', 'zen.exe'].includes(path.basename(browserPath).toLowerCase());
  if (isFirefox && live) {
    throw new Error('--live is currently supported for Chrome/Edge only');
  }
  const { proc: labProc, ready } = direct ? {} : await startLab(await buildLabExample());
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'adgod-dom-browser-'));
  let browserProc = null;
  let browserCdp = null;
  let cdp = null;
  let bidi = null;

  try {
    const siteResults = [];
    if (isFirefox) {
      fs.writeFileSync(
        path.join(userDataDir, 'user.js'),
        [
          'user_pref("network.proxy.type", 1);',
          'user_pref("network.proxy.http", "127.0.0.1");',
          `user_pref("network.proxy.http_port", ${ready.proxyPort});`,
          'user_pref("network.proxy.ssl", "127.0.0.1");',
          `user_pref("network.proxy.ssl_port", ${ready.proxyPort});`,
          'user_pref("network.proxy.no_proxies_on", "");',
          'user_pref("network.proxy.allow_hijacking_localhost", true);',
          'user_pref("network.http.http3.enable", false);',
          'user_pref("network.trr.mode", 5);',
          'user_pref("browser.shell.checkDefaultBrowser", false);',
          'user_pref("dom.security.https_first", false);',
        ].join('\n'),
      );
      browserProc = spawn(
        browserPath,
        ['-no-remote', '-headless', '-profile', userDataDir, '--remote-debugging-port', '0', 'about:blank'],
        {
          stdio: ['ignore', 'pipe', 'pipe'],
          env: { ...process.env, MOZ_NO_REMOTE: '1' },
        },
      );
      if (browserProc.stdout) browserProc.stdout.resume();
      const bidiUrl = await waitForFirefoxBiDiWs(browserProc);
      bidi = new BiDiClient(bidiUrl);
      await bidi.ready;
      const session = await bidi.send('session.new', {
        capabilities: { alwaysMatch: { acceptInsecureCerts: true } },
      });
      console.log('Firefox', session?.capabilities?.browserVersion ?? 'unknown');
      const { context } = await bidi.send('browsingContext.create', { type: 'tab' });
      await bidi.send('session.subscribe', {
        events: ['network.responseCompleted', 'network.fetchError'],
        contexts: [context],
      });
      for (const site of SITES) {
        siteResults.push(await verifySiteFirefox(bidi, context, site));
      }
    } else {
      const browserArgs = [
        '--headless=new',
        '--remote-debugging-port=0',
        `--user-data-dir=${userDataDir}`,
        ...(direct ? ['--no-proxy-server'] : [
          `--proxy-server=http://127.0.0.1:${ready.proxyPort}`,
          '--proxy-bypass-list=<-loopback>',
          `--ignore-certificate-errors-spki-list=${spkiSha256Base64(ready.caCertPath)}`,
        ]),
        '--no-first-run',
        '--no-default-browser-check',
        '--disable-gpu',
        '--disable-background-networking',
        '--disable-component-update',
        'about:blank',
      ];
      browserProc = spawn(browserPath, browserArgs, { stdio: ['ignore', 'ignore', 'pipe'] });
      const browserWs = await waitForDevToolsWs(browserProc, userDataDir);
      browserCdp = new CdpClient(browserWs);
      await browserCdp.ready;
      const pageWs = await findPageTargetWs(browserWs);
      cdp = new CdpClient(pageWs);
      await cdp.ready;
      await cdp.send('Page.enable');
      await cdp.send('Network.enable');
      await cdp.send('Runtime.enable');

      if (live) {
        const results = [];
        const pages = [
          ['www.baidu.com', '/', '.ec-tuiguang', 'input[name=wd],textarea[name=wd],#kw'],
          ['www.baidu.com', '/s?wd=Windows+11', '#content_left .ec-tuiguang', '#content_left h3 a'],
          ['www.bilibili.com', '/', 'body > .adcard:has(.ad-img)', 'a[href*="/video/"]'],
          ['news.163.com', '/', '.area_column_ad.mod_js_ad,.mod_top_news_ad.mod_js_ad,.mod_ad_toutu:has(.channel_ad_text_2016)', 'a[href*="/article/"]'],
          ['news.sina.com.cn', '/', '#hot_list_ad', 'a[href*=".shtml"]'],
          ['github.com', '/rust-lang/rust', '.ad-banner', 'a[href*="/rust-lang/rust/tree/"]'],
          ['www.wikipedia.org', '/', '.ad-banner', '#searchInput'],
          ['www.zhihu.com', '/', '.ad-banner', 'main'],
          ['www.jd.com', '/', '.ad-banner', 'input'],
          ['www.mozilla.org', '/en-US/', '.ad-banner', 'main'],
        ];
        for (const [domain, pathname, ads, content] of pages) {
          if (process.argv.includes('--controls') && !(domain === 'github.com' || (domain === 'www.baidu.com' && pathname === '/'))) continue;
          let status = null;
          const off = cdp.on('Network.responseReceived', ({ type, response }) => {
            if (type === 'Document' && new URL(response.url).hostname === domain) status = response.status;
          });
          try {
            const nav = await Promise.race([cdp.send('Page.navigate', { url: `https://${domain}${pathname}` }),
              sleep(15000).then(() => ({ errorText: 'timeout' }))]);
            await sleep(domain === 'github.com' ? 10000 : 3500);
            const { result } = await cdp.send('Runtime.evaluate', {
              expression: `(() => {
                const visible = n => !!n.getClientRects().length && getComputedStyle(n).visibility !== 'hidden';
                const targets = [...document.querySelectorAll(${JSON.stringify(ads)})];
                const controls = [...document.querySelectorAll(${JSON.stringify(content)})];
                return {host: location.hostname, title: document.title.slice(0, 80), textLength: document.body?.innerText.length ?? 0, links: document.links.length,
                  targets: targets.length, hidden: targets.filter(n=>!visible(n)).length, visibleContent: controls.filter(visible).length,
                  injected: !!document.getElementById('adgod-cosmetic')};
              })()`,
              returnByValue: true,
            });
            results.push({ domain, pathname, status, error: nav.errorText ?? null, redirected: result.value.host !== domain, ...result.value });
          } finally {
            off();
            await cdp.send('Page.stopLoading');
          }
        }
        const suffix = `${direct ? '-direct' : ''}${process.argv.includes('--controls') ? '-controls' : ''}`;
        const reportPath = path.join(ROOT, 'src-tauri', 'target', `live-${path.basename(browserPath)}${suffix}.json`);
        fs.writeFileSync(reportPath, JSON.stringify(results, null, 2));
        console.table(results);
        const incomplete = results.filter(r => r.error || r.redirected || r.status !== 200 || !r.textLength || !r.links || !r.visibleContent);
        if (incomplete.length) {
          console.warn('Review required: redirect, load error or missing content marker:', incomplete.map(r => r.domain + r.pathname));
          process.exitCode = 1;
        }
        return;
      }
      for (const site of SITES) {
        siteResults.push(await verifySite(cdp, site));
      }
    }

    let domAdsExpected = 0;
    let domAdsHidden = 0;
    let domLegitExpected = 0;
    let domLegitHidden = 0;
    let netBlockedExpected = 0;
    let netBlockedActual = 0;
    let netAllowedExpected = 0;
    let netAllowedBlocked = 0;
    let hooksOk = true;

    for (const r of siteResults) {
      const shieldOk = !r.expectDomShield || r.domShieldActive;
      const assistantOk = r.assistantMounted === true;
      const styleOk = r.hiddenChecks.length === 0 || r.cosmeticStylePresent;
      const scriptletOk = !r.expectScriptletFlag || r.scriptletFlagActive;
      if (!shieldOk || !assistantOk || !styleOk || !scriptletOk || !r.legitAppLoaded || r.adScriptExecuted) {
        hooksOk = false;
      }
      domAdsExpected += r.hiddenChecks.length;
      domAdsHidden += r.hiddenChecks.filter((c) => c.hidden).length;
      domLegitExpected += r.visibleChecks.length;
      domLegitHidden += r.visibleChecks.filter((c) => !c.visible).length;
      netBlockedExpected += r.blockedNetChecks.length;
      netBlockedActual += r.blockedNetChecks.filter((c) => c.blocked).length;
      netAllowedExpected += r.allowedNetChecks.length;
      netAllowedBlocked += r.allowedNetChecks.filter((c) => !c.allowed).length;
    }

    const domRecall = domAdsExpected === 0 ? 1 : domAdsHidden / domAdsExpected;
    const domFpRate = domLegitExpected === 0 ? 0 : domLegitHidden / domLegitExpected;
    const netRecall = netBlockedExpected === 0 ? 1 : netBlockedActual / netBlockedExpected;
    const netFpRate = netAllowedExpected === 0 ? 0 : netAllowedBlocked / netAllowedExpected;
    const allPassed = hooksOk && domRecall === 1 && domFpRate === 0 && netRecall === 1 && netFpRate === 0;

    const report = {
      timestamp: new Date().toISOString(),
      profile: PROFILE,
      browser: path.basename(browserPath),
      ruleCount: ready.ruleCount,
      summary: {
        allPassed,
        hooksOk,
        domAdsExpected,
        domAdsHidden,
        domRecall,
        domLegitExpected,
        domLegitHidden,
        domFpRate,
        netBlockedExpected,
        netBlockedActual,
        netRecall,
        netAllowedExpected,
        netAllowedBlocked,
        netFpRate,
      },
      sites: siteResults,
    };

    const reportPath = path.join(ROOT, 'src-tauri', 'target', browserArg ? `mitm-dom-${browserArg}.json` : 'mitm-dom-report.json');
    fs.mkdirSync(path.dirname(reportPath), { recursive: true });
    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2));

    console.log(`Report saved: ${reportPath}`);
    console.log(JSON.stringify(report.summary, null, 2));
    for (const r of siteResults) {
      const hOk = r.hiddenChecks.filter((c) => c.hidden).length;
      const vOk = r.visibleChecks.filter((c) => c.visible).length;
      const nbOk = r.blockedNetChecks.filter((c) => c.blocked).length;
      const naOk = r.allowedNetChecks.filter((c) => c.allowed).length;
      console.log(
        `  ${r.domain}: shield=${r.domShieldActive} asst=${r.assistantMounted} style=${r.cosmeticStylePresent} scriptlet=${r.scriptletFlagActive} app=${r.legitAppLoaded} adExec=${r.adScriptExecuted} | domAds=${hOk}/${r.hiddenChecks.length} domLegit=${vOk}/${r.visibleChecks.length} | netBlock=${nbOk}/${r.blockedNetChecks.length} netAllow=${naOk}/${r.allowedNetChecks.length}`,
      );
    }

    if (!allPassed) {
      for (const r of siteResults) {
        const missedDom = r.hiddenChecks.filter((c) => !c.hidden);
        const fpDom = r.visibleChecks.filter((c) => !c.visible);
        const missedNet = r.blockedNetChecks.filter((c) => !c.blocked);
        const fpNet = r.allowedNetChecks.filter((c) => !c.allowed);
        if (missedDom.length || fpDom.length || missedNet.length || fpNet.length || !r.domShieldActive || !r.assistantMounted || !r.cosmeticStylePresent || !r.legitAppLoaded || r.adScriptExecuted) {
          console.log(`  FAIL ${r.domain}:`, JSON.stringify({ missedDom, fpDom, missedNet, fpNet }));
        }
      }
      process.exitCode = 1;
    }
  } finally {
    if (bidi) {
      try {
        await bidi.send('session.end', {});
      } catch {
        // ignore
      }
      bidi.close();
    }
    if (cdp) cdp.close();
    if (browserCdp) {
      try {
        await browserCdp.send('Browser.close');
      } catch {
        // ignore
      }
      browserCdp.close();
    }
    if (browserProc && !browserProc.killed) {
      browserProc.kill();
    }
    if (labProc && !labProc.killed) {
      try {
        labProc.stdin.end('\n');
      } catch {
        // ignore
      }
      await sleep(300);
      if (!labProc.killed) labProc.kill();
    }
    await sleep(200);
    try {
      fs.rmSync(userDataDir, { recursive: true, force: true });
    } catch {
      // ignore temp cleanup races on Windows
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
