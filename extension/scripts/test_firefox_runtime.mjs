import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const firefox = process.env.FIREFOX_BIN;
if (!firefox) throw new Error('Set FIREFOX_BIN to a Firefox 140+ executable');
const xpi = process.env.ADGOD_XPI || fileURLToPath(new URL('../adgod-firefox.xpi', import.meta.url));
const desktop = process.argv.includes('--desktop');
const profile = mkdtempSync(join(tmpdir(), 'adgod-fx-'));
let adRequests = 0;
const server = createServer((req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/') {
    res.setHeader('Content-Type', 'text/html');
    res.end(`<p id="normal">News</p><div class="ad-banner">Ad</div><div id="rc123-sync-check">Desktop only</div>
      <script src="/main.js${url.search}"></script><script src="http://doubleclick.net:${server.address().port}/tag.js${url.search}"></script>`);
  } else {
    if (url.pathname === '/tag.js') adRequests++;
    res.setHeader('Content-Type', 'text/javascript');
    res.end(url.pathname === '/main.js' ? 'window.legit=true' : url.pathname === '/tag.js' ? 'window.ad=true' : '');
  }
});
server.listen(0, '127.0.0.1');
await once(server, 'listening');
writeFileSync(join(profile, 'user.js'), [
  'user_pref("network.dns.localDomains", "doubleclick.net,www.bilibili.com");',
  'user_pref("network.proxy.type", 0);',
  'user_pref("dom.security.https_first", false);',
  'user_pref("browser.shell.checkDefaultBrowser", false);',
].join('\n'));
const child = spawn(firefox, ['-no-remote', '-headless', '-profile', profile, '--remote-debugging-port', '0', 'about:blank'], { stdio: ['ignore','ignore','pipe'] });
let ws;
try {
  const url = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Firefox BiDi startup timeout')), 30000);
    child.once('error', reject);
    child.once('exit', () => { clearTimeout(timer); reject(new Error('Firefox exited')); });
    child.stderr.on('data', data => {
      const m = data.toString().match(/WebDriver BiDi listening on (ws:\/\/[^\s]+)/);
      if (m) { clearTimeout(timer); resolve(m[1]); }
    });
  });
  ws = new WebSocket(new URL('/session', url));
  await once(ws, 'open');
  let id = 0;
  async function call(method, params) {
    ws.send(JSON.stringify({id: ++id, method, params}));
    const signal = AbortSignal.timeout(30000);
    for (;;) {
      const [event] = await once(ws, 'message', { signal });
      const response = JSON.parse(event.data);
      if (response.id !== id) continue;
      if (response.error) throw new Error(`${method}: ${response.message}`);
      return response.result;
    }
  }
  const session = await call('session.new', { capabilities: {} });
  console.log('Firefox', session.capabilities.browserVersion);
  const {context} = await call('browsingContext.create', {type:'tab'});
  let navigation = 0;
  async function visit() {
    const prior = adRequests;
    await call('browsingContext.navigate', {context, url:`http://www.bilibili.com:${server.address().port}/?visit=${++navigation}`, wait:'complete'});
    const result = await call('script.evaluate', {target:{context}, awaitPromise:true,
      expression:`new Promise(resolve=>setTimeout(()=>resolve(JSON.stringify({legit:!!window.legit,ad:!!window.ad,hidden:document.querySelector('.ad-banner')?.offsetHeight===0,visible:document.querySelector('#normal')?.offsetHeight>0})),1200))`});
    const observed = JSON.parse(result.result.value);
    console.log('origin ad requests:', adRequests - prior);
    assert.equal(adRequests - prior, Number(observed.ad));
    return observed;
  }
  async function desktopHidden() {
    const response = await call('script.evaluate', {target:{context}, awaitPromise:false,
      expression:`document.getElementById('rc123-sync-check')?.offsetHeight === 0`});
    return response.result.value;
  }
  const before = await visit();
  assert.equal(await desktopHidden(), false);
  console.log('control',before);
  assert.deepEqual(before, {legit:true,ad:true,hidden:false,visible:true});
  const {extension} = await call('webExtension.install', {extensionData:{type:'path',path:xpi}});
  assert.equal(extension,'adgod-adblocker@adgod.app');
  console.log('temporary add-on',extension);
  const immediate = await visit();
  console.log('first navigation after install', immediate);
  if (process.argv.includes('--strict-install')) {
    assert.deepEqual(immediate, {legit:true,ad:false,hidden:true,visible:true});
  }
  // Firefox returns from temporary installation before onInstalled finishes.
  await new Promise(resolve => setTimeout(resolve, desktop ? 5000 : 2000));
  const after = await visit();
  console.log('with XPI',after);
  assert.deepEqual(after, {legit:true,ad:false,hidden:true,visible:true});
  assert.equal(await desktopHidden(), desktop, 'desktop-only cosmetic rule');
  console.log('Desktop marker hidden:', desktop);
  await call('webExtension.uninstall', {extension});
} finally {
  ws?.close();
  server.close();
  if (child.pid && child.exitCode === null) {
    const exit = once(child,'exit');
    child.kill();
    await exit;
  }
  rmSync(profile, {recursive:true,force:true,maxRetries:10,retryDelay:250});
}
