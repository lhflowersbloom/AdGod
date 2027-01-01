import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build as esbuild } from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(__dirname, "..");

const targetArg =
  process.argv.find((a) => a.startsWith("--target="))?.split("=")[1] ?? "chrome";
if (!["chrome", "firefox", "all"].includes(targetArg)) {
  console.error(`Invalid --target=${targetArg}. Expected chrome | firefox | all.`);
  process.exit(1);
}
const targets = targetArg === "all" ? ["chrome", "firefox"] : [targetArg];

function readPngSize(filePath) {
  const buf = fs.readFileSync(filePath);
  assert.equal(
    buf.subarray(0, 8).toString("hex"),
    "89504e470d0a1a0a",
    `Invalid PNG header: ${filePath}`
  );
  return { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) };
}

function collectHtmlFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) collectHtmlFiles(full, out);
    else if (entry.name.endsWith(".html")) out.push(full);
  }
  return out;
}

function verifyTarget(browser) {
  const distDir = path.join(extDir, browser === "firefox" ? "dist-firefox" : "dist");
  const manifestPath = path.join(distDir, "manifest.json");
  assert.ok(fs.existsSync(manifestPath), `${distDir}/manifest.json missing`);
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const version = JSON.parse(fs.readFileSync(path.join(extDir, "../package.json"), "utf8")).version;
  assert.equal(manifest.version, version, `[${browser}] Extension and desktop versions differ`);
  const source = browser === "firefox" ? "manifest.firefox.json" : "manifest.json";
  assert.deepEqual(manifest, JSON.parse(fs.readFileSync(path.join(extDir, source), "utf8")),
    `[${browser}] Stale manifest; rebuild the extension`);
  assert.ok(manifest.permissions?.includes("nativeMessaging"), `[${browser}] Missing nativeMessaging permission`);
  assert.equal(manifest.manifest_version, 3, `[${browser}] Must be Manifest V3`);

  if (browser === "chrome") {
    assert.ok(manifest.background?.service_worker, "[chrome] Missing background.service_worker");
    assert.ok(
      fs.existsSync(path.join(distDir, manifest.background.service_worker)),
      "[chrome] Service worker bundle missing"
    );
    assert.ok(
      fs.existsSync(path.join(distDir, manifest.options_page)),
      "[chrome] Options HTML missing"
    );
  } else {
    assert.equal(
      manifest.minimum_chrome_version,
      undefined,
      "[firefox] Must not include minimum_chrome_version"
    );
    const gecko = manifest.browser_specific_settings?.gecko;
    assert.ok(gecko, "[firefox] Missing browser_specific_settings.gecko");
    assert.match(
      gecko.id ?? "",
      /^[^@\s]+@[^@\s]+\.[^@\s]+$/,
      "[firefox] gecko.id must be valid add-on ID"
    );
    assert.equal(gecko.strict_min_version, "140.0", "[firefox] Expected strict_min_version 140.0");
    assert.ok(
      gecko.data_collection_permissions?.required?.includes("none"),
      "[firefox] Must declare data_collection_permissions.required: ['none']"
    );
    assert.equal(
      manifest.background?.service_worker,
      undefined,
      "[firefox] Must not declare background.service_worker"
    );
    assert.ok(
      Array.isArray(manifest.background?.scripts) && manifest.background.scripts.length > 0,
      "[firefox] Missing background.scripts"
    );
    for (const bgScript of manifest.background.scripts) {
      assert.ok(
        fs.existsSync(path.join(distDir, bgScript)),
        `[firefox] Missing background script: ${bgScript}`
      );
    }
    assert.ok(
      manifest.options_ui?.page && fs.existsSync(path.join(distDir, manifest.options_ui.page)),
      "[firefox] Missing options_ui.page"
    );
    assert.ok(
      manifest.optional_permissions?.includes("userScripts"),
      "[firefox] userScripts must be in optional_permissions"
    );
    assert.ok(
      !manifest.permissions?.includes("userScripts"),
      "[firefox] userScripts must NOT be in permissions"
    );
    assert.ok(
      manifest.permissions?.includes("webRequest"),
      "[firefox] webRequest must be in permissions"
    );
  }

  assert.ok(
    fs.existsSync(path.join(distDir, manifest.action.default_popup)),
    `[${browser}] Popup HTML missing`
  );

  // Icons check
  for (const [sizeStr, relPath] of Object.entries(manifest.icons)) {
    const full = path.join(distDir, relPath);
    assert.ok(fs.existsSync(full), `[${browser}] Missing icon: ${relPath}`);
    const { width, height } = readPngSize(full);
    const expected = Number(sizeStr);
    assert.equal(width, expected, `[${browser}] Icon ${relPath} width mismatch`);
    assert.equal(height, expected, `[${browser}] Icon ${relPath} height mismatch`);
  }
  for (const sz of [16, 32, 48, 128]) {
    const pausedPath = path.join(distDir, "icons", `icon-paused-${sz}.png`);
    assert.ok(fs.existsSync(pausedPath), `[${browser}] Missing paused icon ${pausedPath}`);
    const { width, height } = readPngSize(pausedPath);
    assert.equal(width, sz);
    assert.equal(height, sz);
  }

  // Content scripts & required pages
  for (const cs of manifest.content_scripts ?? []) {
    for (const jsFile of cs.js ?? []) {
      assert.ok(
        fs.existsSync(path.join(distDir, jsFile)),
        `[${browser}] Missing content script: ${jsFile}`
      );
    }
  }
  assert.ok(
    fs.existsSync(path.join(distDir, "content/element-picker.js")),
    `[${browser}] element-picker.js missing`
  );
  assert.ok(
    fs.existsSync(path.join(distDir, "shared/theme-init.js")),
    `[${browser}] theme-init.js missing`
  );
  assert.ok(
    fs.existsSync(path.join(distDir, "blocked/blocked.html")),
    `[${browser}] blocked.html missing`
  );
  assert.ok(
    fs.existsSync(path.join(distDir, "log/log.html")),
    `[${browser}] log.html missing`
  );

  // Zero inline scripts / event handlers
  const htmlFiles = collectHtmlFiles(distDir);
  assert.ok(htmlFiles.length >= 4, `[${browser}] Expected >=4 HTML files`);
  for (const file of htmlFiles) {
    const html = fs.readFileSync(file, "utf8");
    const scriptTags = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
    for (const m of scriptTags) {
      const attrs = m[1] || "";
      const body = (m[2] || "").trim();
      assert.ok(/\bsrc\s*=/.test(attrs), `[${browser}] Inline <script> forbidden: ${file}`);
      assert.equal(body, "", `[${browser}] Script tag body must be empty: ${file}`);
    }
    assert.ok(!/\son[a-z]+\s*=/i.test(html), `[${browser}] Inline event handler forbidden: ${file}`);
  }

  // Static DNR rulesets schema check
  const ruleResources = manifest.declarative_net_request?.rule_resources ?? [];
  assert.equal(ruleResources.length, 5, `[${browser}] Expected 5 static DNR rulesets`);
  for (const res of ruleResources) {
    const full = path.join(distDir, res.path);
    assert.ok(fs.existsSync(full), `[${browser}] Missing ruleset file: ${res.path}`);
    const rules = JSON.parse(fs.readFileSync(full, "utf8"));
    assert.ok(Array.isArray(rules) && rules.length > 0, `[${browser}] Ruleset empty: ${res.path}`);
    const ids = new Set();
    for (const r of rules) {
      assert.ok(Number.isInteger(r.id) && r.id >= 1, `Invalid rule id in ${res.path}`);
      assert.ok(!ids.has(r.id), `Duplicate rule id ${r.id} in ${res.path}`);
      ids.add(r.id);
      assert.ok(r.action?.type, `Missing action.type in ${res.path} rule #${r.id}`);
      assert.ok(
        r.condition && (r.condition.urlFilter || r.condition.regexFilter || r.condition.requestDomains),
        `Invalid condition in ${res.path} rule #${r.id}`
      );
    }
  }

  // Verify Monetag / pan.huang1111.cn rules exist in built ads.json & cosmetic_starter.json
  const adsRules = JSON.parse(fs.readFileSync(path.join(distDir, "rules/ads.json"), "utf8"));
  for (const requiredHost of ["||nap5k.com^", "||n6wxm.com^", "||rtmark.net^", "||ldrws.com^"]) {
    assert.ok(
      adsRules.some((r) => r.condition?.urlFilter === requiredHost),
      `[${browser}] ads.json missing ${requiredHost}`
    );
  }
  const vigRule = adsRules.find((r) => r.condition?.urlFilter === "/vignette.min.js");
  assert.ok(vigRule, `[${browser}] ads.json missing /vignette.min.js`);
  assert.equal(vigRule.condition.domainType, "thirdParty", `[${browser}] /vignette.min.js must be thirdParty`);
  assert.deepEqual(vigRule.condition.resourceTypes, ["script"], `[${browser}] /vignette.min.js must target script`);

  const cosStarter = JSON.parse(fs.readFileSync(path.join(distDir, "rules/cosmetic_starter.json"), "utf8"));
  const h1111Sels = cosStarter.domainSelectors?.["pan.huang1111.cn"] ?? [];
  for (const [domain, selector] of [
    ["www.baidu.com", "#content_left .ec-pc-huanxin-grid:has(.ec-tuiguang)"],
    ["www.baidu.com", '#content_left > .result:has(> .se_st_footer a.m[data-landurl][href*="baidu.com/baidu.php"])'],
    ["www.bilibili.com", "body > .adcard:has(.palette-button-adcard .ad-img)"],
    ["news.163.com", ".area_column_ad.mod_js_ad"],
    ["news.sina.com.cn", "#hot_list_ad"],
  ]) {
    assert.ok(cosStarter.domainSelectors[domain]?.includes(selector), `Missing ${domain} selector`);
    assert.ok(!cosStarter.globalSelectors.includes(selector), `Unexpected global selector: ${selector}`);
  }
  assert.ok(h1111Sels.includes("html > iframe"), `[${browser}] cosmetic_starter.json missing pan.huang1111.cn html > iframe`);
  assert.ok(
    h1111Sels.includes("[data-cloudreve-ad-control]"),
    `[${browser}] cosmetic_starter.json missing [data-cloudreve-ad-control]`
  );
  assert.ok(
    h1111Sels.includes('[class*="cloudreve-ad-region"]'),
    `[${browser}] cosmetic_starter.json missing [class*="cloudreve-ad-region"]`
  );
  assert.ok(
    h1111Sels.includes('body > iframe[style*="2147483647"]'),
    `[${browser}] cosmetic_starter.json missing body > iframe[style*="2147483647"]`
  );

  // Verify Firefox .xpi ZIP package
  if (browser === "firefox") {
    const xpiPath = path.join(extDir, "adgod-firefox.xpi");
    assert.ok(fs.existsSync(xpiPath), "[firefox] adgod-firefox.xpi missing");
    const listRaw = execFileSync("python", [
      "-c",
      `import zipfile, json, sys, pathlib
root = pathlib.Path(sys.argv[2])
with zipfile.ZipFile(sys.argv[1]) as z:
    files = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file() and p.name not in {'CHROMEWEBSTORE.md', 'AMO_LISTING.md', 'README.md', '.DS_Store'}}
    if set(z.namelist()) != files or len(z.namelist()) != len(files):
        sys.exit('Firefox XPI file list differs from the build')
    for name in files:
        if z.read(name) != (root / name).read_bytes():
            sys.exit('Stale Firefox XPI: ' + name)
    print(json.dumps(z.namelist()))`,
      xpiPath,
      distDir,
    ]).toString("utf8");
    const entries = JSON.parse(listRaw);
    assert.ok(entries.includes("manifest.json"), "[firefox] XPI missing root manifest.json");
    assert.ok(!entries.includes("CHROMEWEBSTORE.md"), "[firefox] XPI must not contain CHROMEWEBSTORE.md");
    assert.ok(!entries.includes("AMO_LISTING.md"), "[firefox] XPI must not contain AMO_LISTING.md");
    assert.ok(entries.includes("background/service-worker.js"), "[firefox] XPI missing background script");
  }

  console.log(`✅ [${browser}] MV3 verification checks PASSED (${htmlFiles.length} HTML pages, 5 DNR rulesets, 8 icons)`);
}

for (const b of targets) {
  verifyTarget(b);
}

// Shared adblockParser unit assertions
const bundled = await esbuild({
  entryPoints: [path.join(extDir, "src/shared/adblockParser.ts")],
  bundle: true,
  format: "esm",
  platform: "node",
  write: false,
});
const codeUrl = `data:text/javascript;base64,${Buffer.from(bundled.outputFiles[0].text).toString("base64")}`;
const parser = await import(codeUrl);

const blockRule = parser.parseNetworkRuleToDnr("||ads.example.com^$script,third-party,important", 10);
assert.equal(blockRule.action.type, "block");
assert.equal(blockRule.priority, 2000);
assert.equal(blockRule.condition.domainType, "thirdParty");
assert.deepEqual(blockRule.condition.resourceTypes, ["script"]);

const allowRule = parser.parseNetworkRuleToDnr("@@||safe.example.com^", 11);
assert.equal(allowRule.action.type, "allow");
assert.equal(allowRule.priority, 5000);

const cosRule = parser.parseCosmeticRule("news.example.com##.ad-banner");
assert.deepEqual(cosRule, { domains: ["news.example.com"], selector: ".ad-banner", isException: false });

const cosExc = parser.parseCosmeticRule("news.example.com#@#.ad-banner");
assert.equal(cosExc.isException, true);
assert.equal(parser.cosmeticMatchesHost(["example.com", "~news.example.com"], "www.news.example.com"), false);
assert.equal(parser.cosmeticMatchesHost(["example.com", "~news.example.com"], "www.example.com"), true);
assert.equal(parser.cosmeticMatchesHost(["~example.com"], "anotherexample.com"), true);
assert.equal(parser.cosmeticMatchesHost(["~example.com"], "example.com"), false);
assert.equal(parser.parseCosmeticRule("example.com##+js(noop)"), null);

const compiled = parser.compileFilterText("||a.com^\n||b.com^\n##.ad-box", 100, 10);
assert.equal(compiled.dnrRules.length, 2);
assert.equal(compiled.cosmeticCount, 1);

const us = parser.parseUserScriptMeta(
  "// ==UserScript==\n// @name Demo\n// @version 2.0\n// @match *://*.example.com/*\n// @run-at document-start\n// ==/UserScript==\nconsole.log(1);",
  "_badid"
);
assert.equal(us.name, "Demo");
assert.equal(us.version, "2.0");
assert.equal(us.runAt, "document_start");
assert.ok(!us.id.startsWith("_"), "User script id must not start with underscore");
assert.ok(us.matches.includes("https://*.example.com/*"));

console.log("✅ adblockParser unit assertions PASSED!");

// Shared scriptlets unit assertions
const bundledScriptlets = await esbuild({
  entryPoints: [path.join(extDir, "src/shared/scriptlets.ts")],
  bundle: true,
  format: "esm",
  platform: "node",
  write: false,
});
const scriptletsUrl = `data:text/javascript;base64,${Buffer.from(bundledScriptlets.outputFiles[0].text).toString("base64")}`;
const scriptlets = await import(scriptletsUrl);

assert.deepEqual(scriptlets.parseScriptletRule("example.com##+js(set-constant, adFlag, false)"), {
  domains: ["example.com"],
  name: "set-constant",
  args: ["adFlag", "false"],
  isException: false,
});
assert.deepEqual(scriptlets.parseScriptletRule("example.com##+js(set, foo, 42)"), {
  domains: ["example.com"],
  name: "set-constant",
  args: ["foo", "42"],
  isException: false,
});
assert.equal(scriptlets.parseScriptletRule("example.com##+js(evil-eval, 1)"), null);
assert.deepEqual(
  scriptlets.resolveHostScriptlets(
    [
      "example.com,~news.example.com##+js(set-constant, adFlag, false)",
      "example.com##+js(set, foo, 42)",
      "example.com#@#+js(set-constant, adFlag, false)",
    ],
    "www.example.com"
  ),
  [{ name: "set-constant", args: ["foo", "42"] }]
);
assert.deepEqual(
  scriptlets.resolveHostScriptlets(
    ["example.com##+js(set-constant, a, 1)", "example.com#@#+js(set-constant)"],
    "example.com"
  ),
  []
);
assert.deepEqual(
  scriptlets.resolveHostScriptlets(
    ["example.com##+js(noopjs)", "example.com#@#+js()"],
    "example.com"
  ),
  []
);
assert.deepEqual(
  scriptlets.resolveHostScriptlets(
    ["example.com,~news.example.com##+js(set-constant, adFlag, false)"],
    "www.news.example.com"
  ),
  []
);

console.log("✅ scriptlets unit assertions PASSED!");

// Shared cosmeticIndex unit assertions
const bundledCosmeticIndex = await esbuild({
  entryPoints: [path.join(extDir, "src/shared/cosmeticIndex.ts")],
  bundle: true,
  format: "esm",
  platform: "node",
  write: false,
});
const cosmeticIndexUrl = `data:text/javascript;base64,${Buffer.from(bundledCosmeticIndex.outputFiles[0].text).toString("base64")}`;
const cosmeticIndex = await import(cosmeticIndexUrl);

const sampleTexts = [
  "##.global-ad",
  "~clean.example.com##.global-excepted",
  "example.com,~news.example.com##.promo",
  "sub.example.com#@#.promo",
  "example.com##+js(set-constant, adFlag, false)",
  "example.com##+js(set, count, 1)",
  "sub.example.com#@#+js(set-constant, adFlag, false)",
  "muted.example.com#@#+js()",
  ...Array.from({ length: 10000 }, (_, i) => `site-${i}.example.test##.ad-${i}`),
];
const builtIndex = cosmeticIndex.buildCosmeticIndexFromTexts(sampleTexts);

const mainHit = cosmeticIndex.lookupHostInCosmeticIndex(builtIndex, "www.example.com");
assert.ok(mainHit.selectors.includes(".global-ad"));
assert.ok(mainHit.selectors.includes(".global-excepted"));
assert.ok(mainHit.selectors.includes(".promo"));
assert.deepEqual(mainHit.scriptlets, [
  { name: "set-constant", args: ["adFlag", "false"] },
  { name: "set-constant", args: ["count", "1"] },
]);

const newsHit = cosmeticIndex.lookupHostInCosmeticIndex(builtIndex, "news.example.com");
assert.ok(!newsHit.selectors.includes(".promo"));

const subHit = cosmeticIndex.lookupHostInCosmeticIndex(builtIndex, "sub.example.com");
assert.ok(!subHit.selectors.includes(".promo"));
assert.deepEqual(subHit.scriptlets, [{ name: "set-constant", args: ["count", "1"] }]);
assert.equal(subHit.scriptletExceptionRules.length, 1);

const mutedHit = cosmeticIndex.lookupHostInCosmeticIndex(builtIndex, "muted.example.com");
assert.deepEqual(mutedHit.scriptlets, []);

const cleanHit = cosmeticIndex.lookupHostInCosmeticIndex(builtIndex, "clean.example.com");
assert.ok(!cleanHit.selectors.includes(".global-excepted"));

const deepHit = cosmeticIndex.lookupHostInCosmeticIndex(builtIndex, "a.site-9999.example.test");
assert.ok(deepHit.selectors.includes(".ad-9999"));
assert.ok(!deepHit.selectors.includes(".ad-1"));

console.log("✅ cosmeticIndex unit assertions PASSED!");
