import { readFileSync } from 'node:fs';
import { strict as assert } from 'node:assert';

const read = name => readFileSync(name, 'utf8');
const json = name => JSON.parse(read(name));
const version = json('package.json').version;
assert.match(version, /^\d+\.\d+\.\d+$/);
for (const file of ['package-lock.json', 'extension/manifest.json', 'extension/manifest.firefox.json', 'src-tauri/tauri.conf.json']) {
  assert.equal(json(file).version, version, file);
}
assert.equal(json('package-lock.json').packages[''].version, version);
for (const file of ['src-tauri/Cargo.toml', 'src-tauri/Cargo.lock']) {
  assert.equal(read(file).match(/^name = "adgod"\r?\nversion = "([^"]+)"/m)?.[1], version, file);
}
for (const locale of ['zh-CN', 'en-US']) {
  assert.ok(read(`src/i18n/${locale}.ts`).split('\n').some(l => l.includes('aboutVersion:') && l.includes(` ${version} `)), locale);
}
if (process.env.GITHUB_REF_TYPE === 'tag') {
  const tag = process.env.GITHUB_REF_NAME;
  assert.match(tag, /^v\d+\.\d+\.\d+(?:-(?:rc|beta|alpha)\.\d+)?$/);
  assert.equal(tag.split('-')[0], `v${version}`);
}
console.log(`AdGod ${version}: versions match`);
