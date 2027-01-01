import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyReleaseLayout } from './verify-release-layout.mjs';

async function writeChecksums(root) {
  const files = [];
  async function walk(dir) {
    for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) await walk(full);
      else if (entry.isFile() && entry.name !== 'checksums.sha256') files.push(full);
    }
  }
  await walk(root);
  files.sort();
  const lines = [];
  for (const file of files) {
    const digest = createHash('sha256').update(await fs.readFile(file)).digest('hex');
    lines.push(`${digest}  ${path.relative(root, file).split(path.sep).join('/')}`);
  }
  await fs.writeFile(path.join(root, 'checksums.sha256'), `${lines.join('\n')}\n`);
}
async function makeMac(root) {
  const app = path.join(root, 'Sparkflow.app', 'Contents');
  await fs.mkdir(path.join(app, 'MacOS'), { recursive: true });
  await fs.mkdir(path.join(app, 'Resources'), { recursive: true });
  await fs.writeFile(path.join(app, 'Info.plist'), `<?xml version="1.0"?><plist><dict><key>CFBundleIdentifier</key><string>com.sparkflow.desktop</string><key>CFBundleShortVersionString</key><string>1.2.3</string><key>CFBundleExecutable</key><string>sparkflow-bar</string></dict></plist>`);
  for (const name of ['sparkflow-bar', 'sparkflow-helper', 'sparkflow-wasm-host', 'sparkflow-script-host', 'sparkflow-studio']) await fs.writeFile(path.join(app, 'MacOS', name), `binary-${name}`);
  await fs.writeFile(path.join(app, 'Resources', 'release-metadata.json'), JSON.stringify({ product: 'Sparkflow', platform: 'macos', architecture: 'universal', version: '1.2.3', binaries: ['sparkflow-bar', 'sparkflow-helper', 'sparkflow-wasm-host', 'sparkflow-script-host', 'sparkflow-studio'], dry_run: true }));
  await writeChecksums(root);
}
async function makeWindows(root) {
  await fs.mkdir(path.join(root, 'bin'), { recursive: true });
  for (const name of ['sparkflow-bar.exe', 'sparkflow-helper.exe', 'sparkflow-wasm-host.exe', 'sparkflow-script-host.exe', 'sparkflow-studio.exe']) await fs.writeFile(path.join(root, 'bin', name), `binary-${name}`);
  await fs.writeFile(path.join(root, 'AppxManifest.xml'), '<Package><Identity Name="Sparkflow" Publisher="CN=Sparkflow" Version="1.2.3.0"/><Applications><Application Id="Sparkflow" Executable="bin\\sparkflow-bar.exe" /></Applications></Package>');
  await fs.writeFile(path.join(root, 'release-metadata.json'), JSON.stringify({ product: 'Sparkflow', platform: 'windows', architecture: 'x64', version: '1.2.3', appx_version: '1.2.3.0', binaries: ['sparkflow-bar.exe', 'sparkflow-helper.exe', 'sparkflow-wasm-host.exe', 'sparkflow-script-host.exe', 'sparkflow-studio.exe'], dry_run: true }));
  await fs.writeFile(path.join(root, 'sparkflow.iss'), '#define MyAppVersion "1.2.3"');
  await writeChecksums(root);
}

test('verifies a complete macOS app layout and every checksum', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'sparkflow-macos-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await makeMac(root);
  const result = await verifyReleaseLayout(root);
  assert.equal(result.kind, 'macos');
});

test('verifies a complete Windows portable layout', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'sparkflow-windows-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await makeWindows(root);
  const result = await verifyReleaseLayout(root);
  assert.equal(result.kind, 'windows');
});

test('rejects a one-byte tamper', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'sparkflow-tamper-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await makeMac(root);
  const target = path.join(root, 'Sparkflow.app', 'Contents', 'MacOS', 'sparkflow-bar');
  await fs.appendFile(target, 'x');
  await assert.rejects(() => verifyReleaseLayout(root), /checksum mismatch/);
});

test('rejects an uncovered file even when listed checksums are valid', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'sparkflow-extra-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await makeWindows(root);
  await fs.writeFile(path.join(root, 'untracked.txt'), 'unexpected');
  await assert.rejects(() => verifyReleaseLayout(root), /not covered by checksums/);
});

test('rejects missing required binaries before checksum acceptance', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'sparkflow-missing-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  await makeWindows(root);
  await fs.rm(path.join(root, 'bin', 'sparkflow-studio.exe'));
  await assert.rejects(() => verifyReleaseLayout(root), /missing Windows binary/);
});

test('CLI returns exit code 1 and reports a broken layout', async (t) => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'sparkflow-cli-broken-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const script = path.resolve('scripts/packaging/verify-release-layout.mjs');
  const result = spawnSync(process.execPath, [script, root], { encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Release layout verification failed/);
  assert.match(result.stderr, /unrecognized release layout/);
});
