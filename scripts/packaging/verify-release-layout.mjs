#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';

const binaries = {
  macos: ['sparkflow-bar', 'sparkflow-helper', 'sparkflow-wasm-host', 'sparkflow-script-host', 'sparkflow-studio'],
  windows: ['sparkflow-bar.exe', 'sparkflow-helper.exe', 'sparkflow-wasm-host.exe', 'sparkflow-script-host.exe', 'sparkflow-studio.exe'],
};

async function isFile(file) {
  try { return (await fs.stat(file)).isFile(); } catch { return false; }
}
function fail(message) { throw new Error(message); }
async function findLayout(input) {
  const absolute = path.resolve(input);
  const macApp = path.join(absolute, 'Sparkflow.app');
  if (await isFile(path.join(macApp, 'Contents', 'Info.plist'))) {
    return { kind: 'macos', root: absolute, appRoot: macApp, checksum: path.join(absolute, 'checksums.sha256') };
  }
  if (path.basename(absolute) === 'Sparkflow.app' && await isFile(path.join(absolute, 'Contents', 'Info.plist'))) {
    const root = path.dirname(absolute);
    return { kind: 'macos', root, appRoot: absolute, checksum: path.join(root, 'checksums.sha256') };
  }
  if (await isFile(path.join(absolute, 'bin', 'sparkflow-bar.exe'))) {
    return { kind: 'windows', root: absolute, checksum: path.join(absolute, 'checksums.sha256') };
  }
  const windowsRoot = path.join(absolute, 'Sparkflow-windows-x64');
  if (await isFile(path.join(windowsRoot, 'bin', 'sparkflow-bar.exe'))) {
    return { kind: 'windows', root: windowsRoot, checksum: path.join(windowsRoot, 'checksums.sha256') };
  }
  fail(`unrecognized release layout: ${absolute}`);
}
function field(xml, key) {
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = xml.match(new RegExp(`<key>${escaped}</key>\\s*<string>([^<]*)</string>`));
  return match?.[1] ?? null;
}
async function collectFiles(root) {
  const files = [];
  async function walk(dir) {
    for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) await walk(full);
      else if (entry.isFile()) files.push(full);
    }
  }
  await walk(root);
  return files;
}
function safeRelative(root, value) {
  const normalized = value.replaceAll('\\', '/');
  if (!normalized || path.posix.isAbsolute(normalized) || normalized.split('/').includes('..')) fail(`unsafe checksum path: ${value}`);
  const full = path.resolve(root, ...normalized.split('/'));
  const rootWithSep = `${path.resolve(root)}${path.sep}`;
  if (full !== path.resolve(root) && !full.startsWith(rootWithSep)) fail(`checksum path escapes layout: ${value}`);
  return { relative: normalized, full };
}
async function verifyChecksums(layout) {
  if (!(await isFile(layout.checksum))) fail(`missing checksums.sha256: ${layout.checksum}`);
  const content = await fs.readFile(layout.checksum, 'utf8');
  const expected = new Map();
  for (const [index, raw] of content.split(/\r?\n/).entries()) {
    const line = raw.trim();
    if (!line) continue;
    const match = line.match(/^([0-9a-f]{64})\s+(?:\*?)(.+)$/i);
    if (!match) fail(`invalid checksum line ${index + 1}`);
    const { relative, full } = safeRelative(layout.root, match[2].trim());
    if (expected.has(relative)) fail(`duplicate checksum entry: ${relative}`);
    if (!(await isFile(full))) fail(`checksum entry is missing: ${relative}`);
    const digest = createHash('sha256').update(await fs.readFile(full)).digest('hex');
    if (digest.toLowerCase() !== match[1].toLowerCase()) fail(`checksum mismatch: ${relative}`);
    expected.set(relative, full);
  }
  if (expected.size === 0) fail('checksums.sha256 is empty');
  for (const file of await collectFiles(layout.root)) {
    if (path.resolve(file) === path.resolve(layout.checksum)) continue;
    const relative = path.relative(layout.root, file).split(path.sep).join('/');
    if (!expected.has(relative)) fail(`file is not covered by checksums.sha256: ${relative}`);
  }
  return expected;
}
async function verifyMac(layout) {
  const infoPath = path.join(layout.appRoot, 'Contents', 'Info.plist');
  const xml = await fs.readFile(infoPath, 'utf8');
  if (field(xml, 'CFBundleIdentifier') !== 'com.sparkflow.desktop') fail('Info.plist has unexpected CFBundleIdentifier');
  const version = field(xml, 'CFBundleShortVersionString');
  if (!version || !/^\d+\.\d+\.\d+(?:[.-][0-9A-Za-z.-]+)?$/.test(version)) fail('Info.plist has invalid CFBundleShortVersionString');
  if (field(xml, 'CFBundleExecutable') !== 'sparkflow-bar') fail('Info.plist has unexpected CFBundleExecutable');
  for (const binary of binaries.macos) {
    if (!(await isFile(path.join(layout.appRoot, 'Contents', 'MacOS', binary)))) fail(`missing macOS binary: ${binary}`);
  }
}
async function verifyWindows(layout) {
  const xml = await fs.readFile(path.join(layout.root, 'AppxManifest.xml'), 'utf8');
  const identityTag = xml.match(/<Identity\b[^>]*\/>/i)?.[0] ?? '';
  const identityName = identityTag.match(/\bName="([^"]+)"/i)?.[1];
  const identityVersion = identityTag.match(/\bVersion="([^"]+)"/i)?.[1];
  if (identityName !== 'Sparkflow' || !identityVersion || !/^\d+\.\d+\.\d+\.\d+$/.test(identityVersion)) fail('AppxManifest.xml has invalid Identity metadata');
  const app = xml.match(/<Application\b[^>]*\bExecutable="([^"]+)"/i);
  if (!app || app[1].replaceAll('\\', '/') !== 'bin/sparkflow-bar.exe') fail('AppxManifest.xml has unexpected application executable');
  for (const binary of binaries.windows) {
    if (!(await isFile(path.join(layout.root, 'bin', binary)))) fail(`missing Windows binary: ${binary}`);
  }
}
export async function verifyReleaseLayout(input) {
  const layout = await findLayout(input);
  if (layout.kind === 'macos') await verifyMac(layout); else await verifyWindows(layout);
  await verifyChecksums(layout);
  return layout;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const input = process.argv.slice(2).find((arg) => !arg.startsWith('-'));
  if (!input) {
    console.error('Usage: verify-release-layout.mjs RELEASE_DIR');
    process.exitCode = 2;
  } else {
    try {
      const layout = await verifyReleaseLayout(input);
      console.log(`Verified ${layout.kind} release layout at ${layout.root}`);
    } catch (error) {
      console.error(`Release layout verification failed: ${error.message}`);
      process.exitCode = 1;
    }
  }
}
