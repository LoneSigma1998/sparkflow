#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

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
    return { kind: 'macos', root: absolute, appRoot: macApp, checksum: path.join(absolute, 'checksums.sha256'), metadata: path.join(macApp, 'Contents', 'Resources', 'release-metadata.json'), signature: path.join(macApp, 'Contents', 'Resources', 'release-signature.json') };
  }
  if (path.basename(absolute) === 'Sparkflow.app' && await isFile(path.join(absolute, 'Contents', 'Info.plist'))) {
    const root = path.dirname(absolute);
    return { kind: 'macos', root, appRoot: absolute, checksum: path.join(root, 'checksums.sha256'), metadata: path.join(absolute, 'Contents', 'Resources', 'release-metadata.json'), signature: path.join(absolute, 'Contents', 'Resources', 'release-signature.json') };
  }
  if (await isFile(path.join(absolute, 'bin', 'sparkflow-bar.exe'))) {
    return { kind: 'windows', root: absolute, checksum: path.join(absolute, 'checksums.sha256'), metadata: path.join(absolute, 'release-metadata.json'), signature: path.join(absolute, 'release-signature.json') };
  }
  const windowsRoot = path.join(absolute, 'Sparkflow-windows-x64');
  if (await isFile(path.join(windowsRoot, 'bin', 'sparkflow-bar.exe'))) {
    return { kind: 'windows', root: windowsRoot, checksum: path.join(windowsRoot, 'checksums.sha256'), metadata: path.join(windowsRoot, 'release-metadata.json'), signature: path.join(windowsRoot, 'release-signature.json') };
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
    if (path.resolve(file) === path.resolve(layout.checksum) || path.resolve(file) === path.resolve(layout.signature)) continue;
    const relative = path.relative(layout.root, file).split(path.sep).join('/');
    if (!expected.has(relative)) fail(`file is not covered by checksums.sha256: ${relative}`);
  }
  const required = layout.kind === 'macos'
    ? [...binaries.macos.map((name) => path.posix.join('Sparkflow.app', 'Contents', 'MacOS', name)), 'Sparkflow.app/Contents/Resources/release-metadata.json']
    : [...binaries.windows.map((name) => path.posix.join('bin', name)), 'release-metadata.json'];
  for (const relative of required) {
    if (!expected.has(relative)) fail(`required checksum entry is missing: ${relative}`);
  }
  return expected;
}
async function verifyMetadata(layout) {
  if (!(await isFile(layout.metadata))) fail(`missing release-metadata.json: ${layout.metadata}`);
  let metadata;
  try { metadata = JSON.parse(await fs.readFile(layout.metadata, 'utf8')); } catch { fail('release-metadata.json is not valid JSON'); }
  const expectedPlatform = layout.kind === 'macos' ? 'macos' : 'windows';
  if (metadata?.product !== 'Sparkflow' || metadata?.platform !== expectedPlatform || typeof metadata?.version !== 'string' || !/^\d+\.\d+\.\d+(?:[.-][0-9A-Za-z.-]+)?$/.test(metadata.version)) fail('release-metadata.json has invalid product, platform, or version');
  const expectedBinaries = layout.kind === 'macos' ? binaries.macos : binaries.windows;
  if (!Array.isArray(metadata.binaries) || metadata.binaries.length !== expectedBinaries.length || metadata.binaries.some((name, index) => name !== expectedBinaries[index])) fail('release-metadata.json has an invalid binary list');
}
async function verifySignature(layout, requireSignature) {
  const present = await isFile(layout.signature);
  if (!present && !requireSignature) return;
  if (!present) fail(`missing required release-signature.json: ${layout.signature}`);
  let envelope;
  try { envelope = JSON.parse(await fs.readFile(layout.signature, 'utf8')); } catch { fail('release-signature.json is not valid JSON'); }
  const manifest = envelope?.manifest;
  const requiredManifestFields = ['id', 'name', 'version', 'publisher_id', 'canonical_workflow_hash', 'dependency_lock_hash', 'artifact_sha256', 'min_core_version'];
  const hasManifestFields = manifest && typeof manifest === 'object'
    && requiredManifestFields.every((field) => typeof manifest[field] === 'string' && manifest[field].trim())
    && Array.isArray(manifest.capabilities)
    && Object.prototype.hasOwnProperty.call(manifest, 'entitlement_product');
  const hashesValid = hasManifestFields
    && ['canonical_workflow_hash', 'dependency_lock_hash', 'artifact_sha256'].every((field) => /^[0-9a-f]{64}$/i.test(manifest[field]));
  const payloadValid = Array.isArray(envelope?.payload_bytes)
    && envelope.payload_bytes.length > 0
    && envelope.payload_bytes.every((byte) => Number.isInteger(byte) && byte >= 0 && byte <= 255);
  const payloadHash = payloadValid
    ? createHash('sha256').update(Buffer.from(envelope.payload_bytes)).digest('hex')
    : '';
  if (!envelope || typeof envelope.signer_key_id !== 'string' || !envelope.signer_key_id.trim()
    || typeof envelope.signature_hex !== 'string' || !/^[0-9a-f]{128}$/i.test(envelope.signature_hex)
    || !hasManifestFields || !hashesValid || !payloadValid || payloadHash !== manifest.artifact_sha256.toLowerCase()) {
    fail('release-signature.json is incomplete');
  }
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
export async function verifyReleaseLayout(input, options = {}) {
  const layout = await findLayout(input);
  if (layout.kind === 'macos') await verifyMac(layout); else await verifyWindows(layout);
  await verifyMetadata(layout);
  await verifyChecksums(layout);
  await verifySignature(layout, Boolean(options.requireSignature));
  return layout;
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const input = process.argv.slice(2).find((arg) => !arg.startsWith('-'));
  const requireSignature = process.argv.includes('--require-signature');
  if (!input) {
    console.error('Usage: verify-release-layout.mjs RELEASE_DIR');
    process.exitCode = 2;
  } else {
    try {
      const layout = await verifyReleaseLayout(input, { requireSignature });
      console.log(`Verified ${layout.kind} release layout at ${layout.root}`);
    } catch (error) {
      console.error(`Release layout verification failed: ${error.message}`);
      process.exitCode = 1;
    }
  }
}
