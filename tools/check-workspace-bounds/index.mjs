#!/usr/bin/env node
/** Dependency direction and hot-path purity gate for the Rust workspace. */
import { existsSync, readFileSync } from 'node:fs';
import { relative, resolve, sep } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const UI_PROTOCOL_FORBIDDEN = [
  'rusqlite', 'libsqlite3-sys', 'reqwest', 'ureq', 'hyper', 'tokio',
  'wasmtime', 'wasm-runtime', 'sparkflow-wasm-runtime',
  'script-runtime', 'sparkflow-script-runtime',
  'mcp-runtime', 'sparkflow-mcp-runtime',
  'objc2', 'windows',
];
const BAR_HOT_PATH_FORBIDDEN = [...UI_PROTOCOL_FORBIDDEN, 'sparkflow-studio'];
const CORE_KERNEL_SQLITE_FORBIDDEN = ['rusqlite', 'libsqlite3-sys'];
const CORE_HEAVY_RUNTIME_FORBIDDEN = [
  'wasmtime',
  'wasm-runtime', 'sparkflow-wasm-runtime',
  'script-runtime', 'sparkflow-script-runtime',
  'mcp-runtime', 'sparkflow-mcp-runtime',
];

function rel(root, path) {
  return relative(root, path).split(sep).join('/');
}

function packagePath(pkg, root) {
  return pkg?.manifest_path ? rel(root, pkg.manifest_path).replace(/\/Cargo\.toml$/, '') : '';
}

function dependencyNames(pkg) {
  return (pkg?.dependencies ?? []).map((dependency) => dependency.name).filter(Boolean);
}

function isExternalPlugin(name, path) {
  if (path && (path.startsWith('plugins/') || path.startsWith('external-plugins/'))) return true;
  return /(?:^|[-_])(plugin|extension)(?:$|[-_])/i.test(name) && name !== 'sparkflow-plugin-sdk';
}

function startsWithAny(name, prefixes) {
  return prefixes.some((prefix) => name === prefix || name.startsWith(`${prefix}-`));
}

function isUiOrPlatformDependency(dependency) {
  const name = dependency.name ?? '';
  return name === 'gpui' || startsWithAny(name, ['objc2', 'windows']);
}

function isForbiddenName(name, list) {
  return list.some((item) => name === item || name.startsWith(`${item}-`));
}

/** Return every violated bound. Kept pure so fixtures can exercise the gate without Cargo. */
export function validateMetadata(metadata, { root = ROOT } = {}) {
  const packages = metadata?.packages ?? [];
  const byName = new Map(packages.map((pkg) => [pkg.name, { pkg, path: packagePath(pkg, root) }]));
  const violations = [];
  const add = (rule, pkg, dependency, detail) => violations.push({ rule, package: pkg.name, dependency, detail });

  for (const entry of byName.values()) {
    const { pkg, path } = entry;
    const names = dependencyNames(pkg);
    const deps = names.map((name) => ({ name, ...(byName.get(name) ?? {}) }));
    if (path.startsWith('crates/core-')) {
      for (const dep of deps) {
        if (dep.path?.startsWith('apps/')) add('core-no-app-dependency', pkg, dep.name, 'core crates cannot depend on apps');
        if (dep.name === 'sparkflow-bar' || dep.name === 'sparkflow-studio') add('core-no-ui-shell', pkg, dep.name, 'core crates cannot depend on UI shells');
        if (dep.path?.startsWith('crates/platform-') || startsWithAny(dep.name, ['platform'])) add('core-no-platform-dependency', pkg, dep.name, 'core crates cannot depend on platform crates');
        if (isUiOrPlatformDependency(dep)) add('core-no-ui-platform-dependency', pkg, dep.name, 'core crates cannot depend on UI or platform libraries');
        if (isExternalPlugin(dep.name, dep.path)) add('core-no-external-plugin', pkg, dep.name, 'core crates cannot depend on concrete plugins');
        if (isForbiddenName(dep.name, CORE_HEAVY_RUNTIME_FORBIDDEN)) add('core-no-heavy-runtime', pkg, dep.name, 'core crates cannot depend on isolated runtime engines or wasmtime');
      }
    }
    if (path === 'crates/core-kernel' || pkg.name === 'sparkflow-core-kernel') {
      for (const dep of names) {
        if (isForbiddenName(dep, CORE_KERNEL_SQLITE_FORBIDDEN)) {
          add('core-kernel-no-sqlite', pkg, dep, 'core-kernel must use DatabaseSet instead of opening SQLite directly');
        }
      }
    }
    if (path === 'crates/ui-protocol' || pkg.name === 'ui-protocol' || pkg.name === 'sparkflow-ui-protocol') {
      for (const dep of names) if (isForbiddenName(dep, UI_PROTOCOL_FORBIDDEN)) add('ui-protocol-pure', pkg, dep, 'ui-protocol may not depend on IO or platform libraries');
    }
    if (path.startsWith('crates/platform-') || pkg.name.startsWith('platform-')) {
      for (const dep of deps) {
        if (dep.path === 'apps/sparkflow-studio' || dep.name === 'sparkflow-studio') add('platform-no-studio', pkg, dep.name, 'platform crates cannot depend on Studio');
      }
    }
    const isBar = path === 'apps/sparkflow-bar' || pkg.name === 'sparkflow-bar' || path.endsWith('/sparkflow-bar');
    if (isBar) {
      for (const dep of names) if (isForbiddenName(dep, BAR_HOT_PATH_FORBIDDEN)) add('bar-hot-path-pure', pkg, dep, 'bar must access heavy IO through core-*');
    }
    if (path.startsWith('plugins/')) {
      for (const dep of names) if (dep !== 'sparkflow-plugin-sdk') add('plugin-sdk-only', pkg, dep, 'plugins may depend only on sparkflow-plugin-sdk');
    }
  }
  return violations;
}

export function readCargoMetadata({ root = ROOT, cargo = 'cargo' } = {}) {
  const manifest = resolve(root, 'Cargo.toml');
  if (!existsSync(manifest)) return { skipped: true, reason: `No root Cargo.toml at ${manifest}` };
  const result = spawnSync(cargo, ['metadata', '--no-deps', '--format-version', '1', '--manifest-path', manifest], { cwd: root, encoding: 'utf8' });
  if (result.error) throw new Error(`Unable to run cargo metadata: ${result.error.message}`);
  if (result.status !== 0) throw new Error(`cargo metadata failed (${result.status}): ${(result.stderr || '').trim()}`);
  try { return { skipped: false, metadata: JSON.parse(result.stdout) }; } catch (error) { throw new Error(`cargo metadata returned invalid JSON: ${error.message}`); }
}

export function checkWorkspaceBounds(options = {}) {
  const result = readCargoMetadata(options);
  if (result.skipped) return result;
  const violations = validateMetadata(result.metadata, options);
  if (violations.length) {
    const details = violations.map((item) => `${item.rule}: ${item.package} -> ${item.dependency} (${item.detail})`).join('\n');
    throw new Error(`Workspace dependency bounds violated:\n${details}`);
  }
  return { skipped: false, violations: [] };
}

function main() {
  try {
    const result = checkWorkspaceBounds();
    if (result.skipped) console.log(`workspace-bounds: skipped (${result.reason})`);
    else console.log('workspace-bounds: passed');
  } catch (error) {
    console.error(`workspace-bounds: failed\n${error.message}`);
    process.exitCode = 1;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) main();
