#!/usr/bin/env node
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const EXTENSIONS = new Set(['.rs', '.ts', '.tsx', '.mjs']);
const CONFIG_PATH = join(ROOT, 'tools/lint/file-size.json');

function slash(path) { return path.split(sep).join('/'); }
function loadConfig(root) {
  const path = join(root, 'tools/lint/file-size.json');
  if (!existsSync(path)) return { maxLines: 1500, skip: ['target', 'node_modules', 'spikes', '.git'], exemptions: {} };
  const parsed = JSON.parse(readFileSync(path, 'utf8'));
  return { maxLines: 1500, skip: [], exemptions: {}, ...parsed };
}
function shouldSkip(path, config) {
  return config.skip.some((segment) => {
    const prefix = String(segment).replace(/^\/+|\/+$/g, '');
    return prefix && (path === prefix || path.startsWith(`${prefix}/`));
  });
}
function walk(root, directory, config, output = []) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const full = join(directory, entry.name);
    const relPath = slash(relative(root, full));
    if (shouldSkip(relPath, config)) continue;
    if (entry.isDirectory()) walk(root, full, config, output);
    else if (EXTENSIONS.has(entry.name.slice(entry.name.lastIndexOf('.')))) output.push(full);
  }
  return output;
}
export function countLines(content) { return content.length === 0 ? 0 : content.split(/\r\n|\n|\r/).length; }
export function scanFileSizes({ root = ROOT, config = loadConfig(root) } = {}) {
  const results = [];
  for (const file of walk(root, root, config)) {
    const path = slash(relative(root, file));
    const lines = countLines(readFileSync(file, 'utf8'));
    const exemption = config.exemptions?.[path];
    const limit = Number.isFinite(exemption) ? exemption : config.maxLines;
    if (lines > limit) results.push({ path, lines, limit, exempted: Number.isFinite(exemption) });
  }
  return results;
}
export function updateFileSizeBaseline({ root = ROOT, config = loadConfig(root) } = {}) {
  let changed = false;
  const exemptions = { ...(config.exemptions ?? {}) };
  for (const file of walk(root, root, config)) {
    const path = slash(relative(root, file));
    const lines = countLines(readFileSync(file, 'utf8'));
    if (Number.isFinite(exemptions[path]) && lines < exemptions[path]) { exemptions[path] = lines; changed = true; }
  }
  if (changed) writeFileSync(join(root, 'tools/lint/file-size.json'), `${JSON.stringify({ ...config, exemptions }, null, 2)}\n`);
  return { changed, violations: scanFileSizes({ root, config: { ...config, exemptions } }) };
}
export function checkFileSizes({ root = ROOT, update = false } = {}) {
  const config = loadConfig(root);
  const result = update ? updateFileSizeBaseline({ root, config }) : { violations: scanFileSizes({ root, config }) };
  if (result.violations.length) throw new Error(result.violations.map((item) => `${item.path}: ${item.lines} lines exceeds ${item.limit}`).join('\n'));
  return result;
}
function main() {
  try { const update = process.argv.includes('--update'); checkFileSizes({ update }); console.log(`file-size: passed${update ? ' (baseline ratchet checked)' : ''}`); }
  catch (error) { console.error(`file-size: failed\n${error.message}`); process.exitCode = 1; }
}
if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) main();
