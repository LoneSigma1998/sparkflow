#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { extname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
const ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const CONFIG = 'tools/lint/protocol-fingerprints.json';
function slash(path) { return path.split(sep).join('/'); }
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  return JSON.stringify(value);
}
export function normalizeProtocol(content, extension = '') {
  if (extension === '.json') { try { return canonical(JSON.parse(content)); } catch { /* fall through to text */ } }
  return content.replace(/\r\n?/g, '\n').split('\n').map((line) => line.trim().replace(/[ \t]+/g, ' ')).filter(Boolean).join('\n');
}
export function fingerprint(content, extension = '') { return createHash('sha256').update(normalizeProtocol(content, extension)).digest('hex'); }
export function protocolFiles(root) {
  const base = join(root, 'protocols');
  if (!existsSync(base)) return [];
  const output = [];
  const walk = (dir, relativeDir = '') => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const file = join(dir, entry.name);
      const child = relativeDir ? `${relativeDir}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        const inProtocolTree = /^(?:[^/]+)\/(?:current|historical)(?:\/|$)/.test(relativeDir);
        if (inProtocolTree || !relativeDir || relativeDir.split('/').length < 2) walk(file, child);
      } else if (entry.isFile() && /^(?:[^/]+)\/(?:current|historical)\/.+/.test(child)) {
        output.push(file);
      }
    }
  };
  walk(base);
  return output;
}
export function collectFingerprints({ root = ROOT } = {}) {
  const files = {}; for (const file of protocolFiles(root)) { const path = slash(relative(root, file)); files[path] = fingerprint(readFileSync(file, 'utf8'), extname(file)); } return files;
}
export function checkProtocols({ root = ROOT, update = false } = {}) {
  const configPath = join(root, CONFIG); const prior = existsSync(configPath) ? JSON.parse(readFileSync(configPath, 'utf8')) : { version: 1, files: {} }; const current = collectFingerprints({ root });
  if (Object.keys(current).length === 0) throw new Error('protocol-check: no files found under protocols/*/{current,historical}');
  if (update) { writeFileSync(configPath, `${JSON.stringify({ version: 1, files: current }, null, 2)}\n`); return { updated: true, files: current }; }
  const errors = [];
  for (const [path, hash] of Object.entries(current)) {
    if (!prior.files?.[path]) errors.push(`${path}: protocol file is not registered`);
    else if (prior.files[path] !== hash) errors.push(`${path}: structure fingerprint changed without registration`);
  }
  for (const path of Object.keys(prior.files ?? {})) if (!(path in current)) errors.push(`${path}: registered protocol file is missing`);
  if (errors.length) throw new Error(errors.join('\n'));
  return { updated: false, files: current };
}
function main() { try { checkProtocols({ update: process.argv.includes('--update') }); console.log(`protocol-check: passed${process.argv.includes('--update') ? ' (fingerprints updated)' : ''}`); } catch (error) { console.error(`protocol-check: failed\n${error.message}`); process.exitCode = 1; } }
if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) main();
