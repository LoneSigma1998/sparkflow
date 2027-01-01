#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const STATES = ['proposed', 'implemented', 'rejected', 'archived'];
const SECTIONS = Object.freeze({
  proposed: ['Problem', 'Proposal', 'Alternatives considered', 'Acceptance criteria', 'Risks'],
  implemented: ['Problem', 'Decision', 'Alternatives considered', 'Consequences'],
  rejected: ['Problem', 'Decision', 'Alternatives considered', 'Consequences'],
  archived: ['Problem', 'Decision', 'Alternatives considered', 'Consequences'],
});
const IMPLEMENTED_FORBIDDEN = ['Proposal', 'Plan', 'Acceptance criteria'];

function slash(path) { return path.split(sep).join('/'); }
function digest(content) { return createHash('sha256').update(content).digest('hex'); }
function hasSection(content, title) {
  const escaped = title.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`^## ${escaped}\\s*$`, 'm').test(content);
}
function noteFiles(root, state) {
  const dir = join(root, 'docs/decisions', state);
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith('.md'))
    .map((entry) => join(dir, entry.name));
}

export function checkDecisionNotes({ root = ROOT, update = false } = {}) {
  const configPath = join(root, 'tools/lint/decision-notes.json');
  const config = existsSync(configPath) ? JSON.parse(readFileSync(configPath, 'utf8')) : { archivedFingerprints: {} };
  const prior = { ...(config.archivedFingerprints ?? {}) };
  const errors = [];
  const archived = {};

  for (const state of STATES) for (const file of noteFiles(root, state)) {
    const path = slash(relative(root, file));
    const content = readFileSync(file, 'utf8');
    if (!/^\d{4}-\d{2}-\d{2}-.+\.md$/.test(file.split(sep).pop())) errors.push(`${path}: filename must be YYYY-MM-DD-*.md`);
    for (const section of SECTIONS[state]) if (!hasSection(content, section)) errors.push(`${path}: missing ## ${section}`);
    if (state === 'implemented') for (const section of IMPLEMENTED_FORBIDDEN) if (hasSection(content, section)) errors.push(`${path}: implemented notes cannot retain ## ${section}`);
    if (state === 'archived') {
      const hash = digest(content);
      archived[path] = hash;
      if (!prior[path] && !update) errors.push(`${path}: archived note has no registered fingerprint`);
      if (prior[path] && prior[path] !== hash) errors.push(`${path}: archived decision note changed after archival`);
    }
  }

  for (const path of Object.keys(prior)) if (!archived[path]) errors.push(`${path}: archived decision note was deleted`);
  if (update) writeFileSync(configPath, `${JSON.stringify({ ...config, archivedFingerprints: { ...prior, ...archived } }, null, 2)}\n`);
  if (errors.length) throw new Error(errors.join('\n'));
  return { violations: [] };
}

function main() {
  try {
    checkDecisionNotes({ update: process.argv.includes('--update') });
    console.log(`decision-notes: passed${process.argv.includes('--update') ? ' (fingerprints updated)' : ''}`);
  } catch (error) {
    console.error(`decision-notes: failed\n${error.message}`);
    process.exitCode = 1;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) main();
