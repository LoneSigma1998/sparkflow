#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
const ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const STATES = ['proposed', 'implemented', 'rejected', 'archived'];
const REQUIRED = ['## Problem', '## Alternatives considered', '## Consequences'];
function slash(path) { return path.split(sep).join('/'); }
function digest(content) { return createHash('sha256').update(content).digest('hex'); }
function noteFiles(root, state) {
  const dir = join(root, 'docs/decisions', state);
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true }).filter((entry) => entry.isFile() && entry.name.endsWith('.md')).map((entry) => join(dir, entry.name));
}
export function checkDecisionNotes({ root = ROOT, update = false } = {}) {
  const configPath = join(root, 'tools/lint/decision-notes.json');
  const config = existsSync(configPath) ? JSON.parse(readFileSync(configPath, 'utf8')) : { archivedFingerprints: {} };
  const errors = []; const archived = { ...(config.archivedFingerprints ?? {}) };
  for (const state of STATES) for (const file of noteFiles(root, state)) {
    const path = slash(relative(root, file)); const content = readFileSync(file, 'utf8');
    if (!/^\d{4}-\d{2}-\d{2}-.+\.md$/.test(file.split(sep).pop())) errors.push(`${path}: filename must be YYYY-MM-DD-*.md`);
    for (const heading of REQUIRED) if (!content.includes(heading)) errors.push(`${path}: missing ${heading}`);
    if (!content.includes('## Decision') && !(state === 'proposed' && content.includes('## Proposal'))) errors.push(`${path}: missing ## Decision${state === 'proposed' ? ' or ## Proposal' : ''}`);
    if (state === 'implemented' && /^## Proposal\s*$/m.test(content)) errors.push(`${path}: implemented notes cannot retain ## Proposal`);
    if (state === 'archived') {
      const hash = digest(content); const prior = archived[path];
      if (prior && prior !== hash) errors.push(`${path}: archived decision note changed after archival`);
      if (!prior && update) archived[path] = hash;
    }
  }
  if (update) writeFileSync(configPath, `${JSON.stringify({ ...config, archivedFingerprints: archived }, null, 2)}\n`);
  if (errors.length) throw new Error(errors.join('\n'));
  return { violations: [] };
}
function main() { try { checkDecisionNotes({ update: process.argv.includes('--update') }); console.log('decision-notes: passed'); } catch (error) { console.error(`decision-notes: failed\n${error.message}`); process.exitCode = 1; } }
if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) main();
