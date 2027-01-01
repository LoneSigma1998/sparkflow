import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { countLines, checkFileSizes, updateFileSizeBaseline } from './file-size.mjs';
import { countWords, checkDocBudgets } from './doc-budgets.mjs';
import { checkDecisionNotes } from './decision-notes-check.mjs';
import { checkProtocols, fingerprint } from './protocol-check.mjs';

const temporary = [];
function fixture() { const root = mkdtempSync(join(tmpdir(), 'sparkflow-lint-')); temporary.push(root); return root; }
afterEach(() => { while (temporary.length) rmSync(temporary.pop(), { recursive: true, force: true }); });

test('counts source lines and rejects a new over-limit file', () => {
  const root = fixture(); mkdirSync(join(root, 'tools/lint'), { recursive: true });
  writeFileSync(join(root, 'tools/lint/file-size.json'), JSON.stringify({ maxLines: 1500, skip: [], exemptions: {} }));
  writeFileSync(join(root, 'large.rs'), `${'x\n'.repeat(1500)}x`);
  assert.equal(countLines('a\nb'), 2);
  assert.throws(() => checkFileSizes({ root }), /large\.rs/);
});

test('--update only lowers an existing file-size exemption', () => {
  const root = fixture(); mkdirSync(join(root, 'tools/lint'), { recursive: true });
  writeFileSync(join(root, 'tools/lint/file-size.json'), JSON.stringify({ maxLines: 1500, skip: [], exemptions: { 'legacy.rs': 1200 } }));
  writeFileSync(join(root, 'legacy.rs'), 'one\ntwo\nthree');
  const result = updateFileSizeBaseline({ root });
  assert.equal(result.changed, true);
  assert.equal(JSON.parse(readFileSync(join(root, 'tools/lint/file-size.json'))).exemptions['legacy.rs'], 3);
});

test('uses stable mixed CJK and Latin word counting and enforces child budgets', () => {
  assert.equal(countWords('hot path 热 路径'), 5);
  const root = fixture(); mkdirSync(join(root, 'nested'), { recursive: true });
  writeFileSync(join(root, 'AGENTS.md'), 'ok'); writeFileSync(join(root, 'nested/AGENTS.md'), `${'word '.repeat(801)}`);
  mkdirSync(join(root, 'tools/lint'), { recursive: true }); writeFileSync(join(root, 'tools/lint/doc-budgets.json'), JSON.stringify({ rootWords: 1600, childWords: 800 }));
  assert.throws(() => checkDocBudgets({ root }), /nested\/AGENTS\.md/);
});

test('validates decision note names, sections, proposal lifecycle and archived fingerprints', () => {
  const root = fixture();
  for (const state of ['proposed', 'implemented', 'rejected', 'archived']) mkdirSync(join(root, 'docs/decisions', state), { recursive: true });
  const valid = '## Problem\nP\n## Decision\nD\n## Alternatives considered\nA\n## Consequences\nC\n';
  writeFileSync(join(root, 'docs/decisions/proposed/2027-01-01-note.md'), valid.replace('## Decision', '## Proposal'));
  writeFileSync(join(root, 'docs/decisions/implemented/2027-01-01-note.md'), valid);
  writeFileSync(join(root, 'docs/decisions/rejected/2027-01-01-note.md'), valid);
  writeFileSync(join(root, 'docs/decisions/archived/2027-01-01-note.md'), valid);
  mkdirSync(join(root, 'tools/lint'), { recursive: true }); writeFileSync(join(root, 'tools/lint/decision-notes.json'), JSON.stringify({ archivedFingerprints: {} }));
  assert.equal(checkDecisionNotes({ root, update: true }).violations.length, 0);
  writeFileSync(join(root, 'docs/decisions/archived/2027-01-01-note.md'), `${valid}changed`);
  assert.throws(() => checkDecisionNotes({ root }), /changed after archival/);
  writeFileSync(join(root, 'docs/decisions/implemented/bad.md'), valid);
  assert.throws(() => checkDecisionNotes({ root }), /filename/);
});

test('protocol fingerprints are whitespace-stable and detect unregistered changes', () => {
  const root = fixture(); mkdirSync(join(root, 'protocols/current'), { recursive: true }); mkdirSync(join(root, 'tools/lint'), { recursive: true });
  writeFileSync(join(root, 'protocols/current/schema.json'), '{ "b": 2, "a": 1 }');
  writeFileSync(join(root, 'tools/lint/protocol-fingerprints.json'), JSON.stringify({ version: 1, files: { 'protocols/current/schema.json': fingerprint('{"a":1,"b":2}', '.json') } }));
  assert.equal(checkProtocols({ root }).files['protocols/current/schema.json'].length, 64);
  writeFileSync(join(root, 'protocols/current/schema.json'), '{ "b": 3, "a": 1 }');
  assert.throws(() => checkProtocols({ root }), /fingerprint changed/);
  assert.equal(checkProtocols({ root, update: true }).updated, true);
});
