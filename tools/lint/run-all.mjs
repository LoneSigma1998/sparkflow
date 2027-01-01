#!/usr/bin/env node
import { checkWorkspaceBounds } from '../check-workspace-bounds/index.mjs';
import { checkFileSizes } from './file-size.mjs';
import { checkDocBudgets } from './doc-budgets.mjs';
import { checkDecisionNotes } from './decision-notes-check.mjs';
import { checkProtocols } from './protocol-check.mjs';
const checks = [
  ['workspace-bounds', () => checkWorkspaceBounds()],
  ['file-size', () => checkFileSizes()],
  ['doc-budgets', () => checkDocBudgets()],
  ['decision-notes', () => checkDecisionNotes()],
  ['protocol-check', () => checkProtocols()],
];
let failed = false;
for (const [name, check] of checks) {
  try { const result = check(); console.log(`${name}: passed${result?.skipped ? ' (skipped)' : ''}`); }
  catch (error) { failed = true; console.error(`${name}: failed\n${error.message}`); }
}
if (failed) process.exitCode = 1;
