#!/usr/bin/env node
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
const ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const CONFIG = join(ROOT, 'tools/lint/doc-budgets.json');
function slash(path) { return path.split(sep).join('/'); }
export function countWords(content) {
  const latin = content.replace(/[\u4e00-\u9fff\u3400-\u4dbf]/g, ' ').match(/[A-Za-z0-9]+(?:['’_-][A-Za-z0-9]+)*/g) ?? [];
  const cjk = content.match(/[\u4e00-\u9fff\u3400-\u4dbf]/g) ?? [];
  return latin.length + cjk.length;
}
function files(root) {
  const found = [];
  const walk = (dir) => { for (const entry of readdirSync(dir, { withFileTypes: true })) { const path = join(dir, entry.name); if (entry.isDirectory() && !['.git', 'target', 'node_modules'].includes(entry.name)) walk(path); else if (entry.isFile() && entry.name === 'AGENTS.md') found.push(path); } };
  walk(root); return found;
}
export function checkDocBudgets({ root = ROOT } = {}) {
  const config = existsSync(join(root, 'tools/lint/doc-budgets.json')) ? JSON.parse(readFileSync(join(root, 'tools/lint/doc-budgets.json'), 'utf8')) : { rootWords: 1600, childWords: 800 };
  const violations = files(root).map((file) => {
    const path = slash(relative(root, file));
    const count = countWords(readFileSync(file, 'utf8'));
    const limit = path === 'AGENTS.md' ? config.rootWords : config.childWords;
    return { path, count, limit };
  }).filter((item) => item.count > item.limit);
  if (violations.length) throw new Error(violations.map((item) => `${item.path}: ${item.count} words exceeds ${item.limit}`).join('\n'));
  return { files: files(root).length, violations: [] };
}
function main() { try { checkDocBudgets(); console.log('doc-budgets: passed'); } catch (error) { console.error(`doc-budgets: failed\n${error.message}`); process.exitCode = 1; } }
if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) main();
