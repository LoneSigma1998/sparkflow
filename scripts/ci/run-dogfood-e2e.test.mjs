import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  copyStarterPlugins,
  formatMarkdownSummary,
  parseAndVerifyBenchmarkReport,
  parseArgs,
  resolveBinary,
  validateInstalledPluginsDir,
  validateWasmMagic,
} from './run-dogfood-e2e.mjs';

const SCRIPT_PATH = fileURLToPath(new URL('./run-dogfood-e2e.mjs', import.meta.url));
const REPO_ROOT = path.resolve(path.dirname(SCRIPT_PATH), '../..');

function sampleBenchmarkReport(overrides = {}) {
  return {
    schema_version: 1,
    suite: 'all',
    runner: 'sparkflow-benchmark-runner',
    release_profile: true,
    enforce: true,
    metrics: [
      {
        name: '5k_hot_index_cold_query',
        percentile: { p50_ms: 0.41, p95_ms: 0.92, p99_ms: 1.12, samples: 13 },
        budget_ms: 5.0,
        passed: true,
        detail: '13 queries',
      },
      {
        name: '50k_mixed_cjk_emoji_cold_query',
        percentile: { p50_ms: 3.1, p95_ms: 6.45, p99_ms: 7.2, samples: 13 },
        budget_ms: 15.0,
        passed: true,
        detail: '13 queries',
      },
      {
        name: 'selection_move_and_ui_snapshot_rebuild',
        percentile: { p50_ms: 0.05, p95_ms: 0.14, p99_ms: 0.21, samples: 1000 },
        budget_ms: 8.0,
        passed: true,
        detail: '1000/1000 snapshots validated',
      },
      {
        name: 'keyboard_three_state_and_permission_transition',
        percentile: { p50_ms: 0.02, p95_ms: 0.04, p99_ms: 0.08, samples: 2000 },
        budget_ms: 20.0,
        passed: true,
        detail: '10000 transitions',
      },
      {
        name: 'plugin_fanout_100_summary',
        percentile: { p50_ms: 120.5, p95_ms: 124.2, p99_ms: 125.0, samples: 4 },
        budget_ms: null,
        passed: true,
        detail: '100 plugins x 4 batches',
      },
    ],
    memory: { rss_bytes: 28 * 1024 * 1024, source: 'ps:rss' },
    fuzzy_queries_exercised: { total: 10, cjk: 6, ascii: 4 },
    plugin_fanout: {
      plugins: 100,
      batches: 4,
      timeout_ms: 120,
      accepted: 392,
      timed_out: 4,
      failed: 4,
      stale_dropped: 4,
    },
    passed: true,
    ...overrides,
  };
}

function writeExecutableScript(binDir, name, nodeBody) {
  const isWin = process.platform === 'win32';
  if (isWin) {
    const jsPath = path.join(binDir, `${name}.mock.mjs`);
    fs.writeFileSync(jsPath, nodeBody, 'utf8');
    const cmdPath = path.join(binDir, `${name}.cmd`);
    fs.writeFileSync(cmdPath, `@echo off\r\n"${process.execPath}" "${jsPath}" %*\r\n`, 'utf8');
    return cmdPath;
  }
  const fullPath = path.join(binDir, name);
  fs.writeFileSync(fullPath, `#!${process.execPath}\n${nodeBody}`, { mode: 0o755 });
  return fullPath;
}

test('parseArgs parses options, defaults, and rejects invalid or home work-dir', () => {
  const parsed = parseArgs(
    [
      '--bin-dir',
      './custom-bin',
      '--work-dir=./tmp-work',
      '--summary-file',
      './summary.md',
    ],
    { HOME: '/Users/tester' },
  );
  assert.equal(parsed.help, false);
  assert.equal(parsed.binDir, path.resolve('./custom-bin'));
  assert.equal(parsed.workDir, path.resolve('./tmp-work'));
  assert.equal(parsed.summaryFile, path.resolve('./summary.md'));

  const help = parseArgs(['--help'], {});
  assert.equal(help.help, true);

  assert.throws(() => parseArgs(['--unknown-flag'], {}), /unknown argument/);
  assert.throws(() => parseArgs(['--bin-dir'], {}), /requires a non-empty value/);
  assert.throws(
    () => parseArgs(['--work-dir', '/Users/tester'], { HOME: '/Users/tester' }),
    /must not point directly to user home directory/,
  );
});

test('parseAndVerifyBenchmarkReport extracts highlights and fails closed on failure', () => {
  const ok = parseAndVerifyBenchmarkReport(JSON.stringify(sampleBenchmarkReport()));
  assert.equal(ok.passed, true);
  assert.equal(ok.highlights.hot5kP95Ms, 0.92);
  assert.equal(ok.highlights.full50kP95Ms, 6.45);
  assert.equal(ok.highlights.selectionP95Ms, 0.14);
  assert.equal(ok.fanout.plugins, 100);

  assert.throws(
    () => parseAndVerifyBenchmarkReport(JSON.stringify(sampleBenchmarkReport({ passed: false }))),
    /benchmark gate failed/,
  );
  assert.throws(
    () => parseAndVerifyBenchmarkReport('not-json'),
    /did not emit valid JSON/,
  );
  const failedMetricReport = sampleBenchmarkReport();
  failedMetricReport.metrics[0].passed = false;
  assert.throws(
    () => parseAndVerifyBenchmarkReport(JSON.stringify(failedMetricReport)),
    /5k_hot_index_cold_query.*failed/,
  );
});

test('formatMarkdownSummary includes key benchmark metrics, CLI, plugins, and signing facts', () => {
  const benchmark = parseAndVerifyBenchmarkReport(JSON.stringify(sampleBenchmarkReport()));
  const markdown = formatMarkdownSummary({
    platform: 'darwin',
    arch: 'arm64',
    nodeVersion: 'v20.11.0',
    workDir: '/tmp/sparkflow-dogfood',
    benchmark,
    cli: [
      { binary: 'sparkflow-bar', version: 'sparkflow-bar 0.1.0', helpLines: 14 },
      { binary: 'sparkflow-helper', version: 'sparkflow-helper 0.1.0', helpLines: 16 },
    ],
    plugins: {
      method: 'install-starter-plugins.sh --verify',
      pluginsDir: '/tmp/sparkflow-dogfood/plugins',
      plugins: [
        { dirName: 'git-quick-status', id: 'starter.git-status', kind: 'script-filter', fileCount: 2, wasmFilesChecked: 0 },
        { dirName: 'timestamp-converter', id: 'starter.timestamp', kind: 'script-filter', fileCount: 2, wasmFilesChecked: 0 },
        { dirName: 'uuid-generator', id: 'starter.uuid-generator', kind: 'declarative-workflow', fileCount: 4, wasmFilesChecked: 0 },
      ],
      wasmFilesChecked: 1,
    },
    signing: {
      keyId: 'dogfood-publisher-key-1',
      privateKeyMode: '0600',
      verifiedVersions: ['1.0.0', '1.1.0'],
      escalated: true,
      addedCapabilities: ['network.http'],
      indexPackages: 2,
    },
  });

  assert.match(markdown, /5k hot index cold query p95.*0\.920 ms/);
  assert.match(markdown, /50k mixed CJK\/emoji cold query p95.*6\.450 ms/);
  assert.match(markdown, /Selection move \+ UI snapshot p95.*0\.140 ms/);
  assert.match(markdown, /100 plugins x 4 batches/);
  assert.match(markdown, /sparkflow-bar 0\.1\.0/);
  assert.match(markdown, /sparkflow-helper 0\.1\.0/);
  assert.match(markdown, /starter\.uuid-generator/);
  assert.match(markdown, /Private key permissions.*`0600`/);
  assert.match(markdown, /escalated=true/);
  assert.match(markdown, /2 signed packages/);
});

test('copyStarterPlugins and validateInstalledPluginsDir verify starter plugins and WASM magic', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-dogfood-plugins-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const pluginsDir = path.join(tmp, 'plugins');
  const copied = copyStarterPlugins(path.join(REPO_ROOT, 'examples', 'plugins'), pluginsDir);
  assert.deepEqual(copied, [
    'git-quick-status',
    'smart-dev-tools',
    'timestamp-converter',
    'uuid-generator',
    'wasm-unit-converter',
  ]);

  // Valid WASM binary header (\0asm + version 1) passes on real bundled plugin.wasm and added fixture
  const validWasm = path.join(pluginsDir, 'uuid-generator', 'demo.wasm');
  fs.writeFileSync(validWasm, Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
  validateWasmMagic(validWasm);

  const validated = validateInstalledPluginsDir(pluginsDir);
  assert.equal(validated.length, 5);
  assert.equal(validated.find((p) => p.dirName === 'wasm-unit-converter')?.wasmFilesChecked, 1);
  assert.equal(validated.find((p) => p.dirName === 'uuid-generator')?.wasmFilesChecked, 1);

  // Corrupted WASM magic fails closed
  fs.writeFileSync(validWasm, Buffer.from('not-wasm-bytes'));
  assert.throws(() => validateInstalledPluginsDir(pluginsDir), /invalid WebAssembly magic header/);
});

test('resolveBinary resolves Windows .exe and fails closed when binary is missing', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-dogfood-bin-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  assert.throws(
    () => resolveBinary(dir, 'sparkflow-benchmark-runner'),
    /missing required binary 'sparkflow-benchmark-runner'/,
  );
  const exePath = path.join(dir, 'sparkflow-bar.exe');
  fs.writeFileSync(exePath, 'stub');
  assert.equal(resolveBinary(dir, 'sparkflow-bar', 'win32'), exePath);
});

test('CLI prints help with exit code 0 and rejects unknown flags with exit code 2', () => {
  const help = spawnSync(process.execPath, [SCRIPT_PATH, '--help'], { encoding: 'utf8' });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage: node scripts\/ci\/run-dogfood-e2e\.mjs/);

  const bad = spawnSync(process.execPath, [SCRIPT_PATH, '--bogus'], { encoding: 'utf8' });
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /unknown argument: --bogus/);
});

test('CLI fails closed with exit code 1 when binaries are missing', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-dogfood-missing-bin-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const binDir = path.join(tmp, 'bin');
  const workDir = path.join(tmp, 'work');
  fs.mkdirSync(binDir, { recursive: true });

  const res = spawnSync(
    process.execPath,
    [SCRIPT_PATH, '--bin-dir', binDir, '--work-dir', workDir],
    { encoding: 'utf8' },
  );
  assert.equal(res.status, 1);
  assert.match(res.stderr, /missing required binary 'sparkflow-benchmark-runner'/);
});

test('CLI fails closed with exit code 1 when benchmark JSON reports passed=false', (t) => {
  if (process.platform === 'win32') return;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-dogfood-fail-bench-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const binDir = path.join(tmp, 'bin');
  const workDir = path.join(tmp, 'work');
  fs.mkdirSync(binDir, { recursive: true });

  writeExecutableScript(
    binDir,
    'sparkflow-benchmark-runner',
    `console.log(${JSON.stringify(JSON.stringify(sampleBenchmarkReport({ passed: false })))});`,
  );

  const res = spawnSync(
    process.execPath,
    [SCRIPT_PATH, '--bin-dir', binDir, '--work-dir', workDir],
    { encoding: 'utf8' },
  );
  assert.equal(res.status, 1);
  assert.match(res.stderr, /benchmark gate failed/);
});

test('CLI executes full isolated dogfood pipeline with mock release binaries without touching HOME', (t) => {
  if (process.platform === 'win32') return;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-dogfood-full-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const binDir = path.join(tmp, 'bin');
  const workDir = path.join(tmp, 'work');
  const fakeHome = path.join(tmp, 'fake-home');
  const summaryFile = path.join(tmp, 'github-step-summary.md');
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(fakeHome, { recursive: true });

  writeExecutableScript(
    binDir,
    'sparkflow-benchmark-runner',
    `console.log(${JSON.stringify(JSON.stringify(sampleBenchmarkReport()))});`,
  );
  writeExecutableScript(
    binDir,
    'sparkflow-bar',
    `
const arg = process.argv[2];
if (arg === '--help') {
  console.log('Usage: sparkflow-bar [OPTIONS]\\n  --help\\n  --version');
} else if (arg === '--version') {
  console.log('sparkflow-bar 0.1.0');
} else {
  process.exit(2);
}
`,
  );
  writeExecutableScript(
    binDir,
    'sparkflow-helper',
    `
const arg = process.argv[2];
if (arg === '--help') {
  console.log('sparkflow-helper\\nUSAGE:\\n  sparkflow-helper [OPTIONS]\\n  --help\\n  --version');
} else if (arg === '--version') {
  console.log('sparkflow-helper 0.1.0');
} else {
  process.exit(2);
}
`,
  );
  writeExecutableScript(
    binDir,
    'sparkflow-package-signer',
    `
const fs = require('node:fs');
const path = require('node:path');
const args = process.argv.slice(2);
const cmd = args[0];
const opt = (flag) => {
  const idx = args.indexOf(flag);
  return idx >= 0 ? args[idx + 1] : null;
};
if (cmd === 'keygen') {
  fs.writeFileSync(opt('--private-key'), 'a'.repeat(64), { mode: 0o600 });
  fs.writeFileSync(opt('--public-key'), 'b'.repeat(64), { mode: 0o644 });
} else if (cmd === 'sign') {
  const dir = opt('--package-dir');
  const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
  manifest.canonical_workflow_hash = '1'.repeat(64);
  manifest.dependency_lock_hash = '2'.repeat(64);
  manifest.artifact_sha256 = '3'.repeat(64);
  fs.writeFileSync(opt('--output'), JSON.stringify({
    manifest,
    payload_bytes: [1, 2, 3],
    signer_key_id: opt('--signer-key-id'),
    signature_hex: 'c'.repeat(128),
  }, null, 2));
} else if (cmd === 'verify') {
  const envData = JSON.parse(fs.readFileSync(opt('--envelope'), 'utf8'));
  if (!envData.signature_hex) process.exit(2);
} else if (cmd === 'diff') {
  const oldEnv = JSON.parse(fs.readFileSync(opt('--old'), 'utf8'));
  const newEnv = JSON.parse(fs.readFileSync(opt('--new'), 'utf8'));
  const oldNames = new Set(oldEnv.manifest.capabilities.map((c) => c.name));
  const added = newEnv.manifest.capabilities.map((c) => c.name).filter((n) => !oldNames.has(n));
  console.log(JSON.stringify({
    escalated: added.length > 0,
    added_capabilities: added,
    added_resources: [],
    elevated_effects: [],
    from_workflow_hash: oldEnv.manifest.canonical_workflow_hash,
    to_workflow_hash: newEnv.manifest.canonical_workflow_hash,
    from_dependency_lock_hash: oldEnv.manifest.dependency_lock_hash,
    to_dependency_lock_hash: newEnv.manifest.dependency_lock_hash,
  }));
} else if (cmd === 'build-index') {
  const envs = args.slice(1).filter((a, i, arr) => !a.startsWith('--') && !arr[i - 1]?.startsWith('--'));
  const packages = envs.map((p) => JSON.parse(fs.readFileSync(p, 'utf8')));
  fs.writeFileSync(opt('--output'), JSON.stringify({
    packages,
    signer_key_id: opt('--signer-key-id'),
    signature_hex: 'd'.repeat(128),
  }));
} else {
  process.exit(2);
}
`,
  );

  const res = spawnSync(
    process.execPath,
    [SCRIPT_PATH, '--bin-dir', binDir, '--work-dir', workDir, '--repo-root', REPO_ROOT],
    {
      encoding: 'utf8',
      env: {
        ...process.env,
        HOME: fakeHome,
        GITHUB_STEP_SUMMARY: summaryFile,
      },
    },
  );
  assert.equal(res.status, 0, `expected status 0, stderr=${res.stderr}\nstdout=${res.stdout}`);
  assert.match(res.stdout, /Sparkflow Release Dogfood E2E Summary/);
  assert.match(res.stdout, /escalated=true/);
  assert.equal(fs.readdirSync(fakeHome).length, 0, 'HOME directory must remain untouched');
  assert.equal(fs.existsSync(path.join(workDir, 'plugins', 'uuid-generator', 'manifest.json')), true);
  assert.equal(fs.existsSync(path.join(workDir, 'dogfood-summary.md')), true);
  const ghSummary = fs.readFileSync(summaryFile, 'utf8');
  assert.match(ghSummary, /5k hot index cold query p95/);
  assert.match(ghSummary, /Static index built.*2 signed packages/);
});
