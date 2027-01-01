#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_REPO_ROOT = path.resolve(SCRIPT_DIR, '../..');
const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d]); // \0asm
const REQUIRED_BENCHMARK_METRICS = [
  '5k_hot_index_cold_query',
  '50k_mixed_cjk_emoji_cold_query',
  'selection_move_and_ui_snapshot_rebuild',
  'plugin_fanout_100_summary',
];
const DEPENDENCY_LOCK_FILES = [
  'dependency.lock',
  'dependency-lock.json',
  'Cargo.lock',
  'package-lock.json',
];
const REQUIRED_MANIFEST_KEYS = [
  'id',
  'name',
  'version',
  'publisher_id',
  'canonical_workflow_hash',
  'dependency_lock_hash',
  'artifact_sha256',
  'capabilities',
  'entitlement_product',
  'min_core_version',
];
const REQUIRED_SCRIPT_PLUGIN_KEYS = [
  'id',
  'name',
  'keyword',
  'script',
  'interpreter',
  'timeout_ms',
];

export function usage() {
  return [
    'Usage: node scripts/ci/run-dogfood-e2e.mjs [OPTIONS]',
    '',
    'Run isolated Sparkflow Release dogfooding checks without touching $HOME.',
    '',
    'Options:',
    '  --bin-dir <dir>        Directory containing release binaries (default: <repo>/target/release)',
    '  --work-dir <dir>       Isolated temp work directory for plugins, signing, and reports',
    '  --repo-root <dir>      Repository root path (default: auto-detected)',
    '  --summary-file <path>  Optional Markdown summary path (default: $GITHUB_STEP_SUMMARY)',
    '  -h, --help             Show this help message',
  ].join('\n');
}

export function parseArgs(argv, env = process.env) {
  const options = {
    binDir: null,
    workDir: null,
    repoRoot: DEFAULT_REPO_ROOT,
    summaryFile: env.GITHUB_STEP_SUMMARY ? String(env.GITHUB_STEP_SUMMARY) : null,
    help: false,
  };

  const readValue = (flag, args, index) => {
    const eqIndex = args[index].indexOf('=');
    if (eqIndex !== -1) {
      const val = args[index].slice(eqIndex + 1);
      if (!val.trim()) throw new Error(`${flag} requires a non-empty value`);
      return { value: val, nextIndex: index };
    }
    const next = args[index + 1];
    if (!next || next.startsWith('-')) {
      throw new Error(`${flag} requires a non-empty value`);
    }
    return { value: next, nextIndex: index + 1 };
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      options.help = true;
    } else if (arg === '--bin-dir' || arg.startsWith('--bin-dir=')) {
      const parsed = readValue('--bin-dir', argv, i);
      options.binDir = parsed.value;
      i = parsed.nextIndex;
    } else if (arg === '--work-dir' || arg.startsWith('--work-dir=')) {
      const parsed = readValue('--work-dir', argv, i);
      options.workDir = parsed.value;
      i = parsed.nextIndex;
    } else if (arg === '--repo-root' || arg.startsWith('--repo-root=')) {
      const parsed = readValue('--repo-root', argv, i);
      options.repoRoot = parsed.value;
      i = parsed.nextIndex;
    } else if (arg === '--summary-file' || arg.startsWith('--summary-file=')) {
      const parsed = readValue('--summary-file', argv, i);
      options.summaryFile = parsed.value;
      i = parsed.nextIndex;
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }

  options.repoRoot = path.resolve(options.repoRoot);
  options.binDir = path.resolve(
    options.binDir ?? path.join(options.repoRoot, 'target', 'release'),
  );
  if (options.workDir !== null) {
    options.workDir = path.resolve(options.workDir);
    assertIsolatedWorkDir(options.workDir, env);
  }
  if (options.summaryFile !== null) {
    options.summaryFile = path.resolve(options.summaryFile);
  }
  return options;
}

export function assertIsolatedWorkDir(workDir, env = process.env, platform = process.platform) {
  const normalize = (value) => (platform === 'win32' ? value.toLowerCase() : value);
  const resolved = normalize(path.resolve(workDir));
  const forbidden = [env.HOME, env.USERPROFILE, os.homedir()]
    .filter((entry) => typeof entry === 'string' && entry.trim().length > 0)
    .map((entry) => normalize(path.resolve(entry)));
  for (const home of forbidden) {
    if (resolved === home) {
      throw new Error(`--work-dir must not point directly to user home directory: ${home}`);
    }
  }
}

export function resolveBinary(binDir, name, platform = process.platform) {
  const candidates = platform === 'win32' ? [`${name}.exe`, name] : [name];
  for (const candidate of candidates) {
    const fullPath = path.join(binDir, candidate);
    try {
      if (fs.statSync(fullPath).isFile()) {
        return fullPath;
      }
    } catch {
      // Try next candidate
    }
  }
  throw new Error(
    `missing required binary '${name}' in ${binDir} (checked: ${candidates.join(', ')})`,
  );
}

function runCommand(command, args, { cwd, env, label, timeoutMs = 120_000 } = {}) {
  const result = spawnSync(command, args, {
    cwd,
    env,
    encoding: 'utf8',
    timeout: timeoutMs,
    windowsHide: true,
  });
  if (result.error) {
    throw new Error(`${label ?? command} failed to execute: ${result.error.message}`);
  }
  if (result.status !== 0) {
    const stderr = (result.stderr ?? '').trim();
    const stdout = (result.stdout ?? '').trim();
    const details = [
      `exit code ${result.status ?? 'signal:' + String(result.signal)}`,
      stderr ? `stderr:\n${stderr}` : '',
      stdout ? `stdout:\n${stdout.slice(0, 1000)}` : '',
    ]
      .filter(Boolean)
      .join('\n');
    throw new Error(`${label ?? command} failed (${details})`);
  }
  return {
    status: result.status,
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
  };
}

export function parseAndVerifyBenchmarkReport(rawStdout) {
  let report;
  try {
    report = JSON.parse(rawStdout);
  } catch (error) {
    throw new Error(`benchmark runner did not emit valid JSON: ${error.message}`);
  }
  if (!report || typeof report !== 'object' || Array.isArray(report)) {
    throw new Error('benchmark report must be a JSON object');
  }
  if (report.passed !== true) {
    throw new Error(`benchmark gate failed: report.passed=${String(report.passed)}`);
  }
  if (!Array.isArray(report.metrics) || report.metrics.length === 0) {
    throw new Error('benchmark report missing metrics array');
  }

  const byName = new Map();
  for (const metric of report.metrics) {
    if (!metric || typeof metric !== 'object' || typeof metric.name !== 'string') {
      throw new Error('benchmark report contains malformed metric entry');
    }
    const p = metric.percentile;
    if (
      !p ||
      !Number.isFinite(p.p50_ms) ||
      !Number.isFinite(p.p95_ms) ||
      !Number.isFinite(p.p99_ms)
    ) {
      throw new Error(`benchmark metric '${metric.name}' has invalid percentiles`);
    }
    if (metric.passed !== true) {
      throw new Error(
        `benchmark metric '${metric.name}' failed (p95=${p.p95_ms}ms, budget=${metric.budget_ms ?? 'n/a'})`,
      );
    }
    byName.set(metric.name, metric);
  }

  for (const required of REQUIRED_BENCHMARK_METRICS) {
    if (!byName.has(required)) {
      throw new Error(`benchmark report missing required metric '${required}'`);
    }
  }

  const fanout = report.plugin_fanout;
  if (
    !fanout ||
    typeof fanout !== 'object' ||
    !Number.isInteger(fanout.plugins) ||
    !Number.isInteger(fanout.batches) ||
    !Number.isInteger(fanout.timeout_ms) ||
    !Number.isInteger(fanout.accepted) ||
    !Number.isInteger(fanout.timed_out) ||
    !Number.isInteger(fanout.failed) ||
    !Number.isInteger(fanout.stale_dropped)
  ) {
    throw new Error('benchmark report missing valid plugin_fanout summary');
  }
  if (fanout.plugins < 100 || fanout.accepted <= 0 || fanout.stale_dropped < fanout.batches) {
    throw new Error(
      `plugin_fanout summary out of bounds: ${JSON.stringify(fanout)}`,
    );
  }

  return {
    passed: true,
    releaseProfile: Boolean(report.release_profile),
    metrics: report.metrics,
    highlights: {
      hot5kP95Ms: byName.get('5k_hot_index_cold_query').percentile.p95_ms,
      full50kP95Ms: byName.get('50k_mixed_cjk_emoji_cold_query').percentile.p95_ms,
      selectionP95Ms: byName.get('selection_move_and_ui_snapshot_rebuild').percentile.p95_ms,
      keyboardP95Ms:
        byName.get('keyboard_three_state_and_permission_transition')?.percentile.p95_ms ?? null,
      fanoutP95Ms: byName.get('plugin_fanout_100_summary').percentile.p95_ms,
    },
    fanout,
    memory: report.memory ?? { rss_bytes: null, source: 'unavailable' },
    fuzzy: report.fuzzy_queries_exercised ?? null,
  };
}

export function runBenchmarkStep({ binDir, env, platform = process.platform }) {
  const runnerBin = resolveBinary(binDir, 'sparkflow-benchmark-runner', platform);
  const res = runCommand(runnerBin, ['--suite', 'all', '--json', '--enforce'], {
    env,
    label: 'sparkflow-benchmark-runner',
  });
  return parseAndVerifyBenchmarkReport(res.stdout);
}

export function runCliSanityStep({ binDir, env, platform = process.platform }) {
  const checks = [
    { name: 'sparkflow-bar', helpPattern: /usage:\s*sparkflow-bar/i },
    { name: 'sparkflow-helper', helpPattern: /usage:[\s\S]*sparkflow-helper/i },
  ];
  const results = [];
  for (const entry of checks) {
    const binPath = resolveBinary(binDir, entry.name, platform);
    const help = runCommand(binPath, ['--help'], {
      env,
      label: `${entry.name} --help`,
    });
    const helpText = help.stdout.trim();
    if (
      !helpText ||
      !entry.helpPattern.test(helpText) ||
      !helpText.includes('--help') ||
      !helpText.includes('--version')
    ) {
      throw new Error(`${entry.name} --help returned unexpected output: ${helpText}`);
    }

    const version = runCommand(binPath, ['--version'], {
      env,
      label: `${entry.name} --version`,
    });
    const versionText = version.stdout.trim();
    if (!versionText.includes(entry.name) || !/\b\d+\.\d+\.\d+\b/.test(versionText)) {
      throw new Error(`${entry.name} --version returned unexpected output: ${versionText}`);
    }
    results.push({
      binary: entry.name,
      version: versionText,
      helpLines: helpText.split(/\r?\n/).length,
    });
  }
  return results;
}

function copyDirNoSymlinks(srcDir, dstDir) {
  fs.mkdirSync(dstDir, { recursive: true });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    if (entry.name === '.DS_Store') continue;
    const srcPath = path.join(srcDir, entry.name);
    const dstPath = path.join(dstDir, entry.name);
    const stat = fs.lstatSync(srcPath);
    if (stat.isSymbolicLink()) {
      throw new Error(`symlinks are not allowed in plugin package: ${srcPath}`);
    }
    if (stat.isDirectory()) {
      copyDirNoSymlinks(srcPath, dstPath);
    } else if (stat.isFile()) {
      fs.copyFileSync(srcPath, dstPath);
    }
  }
}

export function copyStarterPlugins(sourceDir, targetDir) {
  if (!fs.existsSync(sourceDir) || !fs.statSync(sourceDir).isDirectory()) {
    throw new Error(`starter plugins source directory not found: ${sourceDir}`);
  }
  fs.rmSync(targetDir, { recursive: true, force: true });
  fs.mkdirSync(targetDir, { recursive: true });

  const entries = fs
    .readdirSync(sourceDir, { withFileTypes: true })
    .sort((a, b) => a.name.localeCompare(b.name));
  const copied = [];
  for (const entry of entries) {
    if (entry.name === '.DS_Store') continue;
    const srcPath = path.join(sourceDir, entry.name);
    const stat = fs.lstatSync(srcPath);
    if (stat.isSymbolicLink()) {
      throw new Error(`symlinks are not allowed in starter plugins directory: ${srcPath}`);
    }
    if (!stat.isDirectory()) continue;
    const dstPath = path.join(targetDir, entry.name);
    copyDirNoSymlinks(srcPath, dstPath);
    copied.push(entry.name);
  }
  if (copied.length === 0) {
    throw new Error(`no starter plugin directories found in ${sourceDir}`);
  }
  return copied;
}

export function validateWasmMagic(filePath) {
  const bytes = fs.readFileSync(filePath);
  if (bytes.length < 8 || !bytes.subarray(0, 4).equals(WASM_MAGIC)) {
    throw new Error(
      `invalid WebAssembly magic header in ${filePath} (expected \\0asm and >= 8 bytes)`,
    );
  }
}

function collectFilesNoSymlinks(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === '.DS_Store') continue;
    const full = path.join(dir, entry.name);
    const stat = fs.lstatSync(full);
    if (stat.isSymbolicLink()) {
      throw new Error(`symlink is not allowed inside installed plugin: ${full}`);
    }
    if (stat.isDirectory()) {
      collectFilesNoSymlinks(full, out);
    } else if (stat.isFile()) {
      out.push(full);
    }
  }
  return out;
}

export function validateInstalledPluginsDir(pluginsDir) {
  if (!fs.existsSync(pluginsDir) || !fs.statSync(pluginsDir).isDirectory()) {
    throw new Error(`installed plugins directory not found: ${pluginsDir}`);
  }
  const pluginEntries = fs
    .readdirSync(pluginsDir, { withFileTypes: true })
    .filter((entry) => entry.name !== '.DS_Store')
    .sort((a, b) => a.name.localeCompare(b.name));

  const validated = [];
  for (const entry of pluginEntries) {
    const dir = path.join(pluginsDir, entry.name);
    const stat = fs.lstatSync(dir);
    if (stat.isSymbolicLink()) {
      throw new Error(`symlink plugin directory is not allowed: ${dir}`);
    }
    if (!stat.isDirectory()) continue;

    const files = collectFilesNoSymlinks(dir);
    const pluginJsonPath = path.join(dir, 'plugin.json');
    const manifestJsonPath = path.join(dir, 'manifest.json');
    const workflowTomlPath = path.join(dir, 'workflow.toml');

    let id = null;
    let kind = null;

    if (fs.existsSync(pluginJsonPath)) {
      let meta;
      try {
        meta = JSON.parse(fs.readFileSync(pluginJsonPath, 'utf8'));
      } catch (error) {
        throw new Error(`invalid JSON in ${pluginJsonPath}: ${error.message}`);
      }
      for (const key of REQUIRED_SCRIPT_PLUGIN_KEYS) {
        if (!Object.prototype.hasOwnProperty.call(meta, key)) {
          throw new Error(`${pluginJsonPath} missing required key '${key}'`);
        }
      }
      if (
        typeof meta.id !== 'string' ||
        !meta.id.trim() ||
        typeof meta.script !== 'string' ||
        !meta.script.trim() ||
        !Number.isInteger(meta.timeout_ms) ||
        meta.timeout_ms < 1 ||
        meta.timeout_ms > 120
      ) {
        throw new Error(`${pluginJsonPath} has invalid script plugin metadata`);
      }
      const scriptPath = path.resolve(dir, meta.script);
      if (
        !scriptPath.startsWith(`${path.resolve(dir)}${path.sep}`) ||
        !fs.existsSync(scriptPath) ||
        !fs.statSync(scriptPath).isFile()
      ) {
        throw new Error(`${pluginJsonPath} references missing or escaping script '${meta.script}'`);
      }
      id = meta.id;
      kind = 'script-filter';
    }

    if (fs.existsSync(manifestJsonPath)) {
      let manifest;
      try {
        manifest = JSON.parse(fs.readFileSync(manifestJsonPath, 'utf8'));
      } catch (error) {
        throw new Error(`invalid JSON in ${manifestJsonPath}: ${error.message}`);
      }
      const isWasmPluginManifest =
        Object.prototype.hasOwnProperty.call(manifest, 'quota') &&
        Object.prototype.hasOwnProperty.call(manifest, 'signer');
      const requiredKeys = isWasmPluginManifest
        ? ['id', 'version', 'signer', 'capabilities', 'quota']
        : REQUIRED_MANIFEST_KEYS;
      for (const key of requiredKeys) {
        if (!Object.prototype.hasOwnProperty.call(manifest, key)) {
          throw new Error(`${manifestJsonPath} missing required key '${key}'`);
        }
      }
      if (typeof manifest.id !== 'string' || !manifest.id.trim() || !Array.isArray(manifest.capabilities)) {
        throw new Error(`${manifestJsonPath} has invalid manifest fields`);
      }
      if (!fs.existsSync(workflowTomlPath) || !fs.readFileSync(workflowTomlPath, 'utf8').trim()) {
        throw new Error(`${dir} missing non-empty workflow.toml alongside manifest.json`);
      }
      const hasLock = DEPENDENCY_LOCK_FILES.some((file) => fs.existsSync(path.join(dir, file)));
      if (!hasLock) {
        throw new Error(`${dir} missing dependency lock file alongside manifest.json`);
      }
      id = id ?? manifest.id;
      const manifestKind = isWasmPluginManifest ? 'wasm-plugin' : 'declarative-workflow';
      kind = kind ? `${kind}+${manifestKind}` : manifestKind;
    }

    if (!kind) {
      throw new Error(
        `plugin directory '${entry.name}' must contain plugin.json or manifest.json + workflow.toml`,
      );
    }

    let wasmCount = 0;
    for (const file of files) {
      if (file.toLowerCase().endsWith('.wasm')) {
        validateWasmMagic(file);
        wasmCount += 1;
      }
    }

    validated.push({
      dirName: entry.name,
      id,
      kind,
      fileCount: files.length,
      wasmFilesChecked: wasmCount,
    });
  }

  if (validated.length === 0) {
    throw new Error(`no installed plugins found in ${pluginsDir}`);
  }
  return validated;
}

export function runPluginInstallStep({
  repoRoot,
  workDir,
  env,
  platform = process.platform,
}) {
  const pluginsDir = path.join(workDir, 'plugins');
  fs.rmSync(pluginsDir, { recursive: true, force: true });
  fs.mkdirSync(pluginsDir, { recursive: true });

  let method;
  if (platform === 'win32') {
    method = 'windows-node-copy';
    copyStarterPlugins(path.join(repoRoot, 'examples', 'plugins'), pluginsDir);
  } else {
    method = 'install-starter-plugins.sh --verify';
    const scriptPath = path.join(repoRoot, 'scripts', 'install-starter-plugins.sh');
    if (!fs.existsSync(scriptPath)) {
      throw new Error(`missing starter plugin install script: ${scriptPath}`);
    }
    runCommand('bash', [scriptPath, '--target', pluginsDir, '--verify'], {
      cwd: repoRoot,
      env,
      label: 'install-starter-plugins.sh',
    });
  }

  const plugins = validateInstalledPluginsDir(pluginsDir);
  return {
    method,
    pluginsDir,
    plugins,
    wasmFilesChecked: plugins.reduce((sum, item) => sum + item.wasmFilesChecked, 0),
  };
}

export function runSigningStep({
  binDir,
  repoRoot,
  workDir,
  env,
  platform = process.platform,
}) {
  const signerBin = resolveBinary(binDir, 'sparkflow-package-signer', platform);
  const signingDir = path.join(workDir, 'signing');
  fs.rmSync(signingDir, { recursive: true, force: true });
  fs.mkdirSync(signingDir, { recursive: true });

  const privateKey = path.join(signingDir, 'publisher.key');
  const publicKey = path.join(signingDir, 'publisher.pub');
  const keyId = 'dogfood-publisher-key-1';

  runCommand(
    signerBin,
    ['keygen', '--private-key', privateKey, '--public-key', publicKey],
    { env, label: 'sparkflow-package-signer keygen' },
  );

  const privHex = fs.readFileSync(privateKey, 'utf8').trim();
  const pubHex = fs.readFileSync(publicKey, 'utf8').trim();
  if (!/^[0-9a-f]{64}$/i.test(privHex) || !/^[0-9a-f]{64}$/i.test(pubHex)) {
    throw new Error('generated Ed25519 key files must contain 64-char hex keys');
  }

  let privateKeyMode = 'windows-acl';
  if (platform !== 'win32') {
    const mode = fs.statSync(privateKey).mode & 0o777;
    privateKeyMode = `0${mode.toString(8)}`;
    if (mode !== 0o600) {
      throw new Error(`expected Ed25519 private key permissions 0600, got ${privateKeyMode}`);
    }
  }

  const installedUuid = path.join(workDir, 'plugins', 'uuid-generator');
  const sourceUuid = fs.existsSync(installedUuid)
    ? installedUuid
    : path.join(repoRoot, 'examples', 'plugins', 'uuid-generator');
  const pkgV1 = path.join(signingDir, 'pkg-v1');
  const pkgV2 = path.join(signingDir, 'pkg-v2');
  copyDirNoSymlinks(sourceUuid, pkgV1);
  copyDirNoSymlinks(sourceUuid, pkgV2);

  const v2ManifestPath = path.join(pkgV2, 'manifest.json');
  const v2Manifest = JSON.parse(fs.readFileSync(v2ManifestPath, 'utf8'));
  v2Manifest.version = '1.1.0';
  v2Manifest.capabilities = [
    ...(Array.isArray(v2Manifest.capabilities) ? v2Manifest.capabilities : []),
    {
      name: 'network.http',
      resources: ['https://api.sparkflow.example/v1/publish'],
      effect: 'irreversible',
    },
  ];
  fs.writeFileSync(v2ManifestPath, `${JSON.stringify(v2Manifest, null, 2)}\n`);

  const v1Envelope = path.join(signingDir, 'v1.envelope.json');
  const v2Envelope = path.join(signingDir, 'v2.envelope.json');
  const indexPath = path.join(signingDir, 'index.json');

  const validateEnvelope = (envelopePath, expectedVersion) => {
    const envelope = JSON.parse(fs.readFileSync(envelopePath, 'utf8'));
    if (
      envelope?.signer_key_id !== keyId ||
      !/^[0-9a-f]{128}$/i.test(String(envelope?.signature_hex ?? '')) ||
      envelope?.manifest?.version !== expectedVersion ||
      !/^[0-9a-f]{64}$/i.test(String(envelope?.manifest?.canonical_workflow_hash ?? '')) ||
      !/^[0-9a-f]{64}$/i.test(String(envelope?.manifest?.dependency_lock_hash ?? '')) ||
      !/^[0-9a-f]{64}$/i.test(String(envelope?.manifest?.artifact_sha256 ?? ''))
    ) {
      throw new Error(`signed package envelope failed validation: ${envelopePath}`);
    }
  };

  runCommand(
    signerBin,
    [
      'sign',
      '--package-dir',
      pkgV1,
      '--private-key',
      privateKey,
      '--signer-key-id',
      keyId,
      '--output',
      v1Envelope,
    ],
    { env, label: 'sparkflow-package-signer sign v1' },
  );
  validateEnvelope(v1Envelope, '1.0.0');
  runCommand(
    signerBin,
    ['verify', '--envelope', v1Envelope, '--package-dir', pkgV1, '--public-key', publicKey],
    { env, label: 'sparkflow-package-signer verify v1' },
  );

  runCommand(
    signerBin,
    [
      'sign',
      '--package-dir',
      pkgV2,
      '--private-key',
      privateKey,
      '--signer-key-id',
      keyId,
      '--output',
      v2Envelope,
    ],
    { env, label: 'sparkflow-package-signer sign v2' },
  );
  validateEnvelope(v2Envelope, '1.1.0');
  runCommand(
    signerBin,
    ['verify', '--envelope', v2Envelope, '--package-dir', pkgV2, '--public-key', publicKey],
    { env, label: 'sparkflow-package-signer verify v2' },
  );

  const diffRes = runCommand(
    signerBin,
    ['diff', '--old', v1Envelope, '--new', v2Envelope],
    { env, label: 'sparkflow-package-signer diff' },
  );
  let diff;
  try {
    diff = JSON.parse(diffRes.stdout);
  } catch (error) {
    throw new Error(`sparkflow-package-signer diff emitted invalid JSON: ${error.message}`);
  }
  if (diff?.escalated !== true) {
    throw new Error(`expected permission escalation diff escalated===true, got ${JSON.stringify(diff)}`);
  }
  if (!Array.isArray(diff.added_capabilities) || !diff.added_capabilities.includes('network.http')) {
    throw new Error(
      `expected added_capabilities to include 'network.http', got ${JSON.stringify(diff.added_capabilities)}`,
    );
  }

  runCommand(
    signerBin,
    [
      'build-index',
      '--output',
      indexPath,
      '--private-key',
      privateKey,
      '--signer-key-id',
      keyId,
      v1Envelope,
      v2Envelope,
    ],
    { env, label: 'sparkflow-package-signer build-index' },
  );
  const index = JSON.parse(fs.readFileSync(indexPath, 'utf8'));
  if (
    !Array.isArray(index.packages) ||
    index.packages.length !== 2 ||
    index.signer_key_id !== keyId ||
    !/^[0-9a-f]{128}$/i.test(String(index.signature_hex ?? ''))
  ) {
    throw new Error(`signed static index failed validation: ${indexPath}`);
  }

  return {
    keyId,
    privateKeyMode,
    verifiedVersions: ['1.0.0', '1.1.0'],
    escalated: diff.escalated,
    addedCapabilities: diff.added_capabilities,
    indexPackages: index.packages.length,
  };
}

function formatMs(value) {
  return Number.isFinite(value) ? `${value.toFixed(3)} ms` : 'n/a';
}

export function formatMarkdownSummary(result) {
  const { benchmark, cli, plugins, signing, platform, arch, nodeVersion, workDir } = result;
  const lines = [
    `## Sparkflow Release Dogfood E2E Summary (${platform}/${arch})`,
    '',
    `- **Status**: PASS`,
    `- **Runtime**: Node ${nodeVersion}`,
    `- **Isolated work dir**: \`${workDir}\``,
    '',
    '### Step 1 — Release Hot-Path Performance Budgets',
    '',
    `- **5k hot index cold query p95**: ${formatMs(benchmark.highlights.hot5kP95Ms)}`,
    `- **50k mixed CJK/emoji cold query p95**: ${formatMs(benchmark.highlights.full50kP95Ms)}`,
    `- **Selection move + UI snapshot p95**: ${formatMs(benchmark.highlights.selectionP95Ms)}`,
    `- **100-plugin fanout**: ${benchmark.fanout.plugins} plugins x ${benchmark.fanout.batches} batches (p95 ${formatMs(benchmark.highlights.fanoutP95Ms)}, accepted=${benchmark.fanout.accepted}, timed_out=${benchmark.fanout.timed_out}, failed=${benchmark.fanout.failed}, stale_dropped=${benchmark.fanout.stale_dropped}, timeout=${benchmark.fanout.timeout_ms}ms)`,
  ];

  if (Number.isFinite(benchmark.memory?.rss_bytes)) {
    const rssMb = (benchmark.memory.rss_bytes / (1024 * 1024)).toFixed(2);
    lines.push(`- **Benchmark runner RSS**: ${rssMb} MiB (${benchmark.memory.source})`);
  }

  lines.push(
    '',
    '| Metric | p50 (ms) | p95 (ms) | p99 (ms) | Budget (ms) | Status |',
    '|---|---:|---:|---:|---:|---|',
  );
  for (const metric of benchmark.metrics) {
    const budget = Number.isFinite(metric.budget_ms) ? metric.budget_ms.toFixed(3) : 'n/a';
    lines.push(
      `| ${metric.name} | ${metric.percentile.p50_ms.toFixed(3)} | ${metric.percentile.p95_ms.toFixed(3)} | ${metric.percentile.p99_ms.toFixed(3)} | ${budget} | ${metric.passed ? 'PASS' : 'FAIL'} |`,
    );
  }

  lines.push('', '### Step 2 — CLI Sanity', '');
  for (const item of cli) {
    lines.push(`- \`${item.binary}\`: \`${item.version}\` (\`--help\`: ${item.helpLines} lines)`);
  }

  lines.push(
    '',
    '### Step 3 — Starter Plugins Install & Validation',
    '',
    `- **Install method**: \`${plugins.method}\``,
    `- **Plugins verified**: ${plugins.plugins.length} (${plugins.plugins.map((p) => `\`${p.id}\``).join(', ')})`,
    `- **WASM magic checks**: ${plugins.wasmFilesChecked}`,
    '',
    '### Step 4 — Ed25519 Signed Store Loop',
    '',
    `- **Private key permissions**: \`${signing.privateKeyMode}\``,
    `- **Sign & verify**: ${signing.verifiedVersions.join(' -> ')} (\`${signing.keyId}\`)`,
    `- **Privilege escalation diff**: \`escalated=${signing.escalated}\` (added: ${signing.addedCapabilities.join(', ')})`,
    `- **Static index built**: ${signing.indexPackages} signed packages`,
    '',
  );

  return lines.join('\n');
}

export function runDogfoodE2E(rawOptions = {}, { platform = process.platform, env = process.env } = {}) {
  const repoRoot = path.resolve(rawOptions.repoRoot ?? DEFAULT_REPO_ROOT);
  const binDir = path.resolve(rawOptions.binDir ?? path.join(repoRoot, 'target', 'release'));
  const workDir = rawOptions.workDir
    ? path.resolve(rawOptions.workDir)
    : fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-dogfood-'));
  assertIsolatedWorkDir(workDir, env);
  fs.mkdirSync(workDir, { recursive: true });

  const isolatedEnv = {
    ...env,
    SPARKFLOW_DATA_DIR: path.join(workDir, 'data'),
  };
  fs.mkdirSync(isolatedEnv.SPARKFLOW_DATA_DIR, { recursive: true });

  const benchmark = runBenchmarkStep({ binDir, env: isolatedEnv, platform });
  const cli = runCliSanityStep({ binDir, env: isolatedEnv, platform });
  const plugins = runPluginInstallStep({ repoRoot, workDir, env: isolatedEnv, platform });
  const signing = runSigningStep({ binDir, repoRoot, workDir, env: isolatedEnv, platform });

  const result = {
    platform,
    arch: process.arch,
    nodeVersion: process.version,
    workDir,
    benchmark,
    cli,
    plugins,
    signing,
  };

  const summary = formatMarkdownSummary(result);
  const reportPath = path.join(workDir, 'dogfood-summary.md');
  fs.writeFileSync(reportPath, summary, 'utf8');

  const summaryFile =
    rawOptions.summaryFile !== undefined
      ? rawOptions.summaryFile
      : env.GITHUB_STEP_SUMMARY
        ? path.resolve(env.GITHUB_STEP_SUMMARY)
        : null;
  if (summaryFile) {
    fs.mkdirSync(path.dirname(summaryFile), { recursive: true });
    fs.appendFileSync(summaryFile, `${summary}\n`, 'utf8');
  }

  return { ...result, summary, reportPath, summaryFile };
}

function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2), process.env);
  } catch (error) {
    console.error(`Error: ${error.message}\n\n${usage()}`);
    process.exitCode = 2;
    return;
  }

  if (options.help) {
    console.log(usage());
    return;
  }

  try {
    const result = runDogfoodE2E(options);
    console.log(result.summary);
  } catch (error) {
    console.error(`Dogfood E2E failed: ${error.message}`);
    process.exitCode = 1;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  main();
}
