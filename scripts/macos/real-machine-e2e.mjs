#!/usr/bin/env node
/**
 * Sparkflow macOS Real-Machine Alfred-Parity E2E Acceptance Suite.
 *
 * Runs end-to-end validation covering:
 *   1. Sparkflow.app bundle structure, Info.plist, executables, TCC, helper --self-test
 *   2. Core performance benchmarks (5k, 50k CJK/Emoji, selection move, steady clipboard)
 *   3. Native AppKit cold & steady phys_footprint / RSS gate (<= 70 MiB)
 *   4. 6-mode Retina screenshots (Light/Dark x List/Calc/Confirm) + pixel analysis
 *   5. Optional live GUI resident process test (WindowServer + --live-gui)
 *   6. Full Dogfood E2E + .alfredworkflow archive import verification
 *   7. Structured JSON + Markdown acceptance reports with strict $HOME non-pollution check
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assertHomeUnchanged,
  assertIsolatedWorkDir,
  snapshotHomeState,
} from '../ci/dogfood-helpers.mjs';
import {
  analyzePngFile,
  assertValidReportShape,
  buildIsolatedEnv,
  buildMinimalAlfredWorkflowZip,
  checkAppKitMemory,
  checkBundleAndPermissions,
  checkCoreBenchmarks,
  checkDogfoodAndAlfredImport,
  checkLiveGuiResident,
  checkRetinaScreenshots,
  detectActiveWindowServer,
  percentile,
  prepareLiveStarterPlugins,
  renderMarkdownReport,
} from './real-machine-checks.mjs';

export {
  analyzePngFile,
  assertValidReportShape,
  buildMinimalAlfredWorkflowZip,
  checkAppKitMemory,
  checkBundleAndPermissions,
  checkCoreBenchmarks,
  checkDogfoodAndAlfredImport,
  checkLiveGuiResident,
  checkRetinaScreenshots,
  detectActiveWindowServer,
  percentile,
  prepareLiveStarterPlugins,
  renderMarkdownReport,
};

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_REPO_ROOT = path.resolve(SCRIPT_DIR, '../..');

export function usage() {
  return [
    'Usage: node scripts/macos/real-machine-e2e.mjs [OPTIONS]',
    '',
    'Run Sparkflow macOS real-machine Alfred-parity verification without touching $HOME.',
    '',
    'Options:',
    '  --bin-dir <dir>           Release binary directory (default: <repo>/target/release)',
    '  --app-bundle <path>       Path to Sparkflow.app (default: <repo>/target/bundle/Sparkflow.app)',
    '  --work-dir <dir>          Isolated temporary working directory (default: auto mkdtemp in tmpdir)',
    '  --shots-dir <dir>         Directory for exported Retina screenshots (default: <work-dir>/shots)',
    '  --repo-root <dir>         Repository root path (default: auto-detected)',
    '  --live-gui                Enable live resident GUI verification when WindowServer is active',
    '  --live-duration-sec <n>   Steady-state sampling duration for --live-gui (default: 10)',
    '  --hotkey-trials <n>       Option+Space toggle trials when TCC granted (default: 5)',
    '  --skip-dogfood            Skip nested scripts/ci/run-dogfood-e2e.mjs invocation',
    '  --skip-benchmarks         Skip sparkflow-benchmark-runner invocation',
    '  --cargo-alfred-test       Run `cargo test -p sparkflow-alfred-importer` when binary is absent',
    '  --report-json <path>      Write JSON report to path (always also written inside <work-dir>)',
    '  --report-md <path>        Write Markdown report to path (always also written inside <work-dir>)',
    '  --json                    Print structured JSON report to stdout instead of Markdown',
    '  -h, --help                Show this help message',
  ].join('\n');
}

export function parseArgs(argv, env = process.env) {
  const options = {
    binDir: null,
    appBundle: null,
    workDir: null,
    shotsDir: null,
    repoRoot: DEFAULT_REPO_ROOT,
    liveGui: false,
    liveDurationSec: 10,
    hotkeyTrials: 5,
    skipDogfood: false,
    skipBenchmarks: false,
    cargoAlfredTest: false,
    reportJson: null,
    reportMd: null,
    json: false,
    help: false,
  };

  const readValue = (flag, args, index) => {
    const eq = args[index].indexOf('=');
    if (eq !== -1) {
      const value = args[index].slice(eq + 1);
      if (!value.trim()) throw new Error(`${flag} requires a non-empty value`);
      return { value, nextIndex: index };
    }
    const next = args[index + 1];
    if (!next || next.startsWith('-')) throw new Error(`${flag} requires a non-empty value`);
    return { value: next, nextIndex: index + 1 };
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') options.help = true;
    else if (arg === '--live-gui') options.liveGui = true;
    else if (arg === '--skip-dogfood') options.skipDogfood = true;
    else if (arg === '--skip-benchmarks') options.skipBenchmarks = true;
    else if (arg === '--cargo-alfred-test') options.cargoAlfredTest = true;
    else if (arg === '--json') options.json = true;
    else if (arg === '--bin-dir' || arg.startsWith('--bin-dir=')) {
      ({ value: options.binDir, nextIndex: i } = readValue('--bin-dir', argv, i));
    } else if (arg === '--app-bundle' || arg.startsWith('--app-bundle=')) {
      ({ value: options.appBundle, nextIndex: i } = readValue('--app-bundle', argv, i));
    } else if (arg === '--work-dir' || arg.startsWith('--work-dir=')) {
      ({ value: options.workDir, nextIndex: i } = readValue('--work-dir', argv, i));
    } else if (arg === '--shots-dir' || arg.startsWith('--shots-dir=')) {
      ({ value: options.shotsDir, nextIndex: i } = readValue('--shots-dir', argv, i));
    } else if (arg === '--repo-root' || arg.startsWith('--repo-root=')) {
      ({ value: options.repoRoot, nextIndex: i } = readValue('--repo-root', argv, i));
    } else if (arg === '--live-duration-sec' || arg.startsWith('--live-duration-sec=')) {
      const parsed = readValue('--live-duration-sec', argv, i);
      i = parsed.nextIndex;
      const n = Number(parsed.value);
      if (!Number.isInteger(n) || n < 1 || n > 300) {
        throw new Error(`--live-duration-sec must be an integer between 1 and 300, got '${parsed.value}'`);
      }
      options.liveDurationSec = n;
    } else if (arg === '--hotkey-trials' || arg.startsWith('--hotkey-trials=')) {
      const parsed = readValue('--hotkey-trials', argv, i);
      i = parsed.nextIndex;
      const n = Number(parsed.value);
      if (!Number.isInteger(n) || n < 1 || n > 50) {
        throw new Error(`--hotkey-trials must be an integer between 1 and 50, got '${parsed.value}'`);
      }
      options.hotkeyTrials = n;
    } else if (arg === '--report-json' || arg.startsWith('--report-json=')) {
      ({ value: options.reportJson, nextIndex: i } = readValue('--report-json', argv, i));
    } else if (arg === '--report-md' || arg.startsWith('--report-md=')) {
      ({ value: options.reportMd, nextIndex: i } = readValue('--report-md', argv, i));
    } else {
      throw new Error(`unknown argument: ${arg}`);
    }
  }

  options.repoRoot = path.resolve(options.repoRoot);
  options.binDir = path.resolve(options.binDir ?? path.join(options.repoRoot, 'target', 'release'));
  options.appBundle = path.resolve(
    options.appBundle ?? path.join(options.repoRoot, 'target', 'bundle', 'Sparkflow.app'),
  );
  if (options.workDir !== null) {
    options.workDir = path.resolve(options.workDir);
    assertIsolatedWorkDir(options.workDir, env);
  }
  if (options.shotsDir !== null) {
    options.shotsDir = path.resolve(options.shotsDir);
  }
  if (options.reportJson !== null) options.reportJson = path.resolve(options.reportJson);
  if (options.reportMd !== null) options.reportMd = path.resolve(options.reportMd);
  return options;
}

export async function runRealMachineSuite(options, { env = process.env, windowServerDetector = detectActiveWindowServer } = {}) {
  const suiteStart = Number(process.hrtime.bigint()) / 1e6;
  const homeBefore = snapshotHomeState(env);

  const createdTempWorkDir = options.workDir === null;
  const workDir = options.workDir
    ?? fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-macos-e2e-'));
  fs.mkdirSync(workDir, { recursive: true });
  assertIsolatedWorkDir(workDir, env);

  const shotsDir = options.shotsDir ?? path.join(workDir, 'shots');
  fs.mkdirSync(shotsDir, { recursive: true });
  fs.mkdirSync(path.join(workDir, 'tmp'), { recursive: true });

  const isolatedEnv = buildIsolatedEnv(workDir, env);
  const checks = [];

  // 1. App bundle & TCC permissions + sparkflow-helper --self-test
  const bundleCheck = checkBundleAndPermissions({
    appBundle: options.appBundle,
    binDir: options.binDir,
    env: isolatedEnv,
  });
  checks.push(bundleCheck);

  // 2. Full core performance benchmarks
  const benchCheck = checkCoreBenchmarks({
    binDir: options.binDir,
    env: isolatedEnv,
    skip: options.skipBenchmarks,
  });
  checks.push(benchCheck);

  // 3. Native AppKit memory & render gate
  const memoryCheck = checkAppKitMemory({
    binDir: options.binDir,
    workDir,
    env: isolatedEnv,
  });
  checks.push(memoryCheck);

  // 4. 6-mode Retina screenshots & pixel check
  const shotCheck = checkRetinaScreenshots({
    binDir: options.binDir,
    shotsDir,
    env: isolatedEnv,
  });
  checks.push(shotCheck);

  // 5. Real GUI resident process test (only when --live-gui + WindowServer active)
  const liveCheck = await checkLiveGuiResident({
    binDir: options.binDir,
    workDir,
    shotsDir,
    repoRoot: options.repoRoot,
    env: isolatedEnv,
    liveGui: options.liveGui,
    durationSec: options.liveDurationSec,
    hotkeyTrials: options.hotkeyTrials,
    tccTrusted: Boolean(bundleCheck.metrics?.tcc?.accessibility_trusted),
    windowServerDetector,
  });
  checks.push(liveCheck);

  // 6. Full Dogfood + .alfredworkflow archive import verification
  const dogfoodCheck = checkDogfoodAndAlfredImport({
    binDir: options.binDir,
    workDir,
    repoRoot: options.repoRoot,
    env: isolatedEnv,
    skipDogfood: options.skipDogfood,
    runCargoAlfredTest: options.cargoAlfredTest,
  });
  checks.push(dogfoodCheck);

  let homeUnchanged = true;
  let homeError = null;
  try {
    assertHomeUnchanged(homeBefore, snapshotHomeState(env));
  } catch (err) {
    homeUnchanged = false;
    homeError = err.message;
  }

  const counts = {
    pass: checks.filter((c) => c.status === 'PASS').length,
    fail: checks.filter((c) => c.status === 'FAIL').length + (homeUnchanged ? 0 : 1),
    skip: checks.filter((c) => c.status === 'SKIP').length,
  };
  const durationMs = Number((Number(process.hrtime.bigint()) / 1e6 - suiteStart).toFixed(2));
  const report = {
    schema_version: 1,
    suite: 'sparkflow-macos-real-machine-e2e',
    timestamp: new Date().toISOString(),
    host: {
      platform: process.platform,
      arch: process.arch,
      os_release: os.release(),
    },
    paths: {
      app_bundle: options.appBundle,
      bin_dir: options.binDir,
      work_dir: workDir,
      shots_dir: shotsDir,
      created_temp_work_dir: createdTempWorkDir,
    },
    overall: counts.fail === 0 ? 'PASS' : 'FAIL',
    counts,
    duration_ms: durationMs,
    home_unchanged: homeUnchanged,
    home_error: homeError,
    checks,
  };
  assertValidReportShape(report);

  const jsonText = `${JSON.stringify(report, null, 2)}\n`;
  const mdText = renderMarkdownReport(report);

  fs.writeFileSync(path.join(workDir, 'report.json'), jsonText, 'utf8');
  fs.writeFileSync(path.join(workDir, 'report.md'), mdText, 'utf8');
  if (options.reportJson) {
    fs.mkdirSync(path.dirname(options.reportJson), { recursive: true });
    fs.writeFileSync(options.reportJson, jsonText, 'utf8');
  }
  if (options.reportMd) {
    fs.mkdirSync(path.dirname(options.reportMd), { recursive: true });
    fs.writeFileSync(options.reportMd, mdText, 'utf8');
  }

  return { report, jsonText, mdText };
}

async function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2), process.env);
  } catch (err) {
    console.error(`real-machine-e2e: ${err.message}\n\n${usage()}`);
    process.exitCode = 2;
    return;
  }
  if (options.help) {
    console.log(usage());
    return;
  }

  const { report, jsonText, mdText } = await runRealMachineSuite(options, { env: process.env });
  if (options.json) {
    process.stdout.write(jsonText);
  } else {
    process.stdout.write(mdText);
  }
  if (report.overall !== 'PASS') {
    process.exitCode = 1;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  main().catch((err) => {
    console.error(`real-machine-e2e fatal error: ${err.stack ?? err.message}`);
    process.exitCode = 1;
  });
}
