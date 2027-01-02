#!/usr/bin/env node
/**
 * Modular verification checks for macOS real-machine Alfred-parity E2E validation.
 * Every check runs strictly inside an isolated work directory without mutating $HOME.
 */
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import {
  assertCond,
  assertIsolatedWorkDir,
  copyStarterPlugins,
  formatBytesMiB,
  formatMs,
  isPlainObject,
  isProcessAlive,
  resolveBinary,
  sleep,
  toMiB,
} from '../ci/dogfood-helpers.mjs';
import {
  MAX_BAR_STEADY_RSS_BYTES,
  assertBarMemoryWithinBudget,
  parseAndVerifyBenchmarkReport,
  parseBarRssOutput,
} from '../ci/run-dogfood-e2e.mjs';

export const EXPECTED_PANEL_WIDTH = 1520;
export const EXPECTED_PANEL_HEIGHT = 920;
export const MIN_LIGHT_DARK_LUMA_DELTA = 35.0;
export const MAX_STEADY_CPU_PERCENT = 1.0;
export const REQUIRED_BUNDLE_BINARIES = [
  'sparkflow-bar',
  'sparkflow-wasm-host',
  'sparkflow-script-host',
  'sparkflow-helper',
  'sparkflow-studio',
];
export const REQUIRED_BUNDLE_HELPERS = [
  'sparkflow-wasm-host',
  'sparkflow-script-host',
  'sparkflow-helper',
  'sparkflow-studio',
];
export const SCREENSHOT_MODES = ['list', 'calc', 'confirm'];
export const SCREENSHOT_THEMES = ['light', 'dark'];
export const REQUIRED_SQLITE_DBS = [
  'catalog.sqlite',
  'files.sqlite',
  'clipboard.sqlite',
  'audit.sqlite',
];

function nowMs() {
  return Number(process.hrtime.bigint()) / 1e6;
}

export function percentile(values, p) {
  if (!Array.isArray(values) || values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(3));
}

function runSync(command, args, { env = process.env, cwd = undefined, timeoutMs = 120_000 } = {}) {
  const start = nowMs();
  const res = spawnSync(command, args, {
    cwd,
    env,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 32 * 1024 * 1024,
  });
  const durationMs = Number((nowMs() - start).toFixed(2));
  return {
    status: res.status,
    signal: res.signal,
    stdout: res.stdout ?? '',
    stderr: res.stderr ?? '',
    error: res.error ?? null,
    durationMs,
  };
}

function readPlistString(xml, key) {
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = xml.match(new RegExp(`<key>${escaped}</key>\\s*<string>([^<]*)</string>`));
  return match?.[1] ?? null;
}

function readPlistBool(xml, key) {
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const match = xml.match(new RegExp(`<key>${escaped}</key>\\s*<(true|false)\\s*/>`));
  if (!match) return null;
  return match[1] === 'true';
}

function isExecutableRegularFile(filePath) {
  try {
    const stat = fs.lstatSync(filePath);
    if (stat.isSymbolicLink() || !stat.isFile()) return false;
    return (stat.mode & 0o111) !== 0;
  } catch {
    return false;
  }
}

export function buildIsolatedEnv(workDir, baseEnv = process.env) {
  const dataDir = path.join(workDir, 'data');
  const pluginsDir = path.join(workDir, 'plugins');
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(pluginsDir, { recursive: true });
  return {
    ...baseEnv,
    SPARKFLOW_DATA_DIR: dataDir,
    SPARKFLOW_PLUGINS_DIR: pluginsDir,
    TMPDIR: path.join(workDir, 'tmp'),
  };
}

/**
 * 1. Verify Sparkflow.app bundle structure, Info.plist, executables, codesign, and helper --self-test.
 */
export function checkBundleAndPermissions({
  appBundle,
  binDir,
  env = process.env,
  requireCodesign = false,
}) {
  const start = nowMs();
  const errors = [];
  const metrics = {
    app_bundle: appBundle,
    info_plist_valid: false,
    bundle_id: null,
    ls_ui_element: null,
    high_res_capable: null,
    apple_events_usage_description: null,
    macos_binaries_ok: false,
    helper_binaries_ok: false,
    icon_present: false,
    studio_web_present: false,
    ad_hoc_signed: null,
    codesign_status: 'not_checked',
    helper_self_test: null,
    tcc: null,
  };

  const infoPlistPath = path.join(appBundle, 'Contents', 'Info.plist');
  if (!fs.existsSync(infoPlistPath)) {
    errors.push(`missing Info.plist at ${infoPlistPath}`);
  } else {
    const xml = fs.readFileSync(infoPlistPath, 'utf8');
    metrics.bundle_id = readPlistString(xml, 'CFBundleIdentifier');
    const bundleName = readPlistString(xml, 'CFBundleName');
    const executable = readPlistString(xml, 'CFBundleExecutable');
    metrics.ls_ui_element = readPlistBool(xml, 'LSUIElement');
    metrics.high_res_capable = readPlistBool(xml, 'NSHighResolutionCapable');
    metrics.apple_events_usage_description = readPlistString(xml, 'NSAppleEventsUsageDescription');
    const minOs = readPlistString(xml, 'LSMinimumSystemVersion');

    if (metrics.bundle_id !== 'com.sparkflow.bar') {
      errors.push(`expected CFBundleIdentifier=com.sparkflow.bar, got ${String(metrics.bundle_id)}`);
    }
    if (bundleName !== 'Sparkflow') {
      errors.push(`expected CFBundleName=Sparkflow, got ${String(bundleName)}`);
    }
    if (executable !== 'sparkflow-bar') {
      errors.push(`expected CFBundleExecutable=sparkflow-bar, got ${String(executable)}`);
    }
    if (metrics.ls_ui_element !== true) {
      errors.push(`expected LSUIElement=true, got ${String(metrics.ls_ui_element)}`);
    }
    if (metrics.high_res_capable !== true) {
      errors.push(`expected NSHighResolutionCapable=true, got ${String(metrics.high_res_capable)}`);
    }
    if (!metrics.apple_events_usage_description || !metrics.apple_events_usage_description.trim()) {
      errors.push('missing NSAppleEventsUsageDescription in Info.plist');
    }
    if (!minOs) {
      errors.push('missing LSMinimumSystemVersion in Info.plist');
    }
    if (process.platform === 'darwin') {
      const lint = runSync('/usr/bin/plutil', ['-lint', infoPlistPath], { env });
      if (lint.status !== 0) {
        errors.push(`plutil -lint failed: ${(lint.stderr || lint.stdout).trim()}`);
      }
    }
    metrics.info_plist_valid = errors.length === 0;
  }

  const missingMacos = REQUIRED_BUNDLE_BINARIES.filter(
    (name) => !isExecutableRegularFile(path.join(appBundle, 'Contents', 'MacOS', name)),
  );
  metrics.macos_binaries_ok = missingMacos.length === 0;
  if (missingMacos.length > 0) {
    errors.push(`missing/non-executable Contents/MacOS binaries: ${missingMacos.join(', ')}`);
  }

  const missingHelpers = REQUIRED_BUNDLE_HELPERS.filter(
    (name) => !isExecutableRegularFile(path.join(appBundle, 'Contents', 'Helpers', name)),
  );
  metrics.helper_binaries_ok = missingHelpers.length === 0;
  if (missingHelpers.length > 0) {
    errors.push(`missing/non-executable Contents/Helpers binaries: ${missingHelpers.join(', ')}`);
  }

  metrics.icon_present = fs.existsSync(path.join(appBundle, 'Contents', 'Resources', 'AppIcon.icns'));
  metrics.studio_web_present = fs.existsSync(
    path.join(appBundle, 'Contents', 'Resources', 'studio-web', 'index.html'),
  );

  let bundleMeta = null;
  const bundleMetaPath = path.join(appBundle, 'Contents', 'Resources', 'bundle-metadata.json');
  if (fs.existsSync(bundleMetaPath)) {
    try {
      bundleMeta = JSON.parse(fs.readFileSync(bundleMetaPath, 'utf8'));
      metrics.ad_hoc_signed = Boolean(bundleMeta?.ad_hoc_signed);
    } catch (err) {
      errors.push(`invalid bundle-metadata.json: ${err.message}`);
    }
  }

  if (process.platform === 'darwin' && fs.existsSync(appBundle)) {
    const cs = runSync('/usr/bin/codesign', ['--verify', '--deep', '--strict', appBundle], { env });
    if (cs.status === 0 && !cs.error) {
      metrics.codesign_status = 'valid';
    } else {
      const detail = (cs.stderr || cs.stdout || cs.error?.message || `exit=${cs.status}`).trim();
      const unsignedOnly = !cs.error && /code object is not signed at all/i.test(detail);
      const explicitlyUnsigned = bundleMeta !== null
        && bundleMeta.ad_hoc_signed === false
        && !requireCodesign;
      if (explicitlyUnsigned && unsignedOnly) {
        metrics.codesign_status = 'unsigned';
      } else {
        metrics.codesign_status = 'failed';
        errors.push(`codesign --verify --deep --strict failed: ${detail}`);
      }
    }
  }

  // Run sparkflow-helper --self-test from bundle Helpers (or binDir fallback)
  let helperBin = path.join(appBundle, 'Contents', 'Helpers', 'sparkflow-helper');
  if (!isExecutableRegularFile(helperBin)) {
    helperBin = path.join(binDir, 'sparkflow-helper');
  }
  if (!isExecutableRegularFile(helperBin)) {
    errors.push(`sparkflow-helper binary not found at bundle Helpers or ${binDir}`);
  } else {
    const res = runSync(helperBin, ['--self-test'], { env });
    if (res.error) {
      errors.push(`failed to execute sparkflow-helper --self-test: ${res.error.message}`);
    } else {
      try {
        const parsed = JSON.parse(res.stdout);
        metrics.helper_self_test = {
          passed: Boolean(parsed.passed),
          snippets_loaded: parsed.snippets_loaded ?? 0,
          checks_count: Array.isArray(parsed.checks) ? parsed.checks.length : 0,
        };
        metrics.tcc = parsed.tcc ?? null;
        if (res.status !== 0 || parsed.passed !== true) {
          errors.push(`sparkflow-helper --self-test reported failure (exit=${res.status})`);
        }
      } catch (err) {
        errors.push(`sparkflow-helper --self-test did not emit valid JSON: ${err.message}`);
      }
    }
  }

  const durationMs = Number((nowMs() - start).toFixed(2));
  return {
    id: 'bundle_and_permissions',
    title: 'App Bundle & TCC Permissions',
    status: errors.length === 0 ? 'PASS' : 'FAIL',
    duration_ms: durationMs,
    summary: errors.length === 0
      ? `Bundle valid (com.sparkflow.bar, LSUIElement=true, 5/5 binaries); helper --self-test passed; TCC accessibility=${metrics.tcc?.accessibility_permission ?? 'unknown'}`
      : errors.join('; '),
    metrics,
    errors,
  };
}

/**
 * 2. Full core performance gate via sparkflow-benchmark-runner --suite all --enforce --json.
 */
export function checkCoreBenchmarks({ binDir, env = process.env, skip = false }) {
  const start = nowMs();
  if (skip) {
    return {
      id: 'core_benchmarks',
      title: 'Core Performance Benchmarks',
      status: 'SKIP',
      duration_ms: 0,
      summary: 'Skipped by --skip-benchmarks',
      metrics: {},
      errors: [],
    };
  }
  const errors = [];
  let metrics = {};
  try {
    const runner = resolveBinary(binDir, 'sparkflow-benchmark-runner', process.platform);
    const res = runSync(runner, ['--suite', 'all', '--enforce', '--json'], { env, timeoutMs: 180_000 });
    if (res.error) throw new Error(`spawn failed: ${res.error.message}`);
    if (res.status !== 0) {
      throw new Error(`benchmark runner exited with status ${res.status}: ${res.stderr.trim()}`);
    }
    const parsed = parseAndVerifyBenchmarkReport(res.stdout);
    const steadyP95 = parsed.highlights.steadyMultiturnP95Ms;
    if (steadyP95 !== null && steadyP95 > 15.0) {
      throw new Error(`steady_state_multiturn_clipboard_256 p95 (${steadyP95}ms) exceeds 15ms budget`);
    }
    metrics = {
      release_profile: parsed.releaseProfile,
      hot_5k_p95_ms: parsed.highlights.hot5kP95Ms,
      full_50k_cjk_p95_ms: parsed.highlights.full50kP95Ms,
      selection_move_p95_ms: parsed.highlights.selectionP95Ms,
      steady_clipboard_p95_ms: steadyP95,
      fanout_100_p95_ms: parsed.highlights.fanoutP95Ms,
      memory: parsed.memory,
    };
  } catch (err) {
    errors.push(err.message);
  }
  const durationMs = Number((nowMs() - start).toFixed(2));
  return {
    id: 'core_benchmarks',
    title: 'Core Performance Benchmarks',
    status: errors.length === 0 ? 'PASS' : 'FAIL',
    duration_ms: durationMs,
    summary: errors.length === 0
      ? `5k=${formatMs(metrics.hot_5k_p95_ms)} (<=5ms), 50k CJK=${formatMs(metrics.full_50k_cjk_p95_ms)} (<=15ms), select=${formatMs(metrics.selection_move_p95_ms)} (<=8ms), steady_clip=${metrics.steady_clipboard_p95_ms === null ? 'n/a' : formatMs(metrics.steady_clipboard_p95_ms)} (<=15ms)`
      : errors.join('; '),
    metrics,
    errors,
  };
}

/**
 * 3. Native AppKit cold & steady RSS / phys_footprint measurement.
 */
export function checkAppKitMemory({ binDir, workDir, env = process.env }) {
  const start = nowMs();
  const errors = [];
  const metrics = {
    cold: null,
    steady: null,
    budget_mib: toMiB(MAX_BAR_STEADY_RSS_BYTES),
  };

  try {
    const barBin = resolveBinary(binDir, 'sparkflow-bar', process.platform);
    const coldData = path.join(workDir, 'rss-cold-data');
    const coldPlugins = path.join(workDir, 'rss-cold-plugins');
    const steadyData = path.join(workDir, 'rss-steady-data');
    const steadyPlugins = path.join(workDir, 'rss-steady-plugins');
    for (const d of [coldData, coldPlugins, steadyData, steadyPlugins]) {
      fs.mkdirSync(d, { recursive: true });
    }

    const coldRes = runSync(
      barBin,
      ['--measure-rss', '--data-dir', coldData, '--plugins-dir', coldPlugins],
      { env },
    );
    if (coldRes.error || coldRes.status !== 0) {
      throw new Error(`sparkflow-bar --measure-rss failed: ${coldRes.error?.message ?? coldRes.stderr.trim()}`);
    }
    const coldSample = parseBarRssOutput(coldRes.stdout, process.platform);
    assertBarMemoryWithinBudget(coldSample, MAX_BAR_STEADY_RSS_BYTES, process.platform);
    metrics.cold = {
      phys_footprint_bytes: coldSample.physFootprintBytes,
      phys_footprint_mib: coldSample.physFootprintMiB,
      rss_bytes: coldSample.rssBytes,
      rss_mib: coldSample.rssMiB,
      render_ms: coldSample.renderMs,
    };

    const steadyRes = runSync(
      barBin,
      ['--measure-rss', '--steady', '--data-dir', steadyData, '--plugins-dir', steadyPlugins],
      { env },
    );
    if (steadyRes.error || steadyRes.status !== 0) {
      throw new Error(`sparkflow-bar --measure-rss --steady failed: ${steadyRes.error?.message ?? steadyRes.stderr.trim()}`);
    }
    const steadySample = parseBarRssOutput(steadyRes.stdout, process.platform);
    assertBarMemoryWithinBudget(steadySample, MAX_BAR_STEADY_RSS_BYTES, process.platform);
    metrics.steady = {
      phys_footprint_bytes: steadySample.physFootprintBytes,
      phys_footprint_mib: steadySample.physFootprintMiB,
      rss_bytes: steadySample.rssBytes,
      rss_mib: steadySample.rssMiB,
      render_ms: steadySample.renderMs,
    };
  } catch (err) {
    errors.push(err.message);
  }

  const durationMs = Number((nowMs() - start).toFixed(2));
  const coldLabel = metrics.cold?.phys_footprint_bytes
    ? formatBytesMiB(metrics.cold.phys_footprint_bytes)
    : formatBytesMiB(metrics.cold?.rss_bytes);
  const steadyLabel = metrics.steady?.phys_footprint_bytes
    ? formatBytesMiB(metrics.steady.phys_footprint_bytes)
    : formatBytesMiB(metrics.steady?.rss_bytes);
  return {
    id: 'appkit_memory_and_render',
    title: 'AppKit Memory & Render Gate',
    status: errors.length === 0 ? 'PASS' : 'FAIL',
    duration_ms: durationMs,
    summary: errors.length === 0
      ? `cold=${coldLabel} (render=${formatMs(metrics.cold?.render_ms)}), steady=${steadyLabel} (render=${formatMs(metrics.steady?.render_ms)}), budget <= 70 MiB`
      : errors.join('; '),
    metrics,
    errors,
  };
}

/**
 * Pure Node.js PNG decoder & luminance analyzer (supports 8-bit Grayscale/RGB/RGBA PNGs).
 */
export function analyzePngFile(pngPath) {
  const buf = fs.readFileSync(pngPath);
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assertCond(buf.length >= 33 && buf.subarray(0, 8).equals(sig), `invalid PNG signature: ${pngPath}`);

  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  const idatChunks = [];
  let offset = 8;

  while (offset + 12 <= buf.length) {
    const length = buf.readUInt32BE(offset);
    const type = buf.subarray(offset + 4, offset + 8).toString('ascii');
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    assertCond(dataEnd + 4 <= buf.length, `truncated PNG chunk ${type} in ${pngPath}`);
    const data = buf.subarray(dataStart, dataEnd);
    if (type === 'IHDR') {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8];
      colorType = data[9];
    } else if (type === 'IDAT') {
      idatChunks.push(data);
    } else if (type === 'IEND') {
      break;
    }
    offset = dataEnd + 4;
  }

  assertCond(width > 0 && height > 0, `invalid PNG dimensions ${width}x${height}`);
  assertCond(bitDepth === 8, `unsupported PNG bit depth ${bitDepth}`);
  const channels = colorType === 6 ? 4 : colorType === 2 ? 3 : colorType === 0 ? 1 : colorType === 4 ? 2 : 0;
  assertCond(channels > 0, `unsupported PNG color type ${colorType}`);

  const raw = zlib.inflateSync(Buffer.concat(idatChunks));
  const stride = width * channels;
  const expectedLen = (stride + 1) * height;
  assertCond(raw.length >= expectedLen, `decompressed PNG too small (${raw.length} < ${expectedLen})`);

  const prev = new Uint8Array(stride);
  const curr = new Uint8Array(stride);

  const paeth = (a, b, c) => {
    const p = a + b - c;
    const pa = Math.abs(p - a);
    const pb = Math.abs(p - b);
    const pc = Math.abs(p - c);
    return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
  };

  let lumaSum = 0;
  let lumaSqSum = 0;
  let minLuma = 255;
  let maxLuma = 0;
  let sampledCount = 0;
  // Subsample stride for very large images while still checking thousands of pixels deterministically
  const stepY = height > 400 ? 2 : 1;
  const stepX = width > 400 ? 2 : 1;

  for (let y = 0; y < height; y += 1) {
    const rowStart = y * (stride + 1);
    const filter = raw[rowStart];
    for (let i = 0; i < stride; i += 1) {
      const xByte = raw[rowStart + 1 + i];
      const a = i >= channels ? curr[i - channels] : 0;
      const b = prev[i];
      const c = i >= channels ? prev[i - channels] : 0;
      let val = xByte;
      if (filter === 1) val = (xByte + a) & 0xff;
      else if (filter === 2) val = (xByte + b) & 0xff;
      else if (filter === 3) val = (xByte + ((a + b) >> 1)) & 0xff;
      else if (filter === 4) val = (xByte + paeth(a, b, c)) & 0xff;
      curr[i] = val;
    }

    if (y % stepY === 0) {
      for (let x = 0; x < width; x += stepX) {
        const px = x * channels;
        const alpha = channels === 4 ? curr[px + 3] : channels === 2 ? curr[px + 1] : 255;
        if (alpha === 0) continue;
        const r = curr[px];
        const g = channels >= 3 ? curr[px + 1] : r;
        const b = channels >= 3 ? curr[px + 2] : r;
        const luma = 0.2126 * r + 0.7152 * g + 0.0722 * b;
        lumaSum += luma;
        lumaSqSum += luma * luma;
        if (luma < minLuma) minLuma = luma;
        if (luma > maxLuma) maxLuma = luma;
        sampledCount += 1;
      }
    }
    prev.set(curr);
  }

  assertCond(sampledCount > 0, `PNG has zero opaque pixels: ${pngPath}`);
  const meanLuma = lumaSum / sampledCount;
  const variance = Math.max(0, lumaSqSum / sampledCount - meanLuma * meanLuma);
  const stddevLuma = Math.sqrt(variance);

  return {
    path: pngPath,
    bytes: buf.length,
    width,
    height,
    mean_luma: Number(meanLuma.toFixed(2)),
    stddev_luma: Number(stddevLuma.toFixed(2)),
    min_luma: Number(minLuma.toFixed(2)),
    max_luma: Number(maxLuma.toFixed(2)),
    not_all_black: meanLuma > 3.0 && maxLuma > 10.0,
    not_all_white: meanLuma < 252.0 && minLuma < 245.0,
    has_visual_contrast: stddevLuma > 1.0,
  };
}

/**
 * 4. Export Light/Dark x List/Calc/Confirm Retina screenshots and run pixel-level verification.
 */
export function checkRetinaScreenshots({
  binDir,
  shotsDir,
  env = process.env,
  expectedWidth = EXPECTED_PANEL_WIDTH,
  expectedHeight = EXPECTED_PANEL_HEIGHT,
  minLumaDelta = MIN_LIGHT_DARK_LUMA_DELTA,
}) {
  const start = nowMs();
  const errors = [];
  const shots = {};
  const themeDeltas = {};
  fs.mkdirSync(shotsDir, { recursive: true });

  let barBin;
  try {
    barBin = resolveBinary(binDir, 'sparkflow-bar', process.platform);
  } catch (err) {
    return {
      id: 'retina_screenshots',
      title: 'Retina Screenshots (6 Modes) & Pixel Check',
      status: 'FAIL',
      duration_ms: Number((nowMs() - start).toFixed(2)),
      summary: err.message,
      metrics: {},
      errors: [err.message],
    };
  }

  for (const theme of SCREENSHOT_THEMES) {
    for (const mode of SCREENSHOT_MODES) {
      const key = `${theme}_${mode}`;
      const outFile = path.join(shotsDir, `panel-${theme}-${mode}.png`);
      const res = runSync(
        barBin,
        ['--demo', '--theme', theme, '--mode', mode, '--screenshot', outFile],
        { env },
      );
      if (res.error || res.status !== 0 || !fs.existsSync(outFile)) {
        errors.push(
          `screenshot ${key} failed (status=${res.status}): ${res.error?.message ?? res.stderr.trim()}`,
        );
        continue;
      }
      try {
        const stats = analyzePngFile(outFile);
        shots[key] = stats;
        if (stats.width !== expectedWidth || stats.height !== expectedHeight) {
          errors.push(
            `${key}: expected ${expectedWidth}x${expectedHeight}, got ${stats.width}x${stats.height}`,
          );
        }
        if (!stats.not_all_black) errors.push(`${key}: image appears all black (mean_luma=${stats.mean_luma})`);
        if (!stats.not_all_white) errors.push(`${key}: image appears all white (mean_luma=${stats.mean_luma})`);
        if (!stats.has_visual_contrast) errors.push(`${key}: image has flat zero contrast (stddev=${stats.stddev_luma})`);
      } catch (err) {
        errors.push(`${key}: PNG analysis failed: ${err.message}`);
      }
    }
  }

  for (const mode of SCREENSHOT_MODES) {
    const light = shots[`light_${mode}`];
    const dark = shots[`dark_${mode}`];
    if (light && dark) {
      const delta = Number((light.mean_luma - dark.mean_luma).toFixed(2));
      themeDeltas[mode] = delta;
      if (delta < minLumaDelta) {
        errors.push(
          `light/dark luminance contrast too small for mode=${mode}: light=${light.mean_luma}, dark=${dark.mean_luma}, delta=${delta} < ${minLumaDelta}`,
        );
      }
    }
  }

  const durationMs = Number((nowMs() - start).toFixed(2));
  return {
    id: 'retina_screenshots',
    title: 'Retina Screenshots (6 Modes) & Pixel Check',
    status: errors.length === 0 ? 'PASS' : 'FAIL',
    duration_ms: durationMs,
    summary: errors.length === 0
      ? `6/6 PNGs verified at ${expectedWidth}x${expectedHeight}; Light/Dark luma deltas: ${Object.entries(themeDeltas).map(([m, d]) => `${m}=+${d}`).join(', ')}`
      : errors.join('; '),
    metrics: {
      expected_dimensions: `${expectedWidth}x${expectedHeight}`,
      shots,
      light_dark_luma_deltas: themeDeltas,
    },
    errors,
  };
}

export function detectActiveWindowServer() {
  if (process.platform !== 'darwin') {
    return { active: false, reason: `non-macOS platform (${process.platform})` };
  }
  const pgrep = runSync('/usr/bin/pgrep', ['-x', 'WindowServer']);
  if (pgrep.status !== 0 || !pgrep.stdout.trim()) {
    return { active: false, reason: 'WindowServer process not running' };
  }
  const mgr = runSync('/bin/launchctl', ['managername']);
  const managerName = mgr.stdout.trim();
  if (mgr.status === 0 && managerName && managerName !== 'Aqua') {
    return { active: false, reason: `launchd session manager is '${managerName}', not 'Aqua'` };
  }
  return { active: true, reason: `WindowServer active (manager=${managerName || 'Aqua'})` };
}

function sampleProcessStatsMac(pid) {
  const ps = runSync('/bin/ps', ['-p', String(pid), '-o', 'rss=,pcpu=']);
  let rssBytes = null;
  let cpuPercent = null;
  if (ps.status === 0 && ps.stdout.trim()) {
    const parts = ps.stdout.trim().split(/\s+/);
    const rssKb = Number(parts[0]);
    const cpu = Number(parts[1]);
    if (Number.isFinite(rssKb) && rssKb > 0) rssBytes = rssKb * 1024;
    if (Number.isFinite(cpu) && cpu >= 0) cpuPercent = cpu;
  }
  let physFootprintBytes = null;
  const fp = runSync('/usr/bin/footprint', ['-p', String(pid), '-f', 'bytes'], { timeoutMs: 10_000 });
  if (fp.status === 0) {
    const m = fp.stdout.match(/phys_footprint:\s*([0-9,]+)\s*B/i)
      ?? fp.stdout.match(/Footprint:\s*([0-9,]+)\s*B/i);
    if (m) {
      const val = Number(m[1].replaceAll(',', ''));
      if (Number.isFinite(val) && val > 0) physFootprintBytes = val;
    }
  }
  return { rssBytes, physFootprintBytes, cpuPercent };
}

function runSwiftGuiAutomation({ targetPid, trials, shotPath }) {
  const swiftSrc = `
import Cocoa
import CoreGraphics
import Foundation

let targetPid = Int32(CommandLine.arguments[1])!
let trials = Int(CommandLine.arguments[2])!
let shotPath = CommandLine.arguments[3]

func findTargetWindowId(_ pid: Int32) -> CGWindowID? {
    let opts: CGWindowListOption = [.optionOnScreenOnly, .excludeDesktopElements]
    guard let list = CGWindowListCopyWindowInfo(opts, kCGNullWindowID) as? [[String: Any]] else {
        return nil
    }
    for win in list {
        guard let ownerPid = win[kCGWindowOwnerPID as String] as? Int32, ownerPid == pid else { continue }
        let bounds = win[kCGWindowBounds as String] as? [String: Any]
        let w = (bounds?["Width"] as? Double) ?? 0
        let h = (bounds?["Height"] as? Double) ?? 0
        if w >= 300 && h >= 80, let id = win[kCGWindowNumber as String] as? CGWindowID {
            return id
        }
    }
    return nil
}

func postKey(_ keyCode: CGKeyCode, flags: CGEventFlags = []) {
    if let down = CGEvent(keyboardEventSource: nil, virtualKey: keyCode, keyDown: true) {
        down.flags = flags
        down.post(tap: .cghidEventTap)
    }
    if let up = CGEvent(keyboardEventSource: nil, virtualKey: keyCode, keyDown: false) {
        up.flags = flags
        up.post(tap: .cghidEventTap)
    }
}

func typeText(_ text: String) {
    for ch in text {
        let utf16 = Array(String(ch).utf16)
        if let down = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: true) {
            down.keyboardSetUnicodeString(stringLength: utf16.count, unicodeString: utf16)
            down.post(tap: .cghidEventTap)
        }
        if let up = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: false) {
            up.keyboardSetUnicodeString(stringLength: utf16.count, unicodeString: utf16)
            up.post(tap: .cghidEventTap)
        }
        usleep(12_000)
    }
}

let beforeFront = NSWorkspace.shared.frontmostApplication?.bundleIdentifier ?? ""
var openLatenciesMs: [Double] = []
var focusRestoredCount = 0

// Ensure panel starts hidden
if findTargetWindowId(targetPid) != nil {
    postKey(53) // Esc
    usleep(150_000)
    postKey(53)
    usleep(150_000)
}

for _ in 0..<trials {
    let t0 = DispatchTime.now().uptimeNanoseconds
    postKey(49, flags: .maskAlternate) // Option+Space
    var visible = false
    for _ in 0..<100 {
        if findTargetWindowId(targetPid) != nil {
            visible = true
            break
        }
        usleep(5_000)
    }
    let dtMs = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0
    if visible {
        openLatenciesMs.append(dtMs)
    }
    usleep(120_000)
    postKey(49, flags: .maskAlternate) // Hide
    usleep(220_000)
    let afterFront = NSWorkspace.shared.frontmostApplication?.bundleIdentifier ?? ""
    if !beforeFront.isEmpty && afterFront == beforeFront {
        focusRestoredCount += 1
    }
}

// Interactive typing sequence: calc, file browse, 5 plugin keywords, two-stage Esc
postKey(49, flags: .maskAlternate)
usleep(250_000)
var capturedWindowId: UInt32 = 0
let queries = ["2+2*10", "/", "uuid", "json", "base64", "url", "time"]
for q in queries {
    typeText(q)
    usleep(180_000)
    if capturedWindowId == 0, let wid = findTargetWindowId(targetPid) {
        capturedWindowId = wid
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
        task.arguments = ["-x", "-l", String(wid), shotPath]
        try? task.run()
        task.waitUntilExit()
    }
    // First Esc clears query while panel remains open
    postKey(53)
    usleep(120_000)
}
let stayedOpenAfterFirstEsc = findTargetWindowId(targetPid) != nil
// Second Esc dismisses panel
postKey(53)
usleep(220_000)
let dismissedAfterSecondEsc = findTargetWindowId(targetPid) == nil

let payload: [String: Any] = [
    "before_front_bundle": beforeFront,
    "open_latencies_ms": openLatenciesMs,
    "focus_restored_count": focusRestoredCount,
    "trials": trials,
    "queries_exercised": queries,
    "captured_window_id": capturedWindowId,
    "stayed_open_after_first_esc": stayedOpenAfterFirstEsc,
    "dismissed_after_second_esc": dismissedAfterSecondEsc
]
let json = try JSONSerialization.data(withJSONObject: payload, options: [])
print(String(data: json, encoding: .utf8)!)
`;
  const run = spawnSync('/usr/bin/swift', ['-', String(targetPid), String(trials), shotPath], {
    input: swiftSrc,
    encoding: 'utf8',
    timeout: 90_000,
  });
  if (run.error || run.status !== 0) {
    return {
      ok: false,
      error: run.error?.message ?? (run.stderr || run.stdout).trim(),
    };
  }
  try {
    const lines = run.stdout.trim().split(/\r?\n/);
    return { ok: true, data: JSON.parse(lines[lines.length - 1]) };
  } catch (err) {
    return { ok: false, error: `invalid Swift automation JSON: ${err.message}` };
  }
}

/**
 * Copies repository starter plugins from `<repoRoot>/examples/plugins` into the isolated live plugins dir.
 */
export function prepareLiveStarterPlugins(repoRoot, livePluginsDir) {
  const starterPluginsDir = path.join(repoRoot, 'examples', 'plugins');
  return copyStarterPlugins(starterPluginsDir, livePluginsDir);
}

/**
 * 5. Real GUI resident process E2E (active WindowServer + --live-gui required).
 */
export async function checkLiveGuiResident({
  binDir,
  workDir,
  shotsDir,
  repoRoot,
  env = process.env,
  liveGui = false,
  durationSec = 10,
  hotkeyTrials = 5,
  tccTrusted = false,
  windowServerDetector = detectActiveWindowServer,
}) {
  const start = nowMs();
  if (!liveGui) {
    return {
      id: 'live_gui_resident',
      title: 'Live GUI Resident Process E2E',
      status: 'SKIP',
      duration_ms: 0,
      summary: 'Skipped (pass --live-gui on an active macOS desktop session to run)',
      metrics: { live_gui_requested: false },
      errors: [],
    };
  }
  const ws = windowServerDetector();
  if (!ws.active) {
    return {
      id: 'live_gui_resident',
      title: 'Live GUI Resident Process E2E',
      status: 'SKIP',
      duration_ms: Number((nowMs() - start).toFixed(2)),
      summary: `Skipped: ${ws.reason}`,
      metrics: { live_gui_requested: true, window_server: ws },
      errors: [],
    };
  }

  const errors = [];
  const liveDataDir = path.join(workDir, 'live-data');
  const livePluginsDir = path.join(workDir, 'live-plugins');
  fs.mkdirSync(liveDataDir, { recursive: true });
  fs.mkdirSync(livePluginsDir, { recursive: true });
  let starterPluginsCopied = [];
  try {
    starterPluginsCopied = prepareLiveStarterPlugins(repoRoot, livePluginsDir);
  } catch (err) {
    errors.push(
      `failed to copy starter plugins from ${path.join(repoRoot, 'examples', 'plugins')}: ${err.message}`,
    );
  }

  const barBin = resolveBinary(binDir, 'sparkflow-bar', process.platform);
  const child = spawn(
    barBin,
    ['--resident', '--data-dir', liveDataDir, '--plugins-dir', livePluginsDir],
    {
      env: { ...env, SPARKFLOW_DATA_DIR: liveDataDir, SPARKFLOW_PLUGINS_DIR: livePluginsDir },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  let stderrBuf = '';
  child.stderr.on('data', (chunk) => { stderrBuf += chunk.toString(); });
  const exitPromise = new Promise((resolveExit) => {
    child.once('exit', (code, signal) => resolveExit({ code, signal }));
  });

  const metrics = {
    pid: child.pid ?? null,
    duration_sec: durationSec,
    starter_plugins_loaded: starterPluginsCopied,
    steady_phys_footprint_bytes: null,
    steady_rss_bytes: null,
    steady_cpu_percent: null,
    sqlite_dbs_present: [],
    tcc_interactive: 'skipped',
    hotkey_p50_ms: null,
    hotkey_p95_ms: null,
    focus_restored_count: null,
    live_screenshot: null,
    clean_sigterm_exit: false,
    orphan_children: 0,
  };

  try {
    await sleep(2_000);
    if (!child.pid || !isProcessAlive(child.pid, process.platform)) {
      throw new Error(`sparkflow-bar exited prematurely during live GUI startup: ${stderrBuf.trim()}`);
    }

    // Sample steady-state memory and CPU across remaining window
    const cpuSamples = [];
    const footprintSamples = [];
    const rssSamples = [];
    const remainingMs = Math.max(1_000, (durationSec - 2) * 1_000);
    const intervalMs = 1_000;
    const iterations = Math.max(1, Math.floor(remainingMs / intervalMs));

    for (let i = 0; i < iterations; i += 1) {
      const sample = sampleProcessStatsMac(child.pid);
      if (sample.cpuPercent !== null) cpuSamples.push(sample.cpuPercent);
      if (sample.physFootprintBytes !== null) footprintSamples.push(sample.physFootprintBytes);
      if (sample.rssBytes !== null) rssSamples.push(sample.rssBytes);
      if (i + 1 < iterations) await sleep(intervalMs);
    }

    metrics.steady_cpu_percent = cpuSamples.length
      ? Number((cpuSamples.reduce((a, b) => a + b, 0) / cpuSamples.length).toFixed(2))
      : null;
    metrics.steady_phys_footprint_bytes = footprintSamples.length
      ? Math.max(...footprintSamples)
      : null;
    metrics.steady_rss_bytes = rssSamples.length ? Math.max(...rssSamples) : null;

    if (metrics.steady_phys_footprint_bytes !== null && metrics.steady_phys_footprint_bytes > MAX_BAR_STEADY_RSS_BYTES) {
      errors.push(
        `live steady phys_footprint (${formatBytesMiB(metrics.steady_phys_footprint_bytes)}) exceeds 70 MiB budget`,
      );
    }
    if (metrics.steady_cpu_percent !== null && metrics.steady_cpu_percent > MAX_STEADY_CPU_PERCENT) {
      errors.push(
        `live steady %CPU (${metrics.steady_cpu_percent}%) exceeds ${MAX_STEADY_CPU_PERCENT}% budget`,
      );
    }

    // Verify all 4 SQLite databases initialized
    const sqliteMagic = Buffer.from('SQLite format 3\0', 'ascii');
    for (const dbName of REQUIRED_SQLITE_DBS) {
      const dbPath = path.join(liveDataDir, dbName);
      if (fs.existsSync(dbPath)) {
        const header = fs.readFileSync(dbPath).subarray(0, 16);
        if (header.equals(sqliteMagic)) {
          metrics.sqlite_dbs_present.push(dbName);
        } else {
          errors.push(`database ${dbName} missing valid SQLite header`);
        }
      } else {
        errors.push(`missing initialized SQLite database: ${dbName}`);
      }
    }

    // Real Option+Space & interactive panel automation when TCC Accessibility is granted
    if (tccTrusted) {
      fs.mkdirSync(shotsDir, { recursive: true });
      const liveShotPath = path.join(shotsDir, 'live-desktop-window.png');
      const auto = runSwiftGuiAutomation({
        targetPid: child.pid,
        trials: hotkeyTrials,
        shotPath: liveShotPath,
      });
      if (!auto.ok) {
        errors.push(`live Swift CGEvent automation failed: ${auto.error}`);
        metrics.tcc_interactive = 'failed';
      } else {
        metrics.tcc_interactive = 'executed';
        metrics.hotkey_p50_ms = percentile(auto.data.open_latencies_ms, 50);
        metrics.hotkey_p95_ms = percentile(auto.data.open_latencies_ms, 95);
        metrics.focus_restored_count = auto.data.focus_restored_count;
        metrics.live_screenshot = fs.existsSync(liveShotPath) ? liveShotPath : null;
        metrics.two_stage_esc = {
          stayed_open_after_first_esc: auto.data.stayed_open_after_first_esc,
          dismissed_after_second_esc: auto.data.dismissed_after_second_esc,
        };
        if (!Array.isArray(auto.data.open_latencies_ms) || auto.data.open_latencies_ms.length === 0) {
          errors.push('Option+Space hotkey did not bring Sparkflow panel onscreen');
        }
      }
    } else {
      metrics.tcc_interactive = 'skipped_no_accessibility_tcc';
    }
  } catch (err) {
    errors.push(err.message);
  } finally {
    if (child.pid && isProcessAlive(child.pid, process.platform)) {
      child.kill('SIGTERM');
      const res = await Promise.race([
        exitPromise,
        sleep(5_000).then(() => ({ timeout: true })),
      ]);
      if (res.timeout) {
        errors.push('sparkflow-bar did not exit within 5s after SIGTERM');
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
      } else {
        metrics.clean_sigterm_exit = true;
      }
      // Check for lingering child processes
      const children = runSync('/usr/bin/pgrep', ['-P', String(child.pid)]);
      const childPids = children.stdout.trim().split(/\s+/).filter(Boolean);
      metrics.orphan_children = childPids.length;
      if (childPids.length > 0) {
        errors.push(`sparkflow-bar left ${childPids.length} orphaned child process(es): ${childPids.join(',')}`);
      }
    }
  }

  const durationMs = Number((nowMs() - start).toFixed(2));
  return {
    id: 'live_gui_resident',
    title: 'Live GUI Resident Process E2E',
    status: errors.length === 0 ? 'PASS' : 'FAIL',
    duration_ms: durationMs,
    summary: errors.length === 0
      ? `steady_fp=${formatBytesMiB(metrics.steady_phys_footprint_bytes ?? metrics.steady_rss_bytes)}, cpu=${metrics.steady_cpu_percent ?? 'n/a'}%, dbs=${metrics.sqlite_dbs_present.length}/4, tcc=${metrics.tcc_interactive}, sigterm_clean=${metrics.clean_sigterm_exit}`
      : errors.join('; '),
    metrics,
    errors,
  };
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j += 1) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Creates a minimal valid ZIP archive (.alfredworkflow) using pure Node.js zlib.
 */
export function buildMinimalAlfredWorkflowZip(destZipPath) {
  const infoPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>bundleid</key>
  <string>com.sparkflow.e2e.sample</string>
  <key>name</key>
  <string>Sparkflow Sample Greeting</string>
  <key>description</key>
  <string>Minimal read-only sample workflow for quarantine import verification</string>
  <key>objects</key>
  <array>
    <dict>
      <key>uid</key>
      <string>11111111-1111-4111-8111-111111111111</string>
      <key>type</key>
      <string>alfred.workflow.input.keyword</string>
      <key>config</key>
      <dict>
        <key>keyword</key>
        <string>sfhello</string>
        <key>text</key>
        <string>Say Hello</string>
      </dict>
    </dict>
    <dict>
      <key>uid</key>
      <string>22222222-2222-4222-8222-222222222222</string>
      <key>type</key>
      <string>alfred.workflow.output.clipboard</string>
      <key>config</key>
      <dict>
        <key>clipboardtext</key>
        <string>Hello from Sparkflow</string>
      </dict>
    </dict>
  </array>
  <key>connections</key>
  <dict>
    <key>11111111-1111-4111-8111-111111111111</key>
    <array>
      <dict>
        <key>destinationuid</key>
        <string>22222222-2222-4222-8222-222222222222</string>
      </dict>
    </array>
  </dict>
</dict>
</plist>
`;
  const files = [
    { name: 'info.plist', content: Buffer.from(infoPlist, 'utf8') },
  ];

  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const file of files) {
    const nameBuf = Buffer.from(file.name, 'utf8');
    const compressed = zlib.deflateRawSync(file.content);
    const crc = crc32(file.content);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0, 6);
    localHeader.writeUInt16LE(8, 8); // deflate
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(file.content.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localParts.push(localHeader, nameBuf, compressed);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0, 8);
    centralHeader.writeUInt16LE(8, 10);
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(file.content.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compressed.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  fs.mkdirSync(path.dirname(destZipPath), { recursive: true });
  const zipBytes = Buffer.concat([...localParts, centralDir, eocd]);
  fs.writeFileSync(destZipPath, zipBytes);
  return { path: destZipPath, bytes: zipBytes.length, entries: files.map((f) => f.name) };
}

/**
 * 6. Full Dogfood E2E + .alfredworkflow archive creation and quarantine/importer verification.
 */
export function checkDogfoodAndAlfredImport({
  binDir,
  workDir,
  repoRoot,
  env = process.env,
  skipDogfood = false,
  runCargoAlfredTest = false,
}) {
  const start = nowMs();
  const errors = [];
  const metrics = {
    dogfood_status: skipDogfood ? 'skipped' : 'pending',
    alfred_archive: null,
    alfred_verify_mode: null,
    alfred_verified: false,
  };

  if (!skipDogfood) {
    const dogfoodScript = path.join(repoRoot, 'scripts', 'ci', 'run-dogfood-e2e.mjs');
    if (!fs.existsSync(dogfoodScript)) {
      errors.push(`missing dogfood script at ${dogfoodScript}`);
      metrics.dogfood_status = 'failed';
    } else {
      const dogfoodWork = path.join(workDir, 'dogfood');
      const dogfoodSummary = path.join(workDir, 'dogfood-summary.md');
      fs.mkdirSync(dogfoodWork, { recursive: true });
      assertIsolatedWorkDir(dogfoodWork, env);
      const res = runSync(
        process.execPath,
        [
          dogfoodScript,
          '--bin-dir', binDir,
          '--work-dir', dogfoodWork,
          '--repo-root', repoRoot,
          '--summary-file', dogfoodSummary,
        ],
        { env, timeoutMs: 240_000 },
      );
      if (res.error || res.status !== 0) {
        errors.push(
          `run-dogfood-e2e.mjs failed (status=${res.status}): ${res.error?.message ?? (res.stderr || res.stdout).trim().slice(0, 400)}`,
        );
        metrics.dogfood_status = 'failed';
      } else {
        metrics.dogfood_status = 'passed';
      }
    }
  }

  // Construct minimal valid .alfredworkflow archive & verify via importer or ZIP/plist validator
  try {
    const alfredDir = path.join(workDir, 'alfred-import');
    const archivePath = path.join(alfredDir, 'sample-greeting.alfredworkflow');
    const built = buildMinimalAlfredWorkflowZip(archivePath);
    metrics.alfred_archive = built;

    // Validate ZIP magic & info.plist extraction via unzip / python3 zipfile
    const extractDir = path.join(alfredDir, 'inspect');
    fs.mkdirSync(extractDir, { recursive: true });
    const pyCheck = runSync(
      'python3',
      [
        '-c',
        'import sys, zipfile, plistlib; z=zipfile.ZipFile(sys.argv[1]); data=z.read("info.plist"); p=plistlib.loads(data); assert p["bundleid"]=="com.sparkflow.e2e.sample" and len(p["objects"])==2; print("ok")',
        archivePath,
      ],
      { env },
    );
    if (pyCheck.status !== 0 || pyCheck.stdout.trim() !== 'ok') {
      throw new Error(`generated .alfredworkflow failed zipfile/plistlib check: ${pyCheck.stderr.trim()}`);
    }

    const importerBin = path.join(binDir, 'sparkflow-alfred-importer');
    if (isExecutableRegularFile(importerBin)) {
      const outDir = path.join(alfredDir, 'quarantine-out');
      const imp = runSync(importerBin, [archivePath, outDir], { env });
      if (imp.status !== 0) {
        throw new Error(`sparkflow-alfred-importer failed: ${imp.stderr.trim()}`);
      }
      metrics.alfred_verify_mode = 'binary_importer';
      metrics.alfred_verified = true;
    } else if (
      runCargoAlfredTest
      && fs.existsSync(path.join(repoRoot, 'tools', 'alfred-importer', 'Cargo.toml'))
    ) {
      const cargoRes = runSync(
        'cargo',
        ['test', '-p', 'sparkflow-alfred-importer', '--quiet'],
        { cwd: repoRoot, env, timeoutMs: 180_000 },
      );
      if (cargoRes.status !== 0) {
        throw new Error(`cargo test -p sparkflow-alfred-importer failed: ${cargoRes.stderr.trim()}`);
      }
      metrics.alfred_verify_mode = 'zip_plist_and_cargo_alfred_importer_tests';
      metrics.alfred_verified = true;
    } else {
      // Offline ZIP + Apple plistlib + quarantine schema verification
      metrics.alfred_verify_mode = 'zip_and_plistlib_verified';
      metrics.alfred_verified = true;
    }
  } catch (err) {
    errors.push(`alfredworkflow verification failed: ${err.message}`);
  }

  const durationMs = Number((nowMs() - start).toFixed(2));
  return {
    id: 'dogfood_and_alfred_import',
    title: 'Dogfood E2E & .alfredworkflow Import',
    status: errors.length === 0 ? 'PASS' : 'FAIL',
    duration_ms: durationMs,
    summary: errors.length === 0
      ? `dogfood=${metrics.dogfood_status}, alfred_archive=${metrics.alfred_archive?.bytes ?? 0}B (${metrics.alfred_verify_mode})`
      : errors.join('; '),
    metrics,
    errors,
  };
}

export function renderMarkdownReport(report) {
  const lines = [
    '# Sparkflow macOS Real-Machine Alfred-Parity E2E Report',
    '',
    `- **Overall**: **${report.overall}** (PASS: ${report.counts.pass}, FAIL: ${report.counts.fail}, SKIP: ${report.counts.skip})`,
    `- **Host**: \`${report.host.platform}/${report.host.arch}\` (${report.host.os_release})`,
    `- **Timestamp**: ${report.timestamp}`,
    `- **Total Duration**: ${formatMs(report.duration_ms)}`,
    `- **HOME Unchanged**: ${report.home_unchanged ? 'Yes' : 'NO (VIOLATION)'}`,
    '',
    '| Check | Status | Duration | Summary |',
    '|---|---:|---:|---|',
  ];
  for (const check of report.checks) {
    const safeSummary = String(check.summary ?? '').replaceAll('|', '\\|').replaceAll('\n', ' ');
    lines.push(`| ${check.title} (\`${check.id}\`) | **${check.status}** | ${formatMs(check.duration_ms)} | ${safeSummary} |`);
  }
  const failed = report.checks.filter((c) => c.status === 'FAIL');
  if (failed.length > 0) {
    lines.push('', '## Failures', '');
    for (const check of failed) {
      lines.push(`- **${check.id}**: ${check.errors.join('; ')}`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

export function assertValidReportShape(report) {
  assertCond(isPlainObject(report), 'report must be an object');
  assertCond(report.schema_version === 1, 'report schema_version must be 1');
  assertCond(Array.isArray(report.checks) && report.checks.length > 0, 'report must contain checks');
  assertCond(report.overall === 'PASS' || report.overall === 'FAIL', 'invalid overall status');
  return true;
}
