#!/usr/bin/env node
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import {
  analyzePngFile,
  assertValidReportShape,
  buildMinimalAlfredWorkflowZip,
  checkAppKitMemory,
  checkBundleAndPermissions,
  checkCoreBenchmarks,
  checkLiveGuiResident,
  checkRetinaScreenshots,
  parseArgs,
  percentile,
  prepareLiveStarterPlugins,
  renderMarkdownReport,
  runRealMachineSuite,
} from './real-machine-e2e.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, '../..');
const BUILD_BUNDLE_SCRIPT = path.join(SCRIPT_DIR, 'build-app-bundle.sh');
const LOGIN_ITEM_SCRIPT = path.join(SCRIPT_DIR, 'login-item.sh');
const REAL_E2E_SCRIPT = path.join(SCRIPT_DIR, 'real-machine-e2e.mjs');

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeExecutable(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, { mode: 0o755 });
  fs.chmodSync(filePath, 0o755);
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

function pngChunk(type, data) {
  const tag = Buffer.from(type, 'ascii');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([tag, data])), 0);
  return Buffer.concat([len, tag, data, crc]);
}

/**
 * Generates a real 8-bit RGB PNG with two horizontal bands so luminance & contrast are deterministic.
 */
function writeSyntheticPng(filePath, width, height, rgbTop, rgbBottom) {
  const stride = width * 3;
  const raw = Buffer.alloc((stride + 1) * height);
  const splitY = Math.floor(height / 2);
  for (let y = 0; y < height; y += 1) {
    const rowOff = y * (stride + 1);
    raw[rowOff] = 0; // filter None
    const [r, g, b] = y < splitY ? rgbTop : rgbBottom;
    for (let x = 0; x < width; x += 1) {
      const p = rowOff + 1 + x * 3;
      raw[p] = r;
      raw[p + 1] = g;
      raw[p + 2] = b;
    }
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 2; // RGB
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;
  const png = Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', zlib.deflateSync(raw, { level: 1 })),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, png);
}

function createMockBinaries(binDir, {
  benchHot5kP95 = 1.4,
  rssPhysBytes = 42 * 1024 * 1024,
  blackScreenshots = false,
} = {}) {
  const nodeBin = process.execPath;

  writeExecutable(
    path.join(binDir, 'sparkflow-helper'),
    `#!${nodeBin}
const args = process.argv.slice(2);
if (args.includes('--self-test')) {
  console.log(JSON.stringify({
    schema_version: 1,
    binary: 'sparkflow-helper',
    version: '0.1.0',
    passed: true,
    tcc: {
      platform: process.platform,
      accessibility_trusted: false,
      accessibility_permission: 'denied',
      secure_input_enabled: false,
      event_tap_available: false,
      note: 'mock tcc'
    },
    snippets_loaded: 1,
    checks: [{ name: 'secure_input_guard', passed: true, detail: 'ok', metrics: {} }]
  }));
  process.exit(0);
}
if (args.includes('--version')) {
  console.log('sparkflow-helper 0.1.0');
  process.exit(0);
}
console.log('sparkflow-helper mock');
`,
  );

  writeExecutable(
    path.join(binDir, 'sparkflow-bar'),
    `#!${nodeBin}
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const args = process.argv.slice(2);
const flagVal = (flag) => {
  const idx = args.indexOf(flag);
  return idx >= 0 ? args[idx + 1] : null;
};

if (args.includes('--measure-rss')) {
  const steady = args.includes('--steady');
  const fp = steady ? ${rssPhysBytes} : ${Math.floor(rssPhysBytes * 0.9)};
  console.log(\`phys_footprint=\${fp} resident_size=\${fp + 10485760} rss_kb=\${Math.round(fp / 1024)} render_ms=11.250\`);
  process.exit(0);
}

const shot = flagVal('--screenshot');
if (shot) {
  const theme = flagVal('--theme') || 'light';
  const black = ${blackScreenshots ? 'true' : 'false'};
  const w = 1520, h = 920;
  const top = black ? [0, 0, 0] : (theme === 'dark' ? [21, 23, 29] : [250, 251, 252]);
  const bot = black ? [0, 0, 0] : (theme === 'dark' ? [45, 52, 70] : [215, 224, 238]);
  const stride = w * 3;
  const raw = Buffer.alloc((stride + 1) * h);
  for (let y = 0; y < h; y += 1) {
    const off = y * (stride + 1);
    raw[off] = 0;
    const c = y < h / 2 ? top : bot;
    for (let x = 0; x < w; x += 1) {
      const p = off + 1 + x * 3;
      raw[p] = c[0]; raw[p + 1] = c[1]; raw[p + 2] = c[2];
    }
  }
  const crc32 = (buf) => {
    let crc = 0xffffffff;
    for (let i = 0; i < buf.length; i += 1) {
      crc ^= buf[i];
      for (let j = 0; j < 8; j += 1) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
    return (crc ^ 0xffffffff) >>> 0;
  };
  const chunk = (t, d) => {
    const tag = Buffer.from(t, 'ascii');
    const len = Buffer.alloc(4); len.writeUInt32BE(d.length, 0);
    const cbuf = Buffer.alloc(4); cbuf.writeUInt32BE(crc32(Buffer.concat([tag, d])), 0);
    return Buffer.concat([len, tag, d, cbuf]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 2;
  const png = Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    chunk('IDAT', zlib.deflateSync(raw, { level: 1 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
  fs.mkdirSync(path.dirname(shot), { recursive: true });
  fs.writeFileSync(shot, png);
  console.log(\`sparkflow-bar screenshot exported to \${shot} (\${png.length} bytes)\`);
  process.exit(0);
}
console.log('sparkflow-bar 0.1.0');
`,
  );

  writeExecutable(
    path.join(binDir, 'sparkflow-benchmark-runner'),
    `#!${nodeBin}
const report = {
  schema_version: 1,
  suite: 'all',
  runner: 'mock',
  release_profile: true,
  enforce: true,
  passed: true,
  metrics: [
    { name: '5k_hot_index_cold_query', percentile: { p50_ms: 0.8, p95_ms: ${benchHot5kP95}, p99_ms: ${benchHot5kP95 + 0.3}, samples: 50 }, budget_ms: 5.0, passed: true, detail: 'ok' },
    { name: '50k_mixed_cjk_emoji_cold_query', percentile: { p50_ms: 4.1, p95_ms: 7.2, p99_ms: 9.0, samples: 50 }, budget_ms: 15.0, passed: true, detail: 'ok' },
    { name: 'selection_move_and_ui_snapshot_rebuild', percentile: { p50_ms: 0.9, p95_ms: 2.1, p99_ms: 3.0, samples: 1000 }, budget_ms: 8.0, passed: true, detail: 'ok' },
    { name: 'steady_state_multiturn_clipboard_256', percentile: { p50_ms: 2.2, p95_ms: 5.5, p99_ms: 7.1, samples: 64 }, budget_ms: 15.0, passed: true, detail: 'ok' },
    { name: 'plugin_fanout_100_summary', percentile: { p50_ms: 18.0, p95_ms: 24.0, p99_ms: 29.0, samples: 4 }, budget_ms: 120.0, passed: true, detail: 'ok' }
  ],
  memory: { rss_bytes: 32000000, phys_footprint_bytes: 28000000, working_set_bytes: null, source: 'mock' },
  steady_state: { clipboard_entries: 256, turns: 64, queries_executed: 64, selection_moves: 64, snapshots_validated: 64, memory: { rss_bytes: 32000000, phys_footprint_bytes: 28000000, working_set_bytes: null, source: 'mock' } },
  fuzzy_queries_exercised: { total: 40, cjk: 20, ascii: 20 },
  plugin_fanout: { plugins: 100, batches: 4, timeout_ms: 120, accepted: 392, timed_out: 4, failed: 4, stale_dropped: 4 }
};
console.log(JSON.stringify(report));
`,
  );

  for (const name of ['sparkflow-wasm-host', 'sparkflow-script-host', 'sparkflow-studio']) {
    writeExecutable(path.join(binDir, name), `#!/usr/bin/env bash\necho "${name} 0.1.0"\n`);
  }
}

test('build-app-bundle.sh supports --dry-run and produces valid Sparkflow.app layout', () => {
  const tmp = makeTempDir('sparkflow-bundle-test-');
  try {
    const binDir = path.join(tmp, 'bin');
    const outDir = path.join(tmp, 'bundle-out');
    const studioWeb = path.join(tmp, 'studio-dist');
    createMockBinaries(binDir);
    fs.mkdirSync(studioWeb, { recursive: true });
    fs.writeFileSync(path.join(studioWeb, 'index.html'), '<!doctype html><title>Studio</title>');

    // 1. Dry run leaves filesystem untouched
    const dry = spawnSync(
      'bash',
      [
        BUILD_BUNDLE_SCRIPT,
        '--bin-dir', binDir,
        '--out-dir', outDir,
        '--version', '1.2.3',
        '--studio-web-dir', studioWeb,
        '--dry-run',
      ],
      { encoding: 'utf8' },
    );
    assert.equal(dry.status, 0, dry.stderr);
    assert.match(dry.stdout, /\[dry-run\] Sparkflow\.app build plan/);
    assert.equal(fs.existsSync(outDir), false, 'dry-run must not create outDir');

    // 2. Real build
    const build = spawnSync(
      'bash',
      [
        BUILD_BUNDLE_SCRIPT,
        '--bin-dir', binDir,
        '--out-dir', outDir,
        '--version', '1.2.3',
        '--studio-web-dir', studioWeb,
      ],
      { encoding: 'utf8' },
    );
    assert.equal(build.status, 0, `stderr=${build.stderr}`);

    const app = path.join(outDir, 'Sparkflow.app');
    const plist = fs.readFileSync(path.join(app, 'Contents', 'Info.plist'), 'utf8');
    assert.match(plist, /<key>CFBundleIdentifier<\/key><string>com\.sparkflow\.bar<\/string>/);
    assert.match(plist, /<key>CFBundleName<\/key><string>Sparkflow<\/string>/);
    assert.match(plist, /<key>CFBundleExecutable<\/key><string>sparkflow-bar<\/string>/);
    assert.match(plist, /<key>LSUIElement<\/key><true\/>/);
    assert.match(plist, /<key>NSAppleEventsUsageDescription<\/key><string>[^<]+Apple Events[^<]+<\/string>/);
    assert.match(plist, /<key>NSHighResolutionCapable<\/key><true\/>/);
    assert.match(plist, /<key>LSMinimumSystemVersion<\/key><string>13\.0<\/string>/);

    for (const bin of [
      'sparkflow-bar',
      'sparkflow-wasm-host',
      'sparkflow-script-host',
      'sparkflow-helper',
      'sparkflow-studio',
    ]) {
      const p = path.join(app, 'Contents', 'MacOS', bin);
      const st = fs.lstatSync(p);
      assert.equal(st.isFile() && !st.isSymbolicLink(), true, `${bin} in Contents/MacOS must be regular file`);
      assert.notEqual(st.mode & 0o111, 0, `${bin} must be executable`);
    }
    for (const helper of [
      'sparkflow-wasm-host',
      'sparkflow-script-host',
      'sparkflow-helper',
      'sparkflow-studio',
    ]) {
      const p = path.join(app, 'Contents', 'Helpers', helper);
      const st = fs.lstatSync(p);
      assert.equal(st.isFile() && !st.isSymbolicLink(), true, `${helper} in Contents/Helpers must be regular file`);
      assert.notEqual(st.mode & 0o111, 0, `${helper} in Contents/Helpers must be executable`);
    }

    assert.equal(
      fs.existsSync(path.join(app, 'Contents', 'Resources', 'studio-web', 'index.html')),
      true,
      'studio-web should be bundled',
    );
    const meta = JSON.parse(
      fs.readFileSync(path.join(app, 'Contents', 'Resources', 'bundle-metadata.json'), 'utf8'),
    );
    assert.equal(meta.bundle_id, 'com.sparkflow.bar');
    assert.equal(meta.version, '1.2.3');
    assert.equal(meta.studio_web_bundled, true);

    if (process.platform === 'darwin') {
      const icnsPath = path.join(app, 'Contents', 'Resources', 'AppIcon.icns');
      assert.equal(fs.existsSync(icnsPath), true, 'AppIcon.icns should be generated on macOS');
      assert.equal(fs.readFileSync(icnsPath).subarray(0, 4).toString('ascii'), 'icns');
    }

    // 3. Invalid semver fails closed
    const badVer = spawnSync(
      'bash',
      [BUILD_BUNDLE_SCRIPT, '--bin-dir', binDir, '--out-dir', outDir, '--version', 'not-semver'],
      { encoding: 'utf8' },
    );
    assert.equal(badVer.status, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('login-item.sh manages com.sparkflow.bar.plist strictly inside --launch-agents-dir', () => {
  const tmp = makeTempDir('sparkflow-login-item-test-');
  try {
    const fakeApp = path.join(tmp, "Apps & 'Tools'", 'Sparkflow.app');
    const fakeBin = path.join(fakeApp, 'Contents', 'MacOS', 'sparkflow-bar');
    const agentsDir = path.join(tmp, 'LaunchAgents');
    const dataDir = path.join(tmp, 'data');
    const fakeHome = path.join(tmp, 'fake-home');
    fs.mkdirSync(fakeHome, { recursive: true });
    writeExecutable(fakeBin, '#!/usr/bin/env bash\necho ok\n');

    // Default (no --launch-agents-dir) dry-run targets ~/Library/Logs/Sparkflow (not /tmp) and writes nothing
    const defaultDry = spawnSync(
      'bash',
      [LOGIN_ITEM_SCRIPT, '--install', fakeApp, '--dry-run'],
      { encoding: 'utf8', env: { ...process.env, HOME: fakeHome } },
    );
    assert.equal(defaultDry.status, 0, defaultDry.stderr);
    assert.match(defaultDry.stdout, /Library\/Logs\/Sparkflow\/sparkflow-bar\.stdout\.log/);
    assert.match(defaultDry.stdout, /Library\/Logs\/Sparkflow\/sparkflow-bar\.stderr\.log/);
    assert.doesNotMatch(defaultDry.stdout, /<string>\/tmp\//);
    assert.equal(fs.existsSync(path.join(fakeHome, 'Library')), false, 'dry-run must not create ~/Library');

    // Initial status: not installed
    const st0 = spawnSync(
      'bash',
      [LOGIN_ITEM_SCRIPT, '--status', '--launch-agents-dir', agentsDir, '--json'],
      { encoding: 'utf8' },
    );
    assert.equal(st0.status, 0, st0.stderr);
    const st0Json = JSON.parse(st0.stdout);
    assert.equal(st0Json.installed, false);
    assert.equal(st0Json.isolated, true);
    assert.equal(st0Json.launchctl, 'skipped');

    // Dry-run install creates nothing
    const dry = spawnSync(
      'bash',
      [
        LOGIN_ITEM_SCRIPT,
        '--install', fakeApp,
        '--launch-agents-dir', agentsDir,
        '--dry-run',
        '--json',
      ],
      { encoding: 'utf8' },
    );
    assert.equal(dry.status, 0, dry.stderr);
    assert.equal(JSON.parse(dry.stdout).dry_run, true);
    assert.equal(fs.existsSync(path.join(agentsDir, 'com.sparkflow.bar.plist')), false);
    assert.equal(fs.existsSync(path.join(agentsDir, 'Logs')), false);

    // Real isolated install with XML special chars (& and ') in path
    const inst = spawnSync(
      'bash',
      [
        LOGIN_ITEM_SCRIPT,
        '--install', fakeApp,
        '--launch-agents-dir', agentsDir,
        '--data-dir', dataDir,
        '--hotkey', 'alt+space',
        '--json',
      ],
      { encoding: 'utf8' },
    );
    assert.equal(inst.status, 0, inst.stderr);
    const instJson = JSON.parse(inst.stdout);
    assert.equal(instJson.label, 'com.sparkflow.bar');
    assert.equal(instJson.isolated, true);
    assert.equal(instJson.launchctl, 'skipped');

    // Isolated log directory lives under --launch-agents-dir/Logs with 0700 permissions (never /tmp or $HOME)
    const isolatedLogDir = path.join(agentsDir, 'Logs');
    assert.equal(fs.existsSync(isolatedLogDir), true, 'isolated Logs directory should be created');
    assert.equal(fs.statSync(isolatedLogDir).mode & 0o777, 0o700, 'log directory must be chmod 700');
    assert.equal(instJson.log_dir, fs.realpathSync(isolatedLogDir));

    const plistPath = path.join(agentsDir, 'com.sparkflow.bar.plist');
    assert.equal(fs.existsSync(plistPath), true);
    const xml = fs.readFileSync(plistPath, 'utf8');
    assert.match(xml, /<string>com\.sparkflow\.bar<\/string>/);
    assert.match(xml, /Apps &amp; &apos;Tools&apos;\/Sparkflow\.app\/Contents\/MacOS\/sparkflow-bar/);
    assert.match(xml, /<string>--resident<\/string>/);
    assert.match(xml, /<string>--data-dir<\/string>/);
    assert.match(xml, /<string>alt\+space<\/string>/);
    assert.match(xml, /<key>RunAtLoad<\/key>\s*<true\/>/);
    assert.match(xml, /LaunchAgents\/Logs\/sparkflow-bar\.stdout\.log/);
    assert.match(xml, /LaunchAgents\/Logs\/sparkflow-bar\.stderr\.log/);
    assert.doesNotMatch(xml, /<string>\/tmp\//);

    // Status after install unescapes XML entities cleanly
    const st1 = spawnSync(
      'bash',
      [LOGIN_ITEM_SCRIPT, '--status', '--launch-agents-dir', agentsDir, '--json'],
      { encoding: 'utf8' },
    );
    assert.equal(st1.status, 0, st1.stderr);
    const st1Json = JSON.parse(st1.stdout);
    assert.equal(st1Json.installed, true);
    assert.equal(st1Json.valid_plist, true);
    assert.equal(st1Json.program, fs.realpathSync(fakeBin));
    assert.doesNotMatch(st1Json.program, /&amp;|&apos;|&quot;|&lt;|&gt;/);

    // Uninstall dry-run preserves plist
    const unDry = spawnSync(
      'bash',
      [LOGIN_ITEM_SCRIPT, '--uninstall', '--launch-agents-dir', agentsDir, '--dry-run', '--json'],
      { encoding: 'utf8' },
    );
    assert.equal(unDry.status, 0, unDry.stderr);
    assert.equal(fs.existsSync(plistPath), true);

    // Real uninstall removes plist, second uninstall is idempotent
    const un1 = spawnSync(
      'bash',
      [LOGIN_ITEM_SCRIPT, '--uninstall', '--launch-agents-dir', agentsDir, '--json'],
      { encoding: 'utf8' },
    );
    assert.equal(un1.status, 0, un1.stderr);
    assert.equal(JSON.parse(un1.stdout).removed, true);
    assert.equal(fs.existsSync(plistPath), false);

    const un2 = spawnSync(
      'bash',
      [LOGIN_ITEM_SCRIPT, '--uninstall', '--launch-agents-dir', agentsDir, '--json'],
      { encoding: 'utf8' },
    );
    assert.equal(un2.status, 0, un2.stderr);
    assert.equal(JSON.parse(un2.stdout).removed, false);

    // Rejects mutually exclusive actions
    const bad = spawnSync(
      'bash',
      [LOGIN_ITEM_SCRIPT, '--status', '--uninstall', '--launch-agents-dir', agentsDir],
      { encoding: 'utf8' },
    );
    assert.equal(bad.status, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('real-machine-e2e helpers analyze PNG dimensions, luminance contrast, and .alfredworkflow zip', () => {
  const tmp = makeTempDir('sparkflow-e2e-helpers-test-');
  try {
    const lightPng = path.join(tmp, 'light.png');
    const darkPng = path.join(tmp, 'dark.png');
    const blackPng = path.join(tmp, 'black.png');
    writeSyntheticPng(lightPng, 1520, 920, [250, 251, 252], [220, 226, 236]);
    writeSyntheticPng(darkPng, 1520, 920, [21, 23, 29], [45, 52, 70]);
    writeSyntheticPng(blackPng, 1520, 920, [0, 0, 0], [0, 0, 0]);

    const lightStats = analyzePngFile(lightPng);
    const darkStats = analyzePngFile(darkPng);
    const blackStats = analyzePngFile(blackPng);

    assert.equal(lightStats.width, 1520);
    assert.equal(lightStats.height, 920);
    assert.equal(lightStats.not_all_black, true);
    assert.equal(lightStats.not_all_white, true);
    assert.equal(lightStats.has_visual_contrast, true);
    assert.ok(lightStats.mean_luma - darkStats.mean_luma > 150);
    assert.equal(blackStats.not_all_black, false);

    const zipPath = path.join(tmp, 'sample.alfredworkflow');
    const built = buildMinimalAlfredWorkflowZip(zipPath);
    assert.ok(built.bytes > 100);
    assert.equal(fs.readFileSync(zipPath).subarray(0, 4).toString('hex'), '504b0304');
    assert.equal(percentile([10, 20, 30, 40, 50], 50), 30);
    assert.equal(percentile([10, 20, 30, 40, 50], 95), 50);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('real-machine-e2e.mjs runs full isolated suite, emits JSON + Markdown, and catches gate violations', async () => {
  const tmp = makeTempDir('sparkflow-e2e-suite-test-');
  try {
    const binDir = path.join(tmp, 'bin');
    const bundleOut = path.join(tmp, 'bundle');
    const workDir = path.join(tmp, 'work');
    const shotsDir = path.join(tmp, 'shots');
    createMockBinaries(binDir);

    const built = spawnSync(
      'bash',
      [BUILD_BUNDLE_SCRIPT, '--bin-dir', binDir, '--out-dir', bundleOut, '--version', '0.1.0'],
      { encoding: 'utf8' },
    );
    assert.equal(built.status, 0, built.stderr);

    const appBundle = path.join(bundleOut, 'Sparkflow.app');
    const opts = parseArgs([
      '--bin-dir', binDir,
      '--app-bundle', appBundle,
      '--work-dir', workDir,
      '--shots-dir', shotsDir,
      '--repo-root', REPO_ROOT,
      '--skip-dogfood',
      '--json',
    ]);
    assert.equal(opts.json, true);

    const { report, mdText } = await runRealMachineSuite(opts, {
      windowServerDetector: () => ({ active: false, reason: 'unit test headless' }),
    });
    assertValidReportShape(report);
    assert.equal(report.overall, 'PASS', JSON.stringify(report, null, 2));
    assert.equal(report.home_unchanged, true);
    assert.equal(report.counts.pass, 5);
    assert.equal(report.counts.skip, 1);
    assert.equal(report.counts.fail, 0);
    assert.equal(fs.existsSync(path.join(workDir, 'report.json')), true);
    assert.equal(fs.existsSync(path.join(workDir, 'report.md')), true);
    assert.match(mdText, /Sparkflow macOS Real-Machine Alfred-Parity E2E Report/);
    assert.match(mdText, /\*\*PASS\*\*/);
    assert.match(mdText, /\*\*SKIP\*\*/);

    // Live GUI requested on headless host skips cleanly instead of false failing
    const liveSkip = await checkLiveGuiResident({
      binDir,
      workDir,
      shotsDir,
      repoRoot: REPO_ROOT,
      liveGui: true,
      windowServerDetector: () => ({ active: false, reason: 'headless CI' }),
    });
    assert.equal(liveSkip.status, 'SKIP');

    // Gate violations fail closed: benchmark > budget, RSS > 70 MiB, all-black PNG
    const badBinDir = path.join(tmp, 'bad-bin');
    createMockBinaries(badBinDir, {
      benchHot5kP95: 9.8,
      rssPhysBytes: 95 * 1024 * 1024,
      blackScreenshots: true,
    });
    assert.equal(checkCoreBenchmarks({ binDir: badBinDir }).status, 'FAIL');
    assert.equal(checkAppKitMemory({ binDir: badBinDir, workDir: path.join(tmp, 'bad-rss') }).status, 'FAIL');
    assert.equal(checkRetinaScreenshots({ binDir: badBinDir, shotsDir: path.join(tmp, 'bad-shots') }).status, 'FAIL');

    // CLI invocation with --json prints valid JSON report
    const cliWork = path.join(tmp, 'cli-work');
    const cliRes = spawnSync(
      process.execPath,
      [
        REAL_E2E_SCRIPT,
        '--bin-dir', binDir,
        '--app-bundle', appBundle,
        '--work-dir', cliWork,
        '--repo-root', REPO_ROOT,
        '--skip-dogfood',
        '--json',
      ],
      { encoding: 'utf8' },
    );
    assert.equal(cliRes.status, 0, cliRes.stderr);
    const cliJson = JSON.parse(cliRes.stdout);
    assert.equal(cliJson.overall, 'PASS');
    assert.match(renderMarkdownReport(cliJson), /App Bundle & TCC Permissions/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('prepareLiveStarterPlugins copies examples/plugins and fails closed when missing or invalid', () => {
  const tmp = makeTempDir('sparkflow-starter-plugins-test-');
  try {
    const dest = path.join(tmp, 'live-plugins');
    const copied = prepareLiveStarterPlugins(REPO_ROOT, dest);
    assert.ok(copied.length >= 5, `expected >= 5 starter plugins, got ${copied.join(', ')}`);
    assert.ok(copied.includes('uuid-generator'));
    assert.ok(copied.includes('wasm-unit-converter'));
    assert.equal(fs.existsSync(path.join(dest, '.git')), false);
    assert.equal(fs.existsSync(path.join(dest, 'CLAUDE.md')), false);

    // Missing examples/plugins fails closed instead of silently swallowing
    const emptyRepo = path.join(tmp, 'empty-repo');
    fs.mkdirSync(emptyRepo, { recursive: true });
    assert.throws(
      () => prepareLiveStarterPlugins(emptyRepo, path.join(tmp, 'dest-empty')),
      /starter plugins source directory not found/,
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('checkBundleAndPermissions enforces NSAppleEventsUsageDescription and codesign integrity', () => {
  const tmp = makeTempDir('sparkflow-codesign-check-test-');
  try {
    const binDir = path.join(tmp, 'bin');
    const unsignedOut = path.join(tmp, 'unsigned');
    createMockBinaries(binDir);

    const unsignedBuild = spawnSync(
      'bash',
      [BUILD_BUNDLE_SCRIPT, '--bin-dir', binDir, '--out-dir', unsignedOut, '--version', '0.1.0'],
      { encoding: 'utf8' },
    );
    assert.equal(unsignedBuild.status, 0, unsignedBuild.stderr);
    const unsignedApp = path.join(unsignedOut, 'Sparkflow.app');

    // Marking ad_hoc_signed: true on an unsigned bundle MUST fail codesign verification on macOS
    if (process.platform === 'darwin') {
      const metaPath = path.join(unsignedApp, 'Contents', 'Resources', 'bundle-metadata.json');
      const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
      meta.ad_hoc_signed = true;
      fs.writeFileSync(metaPath, JSON.stringify(meta, null, 2));

      const failedClaim = checkBundleAndPermissions({ appBundle: unsignedApp, binDir });
      assert.equal(failedClaim.status, 'FAIL');
      assert.equal(failedClaim.metrics.codesign_status, 'failed');
      assert.ok(
        failedClaim.errors.some((e) => e.includes('codesign --verify --deep --strict failed')),
        `expected codesign error, got: ${failedClaim.errors.join('; ')}`,
      );

      // Ad-hoc signed bundle passes initially, then fails when a sealed resource is tampered with
      const signedOut = path.join(tmp, 'signed');
      const signedBuild = spawnSync(
        'bash',
        [
          BUILD_BUNDLE_SCRIPT,
          '--bin-dir', binDir,
          '--out-dir', signedOut,
          '--version', '0.1.0',
          '--ad-hoc-sign',
        ],
        { encoding: 'utf8' },
      );
      assert.equal(signedBuild.status, 0, signedBuild.stderr);
      const signedApp = path.join(signedOut, 'Sparkflow.app');

      const signedPass = checkBundleAndPermissions({ appBundle: signedApp, binDir });
      assert.equal(signedPass.status, 'PASS', signedPass.errors.join('; '));
      assert.equal(signedPass.metrics.ad_hoc_signed, true);
      assert.equal(signedPass.metrics.codesign_status, 'valid');

      // Tamper a sealed resource inside the signed bundle -> codesign verify must fail closed
      fs.writeFileSync(
        path.join(signedApp, 'Contents', 'Resources', 'tampered.txt'),
        'unauthorized modification',
      );
      const tamperedFail = checkBundleAndPermissions({ appBundle: signedApp, binDir });
      assert.equal(tamperedFail.status, 'FAIL');
      assert.equal(tamperedFail.metrics.codesign_status, 'failed');
      assert.ok(
        tamperedFail.errors.some((e) => e.includes('codesign --verify --deep --strict failed')),
        `expected codesign tamper error, got: ${tamperedFail.errors.join('; ')}`,
      );
    }

    // Missing NSAppleEventsUsageDescription in Info.plist fails closed
    const plistPath = path.join(unsignedApp, 'Contents', 'Info.plist');
    const stripped = fs
      .readFileSync(plistPath, 'utf8')
      .replace(/.*NSAppleEventsUsageDescription.*\n/, '');
    fs.writeFileSync(plistPath, stripped);
    const missingDesc = checkBundleAndPermissions({ appBundle: unsignedApp, binDir });
    assert.equal(missingDesc.status, 'FAIL');
    assert.ok(
      missingDesc.errors.some((e) => e.includes('NSAppleEventsUsageDescription')),
      `expected NSAppleEventsUsageDescription error, got: ${missingDesc.errors.join('; ')}`,
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
