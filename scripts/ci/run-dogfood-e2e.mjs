#!/usr/bin/env node
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_REPO_ROOT = path.resolve(SCRIPT_DIR, '../..');
const WASM_HEADER_V1 = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]); // \0asm\x01\0\0\0
const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const REQUIRED_WASM_QUOTA_KEYS = [
  'max-concurrent-requests', 'max-duration-ms', 'max-fuel', 'max-memory-bytes', 'max-output-bytes',
];
const ALFRED_TOP_KEYS = new Set(['items', 'rerun', 'variables', 'skipknowledge', 'cache']);
const ALFRED_ITEM_KEYS = new Set([
  'uid', 'title', 'subtitle', 'arg', 'autocomplete', 'valid',
  'match', 'type', 'icon', 'mods', 'text', 'quicklookurl', 'variables',
]);
const ALFRED_TEXT_KEYS = new Set(['copy', 'largetype']);
const ALFRED_MOD_KEYS = new Set(['cmd', 'alt', 'ctrl', 'shift', 'fn']);
const ALFRED_MOD_FIELDS = new Set(['subtitle', 'arg', 'valid', 'variables']);
const SPARKFLOW_HOME_REL_PATHS = [
  '.sparkflow', path.join('.local', 'share', 'sparkflow'), path.join('.config', 'sparkflow'),
  path.join('Library', 'Application Support', 'Sparkflow'), path.join('Library', 'Application Support', 'sparkflow'),
  path.join('Library', 'Caches', 'Sparkflow'), path.join('AppData', 'Roaming', 'Sparkflow'), path.join('AppData', 'Local', 'Sparkflow'),
];
const REQUIRED_BENCHMARK_METRICS = [
  '5k_hot_index_cold_query', '50k_mixed_cjk_emoji_cold_query',
  'selection_move_and_ui_snapshot_rebuild', 'plugin_fanout_100_summary',
];
const DEPENDENCY_LOCK_FILES = ['dependency.lock', 'dependency-lock.json', 'Cargo.lock', 'package-lock.json'];
const REQUIRED_MANIFEST_KEYS = [
  'id', 'name', 'version', 'publisher_id', 'canonical_workflow_hash',
  'dependency_lock_hash', 'artifact_sha256', 'capabilities', 'entitlement_product', 'min_core_version',
];
const REQUIRED_SCRIPT_PLUGIN_KEYS = ['id', 'name', 'keyword', 'script', 'interpreter', 'timeout_ms'];
const WINDOWS_WASM_PIPE_RE = /^\\\\\.\\pipe\\sparkflow-[a-z0-9-]+$/;
const RETRYABLE_IPC_CONNECT_CODES = new Set(['ENOENT', 'EPIPE', 'ECONNREFUSED', 'EBUSY', 'EAGAIN', 'ETIMEDOUT']);

const isPlainObject = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
const assertCond = (cond, msg) => { if (!cond) throw new Error(msg); };
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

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
    const eq = args[index].indexOf('=');
    if (eq !== -1) {
      const val = args[index].slice(eq + 1);
      if (!val.trim()) throw new Error(`${flag} requires a non-empty value`);
      return { value: val, nextIndex: index };
    }
    const next = args[index + 1];
    if (!next || next.startsWith('-')) throw new Error(`${flag} requires a non-empty value`);
    return { value: next, nextIndex: index + 1 };
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') options.help = true;
    else if (arg === '--bin-dir' || arg.startsWith('--bin-dir=')) ({ value: options.binDir, nextIndex: i } = readValue('--bin-dir', argv, i));
    else if (arg === '--work-dir' || arg.startsWith('--work-dir=')) ({ value: options.workDir, nextIndex: i } = readValue('--work-dir', argv, i));
    else if (arg === '--repo-root' || arg.startsWith('--repo-root=')) ({ value: options.repoRoot, nextIndex: i } = readValue('--repo-root', argv, i));
    else if (arg === '--summary-file' || arg.startsWith('--summary-file=')) ({ value: options.summaryFile, nextIndex: i } = readValue('--summary-file', argv, i));
    else throw new Error(`unknown argument: ${arg}`);
  }
  options.repoRoot = path.resolve(options.repoRoot);
  options.binDir = path.resolve(options.binDir ?? path.join(options.repoRoot, 'target', 'release'));
  if (options.workDir !== null) {
    options.workDir = path.resolve(options.workDir);
    assertIsolatedWorkDir(options.workDir, env);
  }
  if (options.summaryFile !== null) options.summaryFile = path.resolve(options.summaryFile);
  return options;
}

export function assertIsolatedWorkDir(workDir, env = process.env, platform = process.platform) {
  const norm = (value) => (platform === 'win32' ? value.toLowerCase() : value);
  const resolved = norm(path.resolve(workDir));
  const forbidden = [env.HOME, env.USERPROFILE, os.homedir()]
    .filter((entry) => typeof entry === 'string' && entry.trim().length > 0)
    .map((entry) => norm(path.resolve(entry)));
  for (const home of forbidden) {
    if (resolved === home) throw new Error(`--work-dir must not point directly to user home directory: ${home}`);
  }
}

export function resolveBinary(binDir, name, platform = process.platform) {
  const candidates = platform === 'win32' ? [`${name}.exe`, name] : [name];
  for (const candidate of candidates) {
    const fullPath = path.join(binDir, candidate);
    try {
      if (fs.statSync(fullPath).isFile()) return fullPath;
    } catch { /* try next */ }
  }
  throw new Error(`missing required binary '${name}' in ${binDir} (checked: ${candidates.join(', ')})`);
}

function runCommand(command, args, { cwd, env, label, timeoutMs = 120_000 } = {}) {
  const result = spawnSync(command, args, { cwd, env, encoding: 'utf8', timeout: timeoutMs, windowsHide: true });
  if (result.error) throw new Error(`${label ?? command} failed to execute: ${result.error.message}`);
  if (result.status !== 0) {
    const stderr = (result.stderr ?? '').trim();
    const stdout = (result.stdout ?? '').trim();
    const details = [
      `exit code ${result.status ?? `signal:${String(result.signal)}`}`,
      stderr ? `stderr:\n${stderr}` : '',
      stdout ? `stdout:\n${stdout.slice(0, 1000)}` : '',
    ].filter(Boolean).join('\n');
    throw new Error(`${label ?? command} failed (${details})`);
  }
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

export function parseAndVerifyBenchmarkReport(rawStdout) {
  let report;
  try { report = JSON.parse(rawStdout); }
  catch (error) { throw new Error(`benchmark runner did not emit valid JSON: ${error.message}`); }
  assertCond(isPlainObject(report), 'benchmark report must be a JSON object');
  assertCond(report.passed === true, `benchmark gate failed: report.passed=${String(report.passed)}`);
  assertCond(Array.isArray(report.metrics) && report.metrics.length > 0, 'benchmark report missing metrics array');

  const byName = new Map();
  for (const metric of report.metrics) {
    assertCond(isPlainObject(metric) && typeof metric.name === 'string', 'benchmark report contains malformed metric entry');
    const p = metric.percentile;
    assertCond(p && Number.isFinite(p.p50_ms) && Number.isFinite(p.p95_ms) && Number.isFinite(p.p99_ms), `benchmark metric '${metric.name}' has invalid percentiles`);
    assertCond(metric.passed === true, `benchmark metric '${metric.name}' failed (p95=${p.p95_ms}ms, budget=${metric.budget_ms ?? 'n/a'})`);
    byName.set(metric.name, metric);
  }
  for (const required of REQUIRED_BENCHMARK_METRICS) assertCond(byName.has(required), `benchmark report missing required metric '${required}'`);
  const fanout = report.plugin_fanout;
  const intFields = ['plugins', 'batches', 'timeout_ms', 'accepted', 'timed_out', 'failed', 'stale_dropped'];
  assertCond(isPlainObject(fanout) && intFields.every((k) => Number.isInteger(fanout[k])), 'benchmark report missing valid plugin_fanout summary');
  assertCond(fanout.plugins >= 100 && fanout.accepted > 0 && fanout.stale_dropped >= fanout.batches, `plugin_fanout summary out of bounds: ${JSON.stringify(fanout)}`);
  return {
    passed: true, releaseProfile: Boolean(report.release_profile), metrics: report.metrics,
    highlights: {
      hot5kP95Ms: byName.get('5k_hot_index_cold_query').percentile.p95_ms,
      full50kP95Ms: byName.get('50k_mixed_cjk_emoji_cold_query').percentile.p95_ms,
      selectionP95Ms: byName.get('selection_move_and_ui_snapshot_rebuild').percentile.p95_ms,
      keyboardP95Ms: byName.get('keyboard_three_state_and_permission_transition')?.percentile.p95_ms ?? null,
      fanoutP95Ms: byName.get('plugin_fanout_100_summary').percentile.p95_ms,
    },
    fanout, memory: report.memory ?? { rss_bytes: null, source: 'unavailable' }, fuzzy: report.fuzzy_queries_exercised ?? null,
  };
}

export function runBenchmarkStep({ binDir, env, platform = process.platform }) {
  const runnerBin = resolveBinary(binDir, 'sparkflow-benchmark-runner', platform);
  return parseAndVerifyBenchmarkReport(runCommand(runnerBin, ['--suite', 'all', '--json', '--enforce'], { env, label: 'sparkflow-benchmark-runner' }).stdout);
}

function createPrivateSocketEndpoint(workDir, shortDir, sockFile, platform = process.platform) {
  if (platform === 'win32') {
    const pipePath = `\\\\.\\pipe\\sparkflow-dogfood-${shortDir}-${crypto.randomBytes(16).toString('hex')}`;
    assertCond(pipePath.length <= 256 && WINDOWS_WASM_PIPE_RE.test(pipePath), `invalid Windows Named Pipe path: ${pipePath}`);
    return { socketDir: null, endpointPath: pipePath };
  }
  const cand = path.join(fs.realpathSync(workDir), shortDir);
  const socketDir = path.join(cand, sockFile).length > 88
    ? fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), `sf-${shortDir}-`))
    : (fs.rmSync(cand, { recursive: true, force: true }), fs.mkdirSync(cand, { recursive: true, mode: 0o700 }), cand);
  fs.chmodSync(socketDir, 0o700);
  return { socketDir, endpointPath: path.join(socketDir, sockFile) };
}

export function parseBarRssOutput(rawStdout, platform = process.platform) {
  const text = String(rawStdout ?? '').trim();
  const readNum = (k, re) => { const m = text.match(new RegExp(`\\b${k}=(${re})\\b`)); return m ? Number(m[1]) : null; };
  const physFootprintBytes = readNum('phys_footprint', '\\d+');
  const residentSizeBytes = readNum('resident_size', '\\d+');
  const rssKb = readNum('rss_kb', '\\d+');
  const workingSetBytes = readNum('working_set_bytes', '\\d+');
  const renderMs = readNum('render_ms', '[0-9]+(?:\\.[0-9]+)?');
  const rssBytes = physFootprintBytes ?? residentSizeBytes ?? (rssKb !== null ? rssKb * 1024 : null) ?? workingSetBytes;
  if (rssBytes !== null && Number.isFinite(rssBytes) && rssBytes > 0) {
    return {
      rssBytes, rssMiB: Number((rssBytes / (1024 * 1024)).toFixed(2)),
      physFootprintBytes, residentSizeBytes, workingSetBytes, renderMs,
      source: `sparkflow-bar:--measure-rss --steady (${platform})`, needsHostWrapper: false,
    };
  }
  if (platform === 'linux' && text.includes('sparkflow-bar RSS measurement requested')) {
    return {
      rssBytes: null, rssMiB: null, physFootprintBytes: null, residentSizeBytes: null,
      workingSetBytes: null, renderMs: null, source: 'sparkflow-bar:--measure-rss --steady (linux-rusage)', needsHostWrapper: true,
    };
  }
  throw new Error(`sparkflow-bar --measure-rss --steady emitted unparseable RSS output: ${text || '<empty>'}`);
}

export function runBarRssStep({ binDir, workDir, pluginsDir, env, platform = process.platform }) {
  const barBin = resolveBinary(binDir, 'sparkflow-bar', platform);
  const dataDir = path.join(workDir, 'bar-rss-data');
  fs.rmSync(dataDir, { recursive: true, force: true });
  fs.mkdirSync(dataDir, { recursive: true });
  const args = ['--measure-rss', '--steady', '--data-dir', dataDir, ...(pluginsDir ? ['--plugins-dir', pluginsDir] : [])];
  const res = runCommand(barBin, args, { cwd: workDir, env, label: 'sparkflow-bar --measure-rss --steady' });
  const parsed = parseBarRssOutput(res.stdout, platform);
  if (parsed.needsHostWrapper) {
    const py = resolvePythonInterpreter(env, platform);
    const probe = 'import json,resource,subprocess,sys;r=subprocess.run(sys.argv[1:],capture_output=True,text=True);print(json.dumps({"rc":r.returncode,"kb":resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss}))';
    const wrap = runCommand(py.command, [...py.prefixArgs, '-c', probe, barBin, ...args], { cwd: workDir, env, label: 'sparkflow-bar RSS rusage wrapper' });
    const info = JSON.parse(wrap.stdout);
    assertCond(info.rc === 0 && Number.isFinite(info.kb) && info.kb > 0, `linux bar RSS wrapper failed: ${wrap.stdout}`);
    parsed.rssBytes = Math.trunc(info.kb * 1024);
    parsed.rssMiB = Number((parsed.rssBytes / (1024 * 1024)).toFixed(2));
  }
  assertCond(Number.isFinite(parsed.rssBytes) && parsed.rssBytes > 0, `sparkflow-bar RSS must be positive, got ${parsed.rssBytes}`);
  return {
    binary: 'sparkflow-bar', steady: true, rssBytes: parsed.rssBytes, rssMiB: parsed.rssMiB,
    physFootprintBytes: parsed.physFootprintBytes, residentSizeBytes: parsed.residentSizeBytes,
    workingSetBytes: parsed.workingSetBytes, renderMs: parsed.renderMs, source: parsed.source,
  };
}

function encodeVarint(val) {
  let v = BigInt(val), out = [];
  do { let b = Number(v & 0x7fn); v >>= 7n; if (v > 0n) b |= 0x80; out.push(b); } while (v > 0n);
  return Buffer.from(out);
}
const pbBytes = (n, buf) => { const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf, 'utf8'); return Buffer.concat([encodeVarint((n << 3) | 2), encodeVarint(b.length), b]); };
const pbVarint = (n, v) => Buffer.concat([encodeVarint(n << 3), encodeVarint(v)]);

function decodeProtoFields(buf) {
  const fields = new Map(); let off = 0;
  const rd = () => {
    let val = 0n, sh = 0n;
    while (off < buf.length) { const b = buf[off++]; val |= BigInt(b & 0x7f) << sh; if (!(b & 0x80)) return val; sh += 7n; }
    throw new Error('truncated protobuf varint');
  };
  while (off < buf.length) {
    const tag = Number(rd()), fn = tag >> 3, wire = tag & 7;
    if (wire === 0) fields.set(fn, rd());
    else if (wire === 2) { const len = Number(rd()); assertCond(off + len <= buf.length, 'truncated protobuf bytes'); fields.set(fn, buf.subarray(off, off + len)); off += len; }
    else if (wire === 5) off += 4; else if (wire === 1) off += 8; else throw new Error(`unsupported protobuf wire ${wire}`);
  }
  return fields;
}

export async function runStudioExitStep({ binDir, workDir, env, platform = process.platform }) {
  const studioBin = resolveBinary(binDir, 'sparkflow-studio', platform);
  const isWin = platform === 'win32';
  const { socketDir, endpointPath } = createPrivateSocketEndpoint(workDir, 'st', 's.sock', platform);
  const expectedToken = crypto.randomBytes(32), rotatedSid = crypto.randomBytes(32), methodsCalled = [];
  let authenticated = false, serverError = null;
  const sendPb = (sock, payload) => { const h = Buffer.alloc(4); h.writeUInt32BE(payload.length, 0); sock.write(Buffer.concat([h, payload])); };
  const server = net.createServer((sock) => {
    let buf = Buffer.alloc(0), authed = false;
    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      try {
        while (buf.length >= 4) {
          const len = buf.readUInt32BE(0);
          if (buf.length < 4 + len) return;
          const f = decodeProtoFields(buf.subarray(4, 4 + len));
          buf = buf.subarray(4 + len);
          if (!authed) {
            const tok = f.get(4);
            if (!(Buffer.isBuffer(tok) && tok.length === 32 && crypto.timingSafeEqual(tok, expectedToken))) {
              sendPb(sock, Buffer.concat([pbVarint(4, 0), pbBytes(5, 'invalid token')])); sock.end(); return;
            }
            authed = true; authenticated = true;
            sendPb(sock, Buffer.concat([pbBytes(1, pbVarint(1, 1)), pbBytes(2, pbVarint(2, 4 * 1024 * 1024)), pbBytes(3, rotatedSid), pbVarint(4, 1)]));
          } else {
            const reqId = Buffer.isBuffer(f.get(1)) ? f.get(1).toString('utf8') : '';
            const sid = f.get(3), method = Buffer.isBuffer(f.get(5)) ? f.get(5).toString('utf8') : '';
            assertCond(Buffer.isBuffer(sid) && sid.length === 32 && crypto.timingSafeEqual(sid, rotatedSid), 'studio RPC session_id mismatch');
            methodsCalled.push(method);
            sendPb(sock, Buffer.concat([pbBytes(1, reqId), pbVarint(2, 200), pbBytes(5, '{}')]));
          }
        }
      } catch (err) { serverError = err; sock.destroy(); }
    });
  });
  await new Promise((res, rej) => {
    server.once('error', rej);
    server.listen(endpointPath, () => { if (!isWin) { try { fs.chmodSync(endpointPath, 0o600); } catch {} } res(); });
  });
  let exited = false, exitCode = null, exitSignal = null, stderrBuf = '';
  const child = spawn(studioBin, ['--socket', endpointPath, '--token-env', 'SPARKFLOW_STUDIO_TOKEN', '--headless-smoke'], {
    cwd: workDir, env: { ...env, SPARKFLOW_STUDIO_TOKEN: expectedToken.toString('hex') }, windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'],
  });
  child.stderr.on('data', (c) => { if (stderrBuf.length < 4096) stderrBuf += c.toString('utf8'); });
  const exitPromise = new Promise((res, rej) => {
    child.once('error', rej);
    child.once('exit', (code, signal) => { exited = true; exitCode = code; exitSignal = signal; res(); });
  });
  try {
    await Promise.race([exitPromise, sleep(10_000).then(() => { if (!exited) throw new Error('sparkflow-studio --headless-smoke timed out after 10s'); })]);
    if (serverError) throw serverError;
    assertCond(exitCode === 0, `sparkflow-studio exited with code=${exitCode}, signal=${exitSignal}: ${stderrBuf.trim()}`);
    assertCond(authenticated, 'sparkflow-studio did not complete authenticated Protobuf Hello handshake');
    for (const m of ['workflow.list', 'audit.verify_chain', 'studio.close']) {
      assertCond(methodsCalled.includes(m), `sparkflow-studio did not execute '${m}' (called: ${methodsCalled.join(', ')})`);
    }
  } finally {
    if (!exited && child.pid) { try { child.kill(); } catch {} await Promise.race([exitPromise, sleep(2000)]); }
    await new Promise((res) => server.close(() => res()));
    if (!isWin) { try { fs.unlinkSync(endpointPath); } catch {} if (socketDir) fs.rmSync(socketDir, { recursive: true, force: true }); }
  }
  const dl = Date.now() + 1500;
  while (child.pid && isProcessAlive(child.pid, platform) && Date.now() < dl) await sleep(25);
  assertCond(!(child.pid && isProcessAlive(child.pid, platform)), `sparkflow-studio left orphaned process (pid ${child.pid})`);
  assertCond(isWin || !fs.existsSync(endpointPath), `sparkflow-studio left IPC endpoint behind: ${endpointPath}`);
  return { binary: 'sparkflow-studio', mode: isWin ? 'studio-named-pipe' : 'studio-uds', authenticated: true, methodsCalled, exitedCleanly: true, processGone: true, ipcCleaned: true };
}

export function runCliSanityStep({ binDir, env, platform = process.platform }) {
  const checks = [
    { name: 'sparkflow-bar', helpPattern: /usage:\s*sparkflow-bar/i },
    { name: 'sparkflow-helper', helpPattern: /usage:[\s\S]*sparkflow-helper/i },
  ];
  return checks.map((entry) => {
    const binPath = resolveBinary(binDir, entry.name, platform);
    const helpText = runCommand(binPath, ['--help'], { env, label: `${entry.name} --help` }).stdout.trim();
    assertCond(helpText && entry.helpPattern.test(helpText) && helpText.includes('--help') && helpText.includes('--version'), `${entry.name} --help returned unexpected output: ${helpText}`);
    const versionText = runCommand(binPath, ['--version'], { env, label: `${entry.name} --version` }).stdout.trim();
    assertCond(versionText.includes(entry.name) && /\b\d+\.\d+\.\d+\b/.test(versionText), `${entry.name} --version returned unexpected output: ${versionText}`);
    return { binary: entry.name, version: versionText, helpLines: helpText.split(/\r?\n/).length };
  });
}

function copyDirNoSymlinks(srcDir, dstDir) {
  fs.mkdirSync(dstDir, { recursive: true });
  for (const e of fs.readdirSync(srcDir, { withFileTypes: true })) {
    if (e.name === '.DS_Store') continue;
    const s = path.join(srcDir, e.name), d = path.join(dstDir, e.name), st = fs.lstatSync(s);
    if (st.isSymbolicLink()) throw new Error(`symlinks are not allowed in plugin package: ${s}`);
    if (st.isDirectory()) copyDirNoSymlinks(s, d); else if (st.isFile()) fs.copyFileSync(s, d);
  }
}

export function copyStarterPlugins(sourceDir, targetDir) {
  assertCond(fs.existsSync(sourceDir) && fs.statSync(sourceDir).isDirectory(), `starter plugins source directory not found: ${sourceDir}`);
  fs.rmSync(targetDir, { recursive: true, force: true }); fs.mkdirSync(targetDir, { recursive: true });
  const copied = [];
  for (const e of fs.readdirSync(sourceDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (e.name === '.DS_Store') continue;
    const s = path.join(sourceDir, e.name), st = fs.lstatSync(s);
    if (st.isSymbolicLink()) throw new Error(`symlinks are not allowed in starter plugins directory: ${s}`);
    if (st.isDirectory()) { copyDirNoSymlinks(s, path.join(targetDir, e.name)); copied.push(e.name); }
  }
  assertCond(copied.length > 0, `no starter plugin directories found in ${sourceDir}`);
  return copied;
}

export function validateWasmMagic(filePath) {
  const bytes = fs.readFileSync(filePath);
  assertCond(bytes.length >= 8 && bytes.subarray(0, 8).equals(WASM_HEADER_V1), `invalid WebAssembly magic header in ${filePath} (expected \\0asm\\x01\\0\\0\\0 and >= 8 bytes)`);
}

export function validateWasmQuota(quota, label) {
  assertCond(isPlainObject(quota), `${label}: quota must be a JSON object`);
  const actual = Object.keys(quota).sort();
  assertCond(actual.length === REQUIRED_WASM_QUOTA_KEYS.length && !actual.some((k, i) => k !== REQUIRED_WASM_QUOTA_KEYS[i]),
    `${label}: quota must declare exact kebab-case keys (${REQUIRED_WASM_QUOTA_KEYS.join(', ')}), got (${actual.join(', ')})`);
  for (const [k, min, max] of [['max-memory-bytes', 1, 64 * 1024 * 1024], ['max-fuel', 1, 50_000_000], ['max-output-bytes', 1, 262_144], ['max-duration-ms', 1, 120], ['max-concurrent-requests', 1, 32]]) {
    assertCond(Number.isInteger(quota[k]) && quota[k] >= min && quota[k] <= max, `${label}: quota.${k} must be an integer in ${min}..=${max}, got ${quota[k]}`);
  }
}

function collectFilesNoSymlinks(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name === '.DS_Store') continue;
    const full = path.join(dir, e.name), st = fs.lstatSync(full);
    if (st.isSymbolicLink()) throw new Error(`symlink is not allowed inside installed plugin: ${full}`);
    if (st.isDirectory()) collectFilesNoSymlinks(full, out); else if (st.isFile()) out.push(full);
  }
  return out;
}

export function validateInstalledPluginsDir(pluginsDir) {
  assertCond(fs.existsSync(pluginsDir) && fs.statSync(pluginsDir).isDirectory(), `installed plugins directory not found: ${pluginsDir}`);
  const entries = fs.readdirSync(pluginsDir, { withFileTypes: true }).filter((e) => e.name !== '.DS_Store').sort((a, b) => a.name.localeCompare(b.name));
  const validated = [];
  for (const entry of entries) {
    const dir = path.join(pluginsDir, entry.name), stat = fs.lstatSync(dir);
    if (stat.isSymbolicLink()) throw new Error(`symlink plugin directory is not allowed: ${dir}`);
    if (!stat.isDirectory()) continue;
    const files = collectFilesNoSymlinks(dir);
    const pluginJsonPath = path.join(dir, 'plugin.json'), manifestJsonPath = path.join(dir, 'manifest.json'), workflowTomlPath = path.join(dir, 'workflow.toml');
    let id = null, kind = null;
    if (fs.existsSync(pluginJsonPath)) {
      let meta; try { meta = JSON.parse(fs.readFileSync(pluginJsonPath, 'utf8')); } catch (err) { throw new Error(`invalid JSON in ${pluginJsonPath}: ${err.message}`); }
      for (const k of REQUIRED_SCRIPT_PLUGIN_KEYS) assertCond(Object.prototype.hasOwnProperty.call(meta, k), `${pluginJsonPath} missing required key '${k}'`);
      assertCond(typeof meta.id === 'string' && meta.id.trim() && typeof meta.script === 'string' && meta.script.trim() && Number.isInteger(meta.timeout_ms) && meta.timeout_ms >= 1 && meta.timeout_ms <= 120, `${pluginJsonPath} has invalid script plugin metadata`);
      const sp = path.resolve(dir, meta.script);
      assertCond(sp.startsWith(`${path.resolve(dir)}${path.sep}`) && fs.existsSync(sp) && fs.statSync(sp).isFile(), `${pluginJsonPath} references missing or escaping script '${meta.script}'`);
      id = meta.id; kind = 'script-filter';
    }
    if (fs.existsSync(manifestJsonPath)) {
      let m; try { m = JSON.parse(fs.readFileSync(manifestJsonPath, 'utf8')); } catch (err) { throw new Error(`invalid JSON in ${manifestJsonPath}: ${err.message}`); }
      const isWasm = Object.prototype.hasOwnProperty.call(m, 'quota') && Object.prototype.hasOwnProperty.call(m, 'signer');
      for (const k of isWasm ? ['id', 'version', 'signer', 'capabilities', 'quota'] : REQUIRED_MANIFEST_KEYS) assertCond(Object.prototype.hasOwnProperty.call(m, k), `${manifestJsonPath} missing required key '${k}'`);
      assertCond(typeof m.id === 'string' && m.id.trim() && Array.isArray(m.capabilities), `${manifestJsonPath} has invalid manifest fields`);
      if (isWasm) validateWasmQuota(m.quota, manifestJsonPath);
      assertCond(fs.existsSync(workflowTomlPath) && fs.readFileSync(workflowTomlPath, 'utf8').trim(), `${dir} missing non-empty workflow.toml alongside manifest.json`);
      assertCond(DEPENDENCY_LOCK_FILES.some((f) => fs.existsSync(path.join(dir, f))), `${dir} missing dependency lock file alongside manifest.json`);
      id = id ?? m.id; const mk = isWasm ? 'wasm-plugin' : 'declarative-workflow'; kind = kind ? `${kind}+${mk}` : mk;
    }
    assertCond(Boolean(kind), `plugin directory '${entry.name}' must contain plugin.json or manifest.json + workflow.toml`);
    let wasmCount = 0;
    for (const file of files) { if (file.toLowerCase().endsWith('.wasm')) { validateWasmMagic(file); wasmCount += 1; } }
    validated.push({ dirName: entry.name, id, kind, fileCount: files.length, wasmFilesChecked: wasmCount });
  }
  assertCond(validated.length > 0, `no installed plugins found in ${pluginsDir}`);
  return validated;
}

export function runPluginInstallStep({ repoRoot, workDir, env, platform = process.platform }) {
  const pluginsDir = path.join(workDir, 'plugins');
  fs.rmSync(pluginsDir, { recursive: true, force: true }); fs.mkdirSync(pluginsDir, { recursive: true });
  let method;
  if (platform === 'win32') { method = 'windows-node-copy'; copyStarterPlugins(path.join(repoRoot, 'examples', 'plugins'), pluginsDir); }
  else {
    method = 'install-starter-plugins.sh --verify';
    const sp = path.join(repoRoot, 'scripts', 'install-starter-plugins.sh');
    assertCond(fs.existsSync(sp), `missing starter plugin install script: ${sp}`);
    runCommand('bash', [sp, '--target', pluginsDir, '--verify'], { cwd: repoRoot, env, label: 'install-starter-plugins.sh' });
  }
  const plugins = validateInstalledPluginsDir(pluginsDir);
  return { method, pluginsDir, plugins, wasmFilesChecked: plugins.reduce((s, i) => s + i.wasmFilesChecked, 0) };
}

const validateAlfredArg = (arg, label) => assertCond(typeof arg === 'string' || (Array.isArray(arg) && arg.every((x) => typeof x === 'string')), `${label}: arg must be string or string[]`);

export function parseAndValidateAlfredV2(rawStdout, label, { minItems = 1 } = {}) {
  let data; try { data = JSON.parse(rawStdout); } catch (err) { throw new Error(`${label}: invalid Alfred v2 JSON: ${err.message}`); }
  assertCond(isPlainObject(data), `${label}: top-level Alfred JSON must be an object`);
  for (const k of Object.keys(data)) assertCond(ALFRED_TOP_KEYS.has(k), `${label}: unknown top-level Alfred key '${k}'`);
  assertCond(data.variables == null || isPlainObject(data.variables), `${label}: top-level variables must be an object`);
  assertCond(Array.isArray(data.items) && data.items.length >= minItems, `${label}: expected at least ${minItems} items`);
  data.items.forEach((item, idx) => {
    const tag = `${label}: item[${idx}]`;
    assertCond(isPlainObject(item), `${tag} must be an object`);
    for (const k of Object.keys(item)) assertCond(ALFRED_ITEM_KEYS.has(k), `${tag} has unknown Alfred key '${k}'`);
    assertCond(typeof item.title === 'string' && item.title.length > 0, `${tag} missing non-empty string title`);
    for (const k of ['subtitle', 'autocomplete', 'quicklookurl']) assertCond(item[k] == null || typeof item[k] === 'string', `${tag}.${k} must be a string`);
    assertCond(item.valid == null || typeof item.valid === 'boolean', `${tag}.valid must be a boolean`);
    if (item.arg != null) validateAlfredArg(item.arg, tag);
    assertCond(item.variables == null || isPlainObject(item.variables), `${tag}.variables must be an object`);
    if (item.text != null) {
      assertCond(isPlainObject(item.text), `${tag}.text must be an object`);
      for (const [tk, tv] of Object.entries(item.text)) assertCond(ALFRED_TEXT_KEYS.has(tk) && (tv === null || typeof tv === 'string'), `${tag}.text.${tk} is invalid`);
    }
    if (item.mods != null) {
      assertCond(isPlainObject(item.mods), `${tag}.mods must be an object`);
      for (const [mk, mv] of Object.entries(item.mods)) {
        assertCond(ALFRED_MOD_KEYS.has(mk) && isPlainObject(mv), `${tag}.mods.${mk} is invalid`);
        for (const [fk, fv] of Object.entries(mv)) {
          assertCond(ALFRED_MOD_FIELDS.has(fk), `${tag}.mods.${mk}.${fk} is unknown`);
          if (fk === 'arg' && fv !== null) validateAlfredArg(fv, `${tag}.mods.${mk}`);
          if (fk === 'subtitle' && fv !== null) assertCond(typeof fv === 'string', `${tag}.mods.${mk}.subtitle must be string`);
          if (fk === 'valid' && fv !== null) assertCond(typeof fv === 'boolean', `${tag}.mods.${mk}.valid must be boolean`);
          if (fk === 'variables' && fv !== null) assertCond(isPlainObject(fv), `${tag}.mods.${mk}.variables must be object`);
        }
      }
    }
  });
  return data;
}

export function resolvePythonInterpreter(env = process.env, platform = process.platform) {
  const candidates = platform === 'win32'
    ? [{ command: 'python', prefixArgs: [] }, { command: 'python3', prefixArgs: [] }, { command: 'py', prefixArgs: ['-3'] }]
    : [{ command: 'python3', prefixArgs: [] }, { command: 'python', prefixArgs: [] }];
  for (const c of candidates) {
    const probe = spawnSync(c.command, [...c.prefixArgs, '-c', 'import sys; print(sys.version_info[0])'], {
      env, encoding: 'utf8', timeout: 10_000, windowsHide: true,
    });
    if (!probe.error && probe.status === 0 && (probe.stdout ?? '').trim() === '3') return c;
  }
  throw new Error('python3 interpreter not found on PATH');
}

export function resolvePosixShell(preferred = '/bin/sh', env = process.env, platform = process.platform) {
  const candidates = platform === 'win32'
    ? ['sh', 'bash', 'C:\\Program Files\\Git\\bin\\sh.exe', 'C:\\Program Files\\Git\\usr\\bin\\sh.exe']
    : [preferred, '/bin/sh', 'sh'];
  for (const c of candidates) {
    if (!c) continue;
    const probe = spawnSync(c, ['-c', 'echo ok'], { env, encoding: 'utf8', timeout: 10_000, windowsHide: true });
    if (!probe.error && probe.status === 0 && (probe.stdout ?? '').trim() === 'ok') return c;
  }
  throw new Error(`POSIX shell interpreter not found (preferred: ${preferred})`);
}

export function verifyGitQuickStatusPlugin({ pluginDir, workDir, env, platform = process.platform }) {
  const meta = JSON.parse(fs.readFileSync(path.join(pluginDir, 'plugin.json'), 'utf8'));
  const scriptPath = path.join(pluginDir, meta.script), shell = resolvePosixShell(meta.interpreter, env, platform);
  const repoDir = path.join(workDir, 'e2e-git-repo'), emptyGitConfig = path.join(workDir, 'empty.gitconfig');
  fs.rmSync(repoDir, { recursive: true, force: true }); fs.mkdirSync(repoDir, { recursive: true }); fs.writeFileSync(emptyGitConfig, '', 'utf8');
  const gitEnv = { ...env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: emptyGitConfig };
  runCommand('git', ['-C', repoDir, 'init', '-q'], { env: gitEnv, label: 'git init (dogfood repo)' });
  fs.writeFileSync(path.join(repoDir, 'tracked.txt'), 'initial\n', 'utf8');
  runCommand('git', ['-C', repoDir, 'add', 'tracked.txt'], { env: gitEnv, label: 'git add' });
  runCommand('git', ['-C', repoDir, '-c', 'user.name=SparkflowDogfood', '-c', 'user.email=dogfood@sparkflow.local', 'commit', '-q', '-m', 'dogfood initial commit'], { env: gitEnv, label: 'git commit' });
  fs.writeFileSync(path.join(repoDir, 'tracked.txt'), 'initial\nmodified\n', 'utf8');
  fs.writeFileSync(path.join(repoDir, 'untracked.txt'), 'untracked\n', 'utf8');
  const queryRepo = platform === 'win32' ? repoDir.replace(/\\/g, '/') : repoDir;
  const scriptArg = platform === 'win32' ? scriptPath.replace(/\\/g, '/') : scriptPath;
  const data = parseAndValidateAlfredV2(runCommand(shell, [scriptArg, queryRepo], { cwd: workDir, env: gitEnv, label: 'git-quick-status E2E' }).stdout, 'git-quick-status', { minItems: 3 });
  assertCond(data.variables?.plugin === 'starter.git-status' && data.variables?.error !== 'true', 'git-quick-status: invalid variables');
  const [branch, changes, commit] = data.items;
  assertCond(branch.uid === 'starter.git-status.branch' && branch.title.startsWith('Branch: ') && branch.valid === true && branch.arg?.length > 0, `git-quick-status: invalid branch item: ${JSON.stringify(branch)}`);
  assertCond(changes.uid === 'starter.git-status.changes' && changes.title === '2 changed files' && changes.subtitle.includes('1 modified') && changes.subtitle.includes('1 untracked') && changes.mods?.cmd?.arg === 'staged=0 modified=1 untracked=1', `git-quick-status: expected 1 modified + 1 untracked, got ${JSON.stringify(changes)}`);
  assertCond(commit.uid === 'starter.git-status.commit' && commit.valid === true && commit.title.includes('dogfood initial commit') && /^[0-9a-f]{40}$/.test(String(commit.mods?.cmd?.arg ?? '')) && commit.mods?.alt?.arg === branch.arg && commit.text?.copy === commit.arg, `git-quick-status: invalid commit item: ${JSON.stringify(commit)}`);
  return { id: 'starter.git-status', items: data.items.length, branch: branch.arg };
}

export function verifyTimestampConverterPlugin({ pluginDir, env, platform = process.platform, python = resolvePythonInterpreter(env, platform) }) {
  const scriptPath = path.join(pluginDir, JSON.parse(fs.readFileSync(path.join(pluginDir, 'plugin.json'), 'utf8')).script);
  const runQuery = (arg) => {
    const res = runCommand(python.command, [...python.prefixArgs, scriptPath, ...(arg ? [arg] : [])], { cwd: pluginDir, env, label: `timestamp-converter(${arg || 'empty'})` });
    const data = parseAndValidateAlfredV2(res.stdout, `timestamp-converter(${arg || 'empty'})`, { minItems: 4 });
    assertCond(data.items.length === 4 && data.variables?.plugin === 'starter.timestamp', 'timestamp-converter: expected 4 items');
    for (const item of data.items) assertCond(item.valid === true && item.text?.copy === item.arg && item.autocomplete === item.arg && item.mods?.cmd?.valid === true && item.mods?.alt?.valid === true && item.mods?.ctrl?.valid === true, `timestamp-converter: missing valid mods/copy/autocomplete: ${JSON.stringify(item)}`);
    return data;
  };
  const epoch = runQuery('1700000000');
  assertCond(epoch.items[0].arg === '1700000000' && epoch.items[1].arg === '1700000000000' && epoch.items[2].arg === '2023-11-14T22:13:20Z' && epoch.items[2].title === '2023-11-14T22:13:20Z' && epoch.items[0].mods.cmd.arg === '2023-11-14T22:13:20Z' && epoch.items[0].mods.alt.arg === '1700000000000' && epoch.items[0].mods.ctrl.arg === '1700000000', `timestamp-converter: wrong 1700000000 conversion: ${JSON.stringify(epoch.items)}`);
  const empty = runQuery('');
  assertCond(/^\d{10,}$/.test(empty.items[0].arg) && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(empty.items[2].arg), `timestamp-converter(empty): invalid current timestamp: ${JSON.stringify(empty.items)}`);
  return { id: 'starter.timestamp', queriesChecked: 2, isoUtc: epoch.items[2].arg };
}

export function verifySmartDevToolsPlugin({ pluginDir, env, platform = process.platform, python = resolvePythonInterpreter(env, platform) }) {
  const scriptPath = path.join(pluginDir, JSON.parse(fs.readFileSync(path.join(pluginDir, 'plugin.json'), 'utf8')).script);
  const runQuery = (arg) => {
    const res = runCommand(python.command, [...python.prefixArgs, scriptPath, ...(arg ? [arg] : [])], { cwd: pluginDir, env, label: `smart-dev-tools(${arg || 'menu'})` });
    const data = parseAndValidateAlfredV2(res.stdout, `smart-dev-tools(${arg || 'menu'})`, { minItems: 1 });
    assertCond(data.variables?.plugin === 'starter.dev-tools', 'smart-dev-tools: wrong plugin var');
    for (const item of data.items) assertCond(item.mods?.cmd && item.mods?.alt && item.mods?.ctrl && typeof item.autocomplete === 'string' && typeof item.text?.copy === 'string' && typeof item.text?.largetype === 'string' && typeof item.quicklookurl === 'string' && item.quicklookurl.startsWith('https://') && isPlainObject(item.variables), `smart-dev-tools: item missing mods/autocomplete/text.copy/quicklookurl/variables: ${JSON.stringify(item)}`);
    return data;
  };
  const menu = runQuery('');
  assertCond(menu.variables.mode === 'menu' && menu.items.length === 5 && JSON.stringify(menu.items.map((i) => i.autocomplete)) === JSON.stringify(['b64 ', 'url ', 'jwt ', 'json ', 'color ']), 'smart-dev-tools: menu mismatch');
  const b64 = runQuery('b64 hello'), b64Enc = b64.items.find((i) => i.uid === 'starter.dev-tools.b64.encode');
  assertCond(b64.variables.mode === 'b64' && b64Enc?.arg === 'aGVsbG8=' && b64Enc.text.copy === 'aGVsbG8=' && b64Enc.autocomplete === 'b64 aGVsbG8=' && b64Enc.mods.cmd.arg === 'aGVsbG8' && b64Enc.mods.alt.arg === 'hello', `smart-dev-tools(b64 hello): unexpected output: ${JSON.stringify(b64Enc)}`);
  const url = runQuery('url hello world'), urlEnc = url.items.find((i) => i.uid === 'starter.dev-tools.url.encode');
  assertCond(url.variables.mode === 'url' && urlEnc?.arg === 'hello%20world' && urlEnc.text.copy === 'hello%20world' && urlEnc.autocomplete === 'url hello%20world' && urlEnc.mods.cmd.arg === 'hello+world' && urlEnc.mods.alt.arg === 'hello world', `smart-dev-tools(url hello world): unexpected output: ${JSON.stringify(urlEnc)}`);
  const color = runQuery('color #3b82f6'), hexItem = color.items.find((i) => i.uid === 'starter.dev-tools.color.hex'), rgbItem = color.items.find((i) => i.uid === 'starter.dev-tools.color.rgb'), hslItem = color.items.find((i) => i.uid === 'starter.dev-tools.color.hsl');
  assertCond(color.variables.mode === 'color' && color.variables.hex === '#3B82F6' && color.variables.rgb === 'rgb(59, 130, 246)' && hexItem?.arg === '#3B82F6' && hexItem.text.copy === '#3B82F6' && hexItem.mods.cmd.arg === '#3b82f6' && rgbItem?.arg === 'rgb(59, 130, 246)' && /^hsl\(\d+, \d+%, \d+%\)$/.test(String(hslItem?.arg ?? '')), `smart-dev-tools(color #3b82f6): unexpected output: ${JSON.stringify(color.items)}`);
  return { id: 'starter.dev-tools', queriesChecked: 4 };
}

export function verifyWorkflowDependencyLock(pluginDir, expectedKeyword, label) {
  const workflowPath = path.join(pluginDir, 'workflow.toml');
  const lockPath = path.join(pluginDir, 'dependency.lock');
  assertCond(fs.existsSync(workflowPath), `${label} missing workflow.toml: ${workflowPath}`);
  assertCond(fs.existsSync(lockPath), `${label} missing dependency.lock: ${lockPath}`);
  const rawLockBytes = fs.readFileSync(lockPath);
  const lockShaRaw = crypto.createHash('sha256').update(rawLockBytes).digest('hex');
  const lockShaLf = crypto.createHash('sha256').update(rawLockBytes.toString('utf8').replace(/\r\n/g, '\n')).digest('hex');
  const workflowText = fs.readFileSync(workflowPath, 'utf8');
  const matchedSha = workflowText.includes(`dependencies_lock_hash = "${lockShaLf}"`)
    ? lockShaLf : workflowText.includes(`dependencies_lock_hash = "${lockShaRaw}"`) ? lockShaRaw : null;
  assertCond(matchedSha !== null && workflowText.includes(`value = "${expectedKeyword}"`), `${label} workflow.toml hash or keyword trigger mismatch`);
  return matchedSha;
}

export function computeCanonicalWasmWorkflowHash(manifest, wasmBytes) {
  assertCond(isPlainObject(manifest), 'canonical workflow hash requires manifest object');
  const wasm = Buffer.isBuffer(wasmBytes) ? wasmBytes : Buffer.from(wasmBytes);
  const cmpUtf8 = (a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
  const capabilities = (Array.isArray(manifest.capabilities) ? manifest.capabilities : [])
    .map((claim) => {
      const rawParams = Array.isArray(claim?.parameters)
        ? claim.parameters.map(([k, v]) => [String(k), String(v)])
        : isPlainObject(claim?.parameters) ? Object.entries(claim.parameters).map(([k, v]) => [String(k), String(v)]) : [];
      const sortedParams = [...new Map(rawParams).entries()].sort(([a], [b]) => cmpUtf8(a, b));
      return { name: String(claim.name), parameters: sortedParams, sensitive: Boolean(claim.sensitive) };
    })
    .sort((a, b) => cmpUtf8(a.name, b.name));
  const q = manifest.quota ?? {};
  const qInt = (kebab, snake) => {
    const val = q[kebab] ?? q[snake];
    assertCond(Number.isSafeInteger(val) && val >= 0, `invalid quota field '${kebab}'/'${snake}': ${val}`);
    return val;
  };
  const quota = {
    max_memory_bytes: qInt('max-memory-bytes', 'max_memory_bytes'), max_fuel: qInt('max-fuel', 'max_fuel'),
    max_output_bytes: qInt('max-output-bytes', 'max_output_bytes'),
    max_duration_ms: Math.min(qInt('max-duration-ms', 'max_duration_ms'), 120),
    max_concurrent_requests: qInt('max-concurrent-requests', 'max_concurrent_requests'),
  };
  const capJson = capabilities
    .map((c) => `{"name":${JSON.stringify(c.name)},"parameters":{${c.parameters.map(([k, v]) => `${JSON.stringify(k)}:${JSON.stringify(v)}`).join(',')}},"sensitive":${c.sensitive}}`)
    .join(',');
  const manifestJson = `{"id":${JSON.stringify(String(manifest.id))},"version":${JSON.stringify(String(manifest.version))},"signer":${JSON.stringify(String(manifest.signer))},"capabilities":[${capJson}],"quota":${JSON.stringify(quota)}}`;
  const manifestBytes = Buffer.from(manifestJson, 'utf8');
  const moduleDigest = crypto.createHash('sha256').update(wasm).digest();
  const manifestLen = Buffer.alloc(8); manifestLen.writeBigUInt64LE(BigInt(manifestBytes.length));
  const wasmLen = Buffer.alloc(8); wasmLen.writeBigUInt64LE(BigInt(wasm.length));
  const outer = crypto.createHash('sha256')
    .update(Buffer.from('sparkflow:wasm-workflow:v1\0', 'utf8'))
    .update(manifestLen).update(manifestBytes).update(wasmLen).update(moduleDigest).digest('hex');
  return `sha256:${outer}`;
}

export function verifyUuidGeneratorPlugin({
  pluginDir, workDir, env, platform = process.platform, python = resolvePythonInterpreter(env, platform),
}) {
  const scriptPath = path.join(pluginDir, 'run.py');
  assertCond(fs.existsSync(scriptPath), `uuid-generator missing script: ${scriptPath}`);
  const runOnce = (seed) => {
    const res = runCommand(python.command, [...python.prefixArgs, scriptPath, ...(seed ? [seed] : [])], {
      cwd: workDir, env, label: `uuid-generator(${seed || 'random'})`,
    });
    const data = parseAndValidateAlfredV2(res.stdout, 'uuid-generator', { minItems: 3 });
    const [uuidItem, shortItem, shaItem] = data.items;
    assertCond(UUID_V4_RE.test(String(uuidItem?.arg ?? '')) && uuidItem.text?.copy === uuidItem.arg, `uuid-generator: invalid RFC-4122 UUIDv4: ${JSON.stringify(uuidItem)}`);
    assertCond(/^[0-9a-z]{12}$/.test(String(shortItem?.arg ?? '')), `uuid-generator: invalid short ID: ${JSON.stringify(shortItem)}`);
    const expectedHash = crypto.createHash('sha256').update(seed || uuidItem.arg).digest('hex');
    assertCond(shaItem?.arg === expectedHash, `uuid-generator: SHA-256 mismatch (expected ${expectedHash}, got ${shaItem?.arg})`);
    return { uuid: uuidItem.arg, shortId: shortItem.arg };
  };
  const first = runOnce('sparkflow-dogfood');
  const second = runOnce('');
  assertCond(first.uuid !== second.uuid, `uuid-generator: duplicate UUIDv4 across invocations (${first.uuid})`);
  assertCond(first.shortId !== second.shortId, 'uuid-generator: duplicate short ID across invocations');
  const lockSha256 = verifyWorkflowDependencyLock(pluginDir, 'uuid', 'uuid-generator');
  return { id: 'starter.uuid-generator', invocations: 2, distinctUuids: true, lockHashVerified: true, lockSha256 };
}

export function buildWindowsWasmHostPipePath({ pid = process.pid, now = Date.now(), nonce = crypto.randomInt(0, 1_000_000) } = {}) {
  const pipePath = `\\\\.\\pipe\\sparkflow-dogfood-wasm-${pid}-${now}-${nonce}`;
  assertCond(pipePath.length <= 256 && WINDOWS_WASM_PIPE_RE.test(pipePath), `invalid Windows Named Pipe path: ${pipePath}`);
  return pipePath;
}

function isProcessAlive(pid, platform = process.platform) {
  for (const target of platform === 'win32' ? [pid] : [-pid, pid]) {
    try { process.kill(target, 0); return true; }
    catch (error) { if (error && error.code === 'EPERM') return true; }
  }
  return false;
}

function createFramedIpcClient(endpointPath, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(endpointPath);
    let settled = false, buffer = Buffer.alloc(0), pending = null, closedError = null;
    const failPending = (err) => {
      closedError = err;
      if (pending) { const p = pending; pending = null; clearTimeout(p.timer); p.reject(err); }
    };
    const rejectConnect = (err) => {
      if (settled) return;
      settled = true; clearTimeout(connectTimer); socket.destroy(); reject(err);
    };
    const tryDeliver = () => {
      if (!pending || buffer.length < 4) return;
      const frameLen = buffer.readUInt32BE(0);
      if (buffer.length < 4 + frameLen) return;
      const payload = buffer.subarray(4, 4 + frameLen);
      buffer = buffer.subarray(4 + frameLen);
      const p = pending; pending = null; clearTimeout(p.timer);
      try { p.resolve(JSON.parse(payload.toString('utf8'))); }
      catch (error) { p.reject(new Error(`wasm-host emitted invalid JSON frame: ${error.message}`)); }
    };
    const connectTimer = setTimeout(() => {
      rejectConnect(Object.assign(new Error(`timed out connecting to wasm-host endpoint: ${endpointPath}`), { code: 'ETIMEDOUT' }));
    }, timeoutMs);
    socket.once('connect', () => {
      if (settled) return;
      settled = true; clearTimeout(connectTimer);
      resolve({
        request(value, reqTimeoutMs = 5000) {
          if (closedError) return Promise.reject(closedError);
          if (pending) return Promise.reject(new Error('concurrent wasm-host request not supported'));
          const body = Buffer.from(JSON.stringify(value), 'utf8');
          const header = Buffer.alloc(4);
          header.writeUInt32BE(body.length, 0);
          return new Promise((res, rej) => {
            const timer = setTimeout(() => { pending = null; rej(new Error(`wasm-host request timed out after ${reqTimeoutMs}ms`)); }, reqTimeoutMs);
            pending = { resolve: res, reject: rej, timer };
            socket.write(Buffer.concat([header, body]));
            tryDeliver();
          });
        },
        close() { socket.destroy(); },
      });
    });
    socket.on('data', (chunk) => { buffer = Buffer.concat([buffer, chunk]); tryDeliver(); });
    socket.on('error', (error) => { failPending(error); rejectConnect(error); });
    socket.on('close', () => { const err = new Error('wasm-host socket closed unexpectedly'); failPending(err); rejectConnect(err); });
  });
}

export async function connectFramedIpcWithRetry({
  endpointPath, isNamedPipe = false, isChildExited = () => false, getExitDetail = () => '',
  timeoutMs = 5000, pollIntervalMs = 30, connectFn = createFramedIpcClient,
}) {
  const deadline = Date.now() + timeoutMs;
  if (!isNamedPipe) {
    while (!fs.existsSync(endpointPath)) {
      if (isChildExited()) throw new Error(`sparkflow-wasm-host exited before binding socket (${getExitDetail()})`);
      if (Date.now() > deadline) throw new Error(`sparkflow-wasm-host did not bind socket within ${timeoutMs}ms (${getExitDetail()})`);
      await sleep(20);
    }
  }
  let lastErr = null;
  while (true) {
    if (isChildExited()) throw new Error(`sparkflow-wasm-host exited before accepting connections (${getExitDetail()})`);
    try { return await connectFn(endpointPath, Math.min(2000, Math.max(250, deadline - Date.now()))); }
    catch (error) {
      lastErr = error;
      if (isChildExited() || (error?.code && !RETRYABLE_IPC_CONNECT_CODES.has(error.code)) || Date.now() >= deadline) break;
      await sleep(pollIntervalMs);
    }
  }
  throw new Error(`failed to connect to sparkflow-wasm-host (${endpointPath}): ${lastErr?.message ?? 'unknown error'} (${getExitDetail()})`);
}

function assertWasmQueryOutputs(kmItems, tempItems, helpItems, label) {
  assertCond(
    Array.isArray(kmItems) && kmItems.length >= 3 &&
      kmItems.some((i) => i.title === '62.137 mi' && i.effect === 'pure') &&
      kmItems.some((i) => i.title === '100000 m' && i.effect === 'pure') &&
      kmItems.some((i) => i.title === '328083.99 ft' && i.effect === 'pure'),
    `${label}(100 km): unexpected query items: ${JSON.stringify(kmItems)}`,
  );
  assertCond(
    Array.isArray(tempItems) && tempItems.length >= 2 &&
      tempItems.some((i) => i.title === '98.6 F' && i.effect === 'pure') &&
      tempItems.some((i) => i.title === '310.15 K' && i.effect === 'pure'),
    `${label}(37 c): unexpected query items: ${JSON.stringify(tempItems)}`,
  );
  assertCond(
    Array.isArray(helpItems) && helpItems.length === 4 && helpItems.every((i) => i.effect === 'pure'),
    `${label}(empty): expected 4 pure help items, got ${JSON.stringify(helpItems)}`,
  );
}

export async function verifyWasmUnitConverterPlugin({ pluginDir, binDir, workDir, env, platform = process.platform }) {
  const manifestPath = path.join(pluginDir, 'manifest.json');
  const wasmPath = path.join(pluginDir, 'plugin.wasm');
  for (const required of [manifestPath, wasmPath]) assertCond(fs.existsSync(required), `wasm-unit-converter missing file: ${required}`);
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  assertCond(
    JSON.stringify(Object.keys(manifest).sort()) === JSON.stringify(['capabilities', 'id', 'quota', 'signer', 'version']) &&
      manifest.id === 'starter.wasm-unit-converter' && Array.isArray(manifest.capabilities) && manifest.capabilities.length === 0,
    `wasm-unit-converter manifest invalid: ${JSON.stringify(manifest)}`,
  );
  validateWasmQuota(manifest.quota, manifestPath);
  validateWasmMagic(wasmPath);
  const wasmBytes = fs.readFileSync(wasmPath);
  assertCond(wasmBytes.length > 128, `plugin.wasm unexpectedly small: ${wasmBytes.length}B`);
  for (const sym of ['memory', 'alloc', 'query', 'execute']) assertCond(wasmBytes.includes(Buffer.from(sym)), `plugin.wasm missing export '${sym}'`);
  const lockHash = `sha256:${verifyWorkflowDependencyLock(pluginDir, 'unit', 'wasm-unit-converter')}`;
  const workflowHash = computeCanonicalWasmWorkflowHash(manifest, wasmBytes);
  const policyVersion = 'sparkflow.wasm-host.policy.v1';

  const isWin = platform === 'win32';
  const hostBin = resolveBinary(binDir, 'sparkflow-wasm-host', platform);
  const { socketDir, endpointPath } = isWin
    ? { socketDir: null, endpointPath: buildWindowsWasmHostPipePath() }
    : createPrivateSocketEndpoint(workDir, 'wh', 'h.sock', platform);
  const tokenBytes = crypto.randomBytes(32);

  let stderrBuf = '', exited = false, exitInfo = '';
  let child;
  try {
    child = spawn(hostBin, [], {
      cwd: workDir,
      env: { ...env, SPARKFLOW_WASM_HOST_SOCKET: endpointPath, SPARKFLOW_WASM_HOST_SESSION_TOKEN: tokenBytes.toString('hex') },
      detached: !isWin, windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'],
    });
  } catch (error) {
    throw new Error(`sparkflow-wasm-host spawn failed: ${error.message}`);
  }
  const exitPromise = new Promise((resolve) => {
    child.once('error', (error) => { exited = true; exitInfo = `spawn-error=${error.message}`; resolve(); });
    child.once('exit', (code, signal) => { exited = true; exitInfo = `code=${code}, signal=${signal}`; resolve(); });
  });
  child.stderr.on('data', (chunk) => { if (stderrBuf.length < 4096) stderrBuf += chunk.toString('utf8'); });

  let client = null;
  try {
    client = await connectFramedIpcWithRetry({
      endpointPath, isNamedPipe: isWin, isChildExited: () => exited,
      getExitDetail: () => [exitInfo, stderrBuf.trim()].filter(Boolean).join(': '), timeoutMs: 5000,
    });

    const hello = await client.request({ Hello: { token: Array.from(tokenBytes), session_id: [] } });
    assertCond(isPlainObject(hello?.Accepted) && Array.isArray(hello.Accepted.session_id), `wasm-host rejected handshake: ${JSON.stringify(hello)}`);
    assertCond((await client.request('Ping')) === 'Pong', 'wasm-host Ping failed');
    const wasmArray = Array.from(wasmBytes);
    const tamperedProbeId = `${manifest.id}.tampered`;
    const tamperedRegRes = await client.request({
      Register: {
        plugin_id: tamperedProbeId, wasm: wasmArray, manifest: { ...manifest, id: tamperedProbeId },
        dependency_lock_hash: lockHash, policy_version: policyVersion, expected_workflow_hash: `sha256:${'f'.repeat(64)}`,
      },
    });
    assertCond(
      isPlainObject(tamperedRegRes?.Error) && typeof tamperedRegRes.Error.message === 'string' && /workflow_hash mismatch/i.test(tamperedRegRes.Error.message),
      `wasm-host failed to reject tampered Register expected_workflow_hash: ${JSON.stringify(tamperedRegRes)}`,
    );
    assertCond(
      (await client.request({
        Register: {
          plugin_id: manifest.id, wasm: wasmArray, manifest,
          dependency_lock_hash: lockHash, policy_version: policyVersion, expected_workflow_hash: workflowHash,
        },
      })) === 'Registered',
      'wasm-host Register failed',
    );
    const runHostQuery = async (sequence, text) => {
      const reply = await client.request({ Query: { plugin_id: manifest.id, request: { sequence, text, limit: 8 } } });
      assertCond(isPlainObject(reply?.Query), `wasm-host Query(${text}) failed: ${JSON.stringify(reply)}`);
      return reply.Query;
    };
    const kmRes = await runHostQuery(1, '100 km');
    const tempRes = await runHostQuery(2, '37 c');
    const helpRes = await runHostQuery(3, '');
    assertCond(!kmRes.stale && !tempRes.stale && !helpRes.stale, 'wasm-host marked fresh query stale');
    assertWasmQueryOutputs(kmRes.items, tempRes.items, helpRes.items, 'sparkflow-wasm-host');
    const staleRes = await runHostQuery(2, '100 km');
    assertCond(staleRes.stale === true && Array.isArray(staleRes.items) && staleRes.items.length === 0, `wasm-host failed to drop stale query: ${JSON.stringify(staleRes)}`);

    const buildInvokeFrame = (requestId, dependencyLockHash, expectedWorkflowHash = workflowHash) => ({
      Invoke: {
        plugin_id: manifest.id,
        request: { request_id: requestId, capability: 'pure.compute', parameters: [['query', '100 km']], cancel_token: null },
        grant_id: null, effect: 'pure', sensitive: false, batch: false, cross_boundary_write: false,
        resource: `plugin://${manifest.id}/pure.compute`, dependency_lock_hash: dependencyLockHash,
        policy_version: policyVersion, expected_workflow_hash: expectedWorkflowHash,
      },
    });
    const invokeRes = await client.request(buildInvokeFrame('dogfood-invoke-1', lockHash, workflowHash));
    assertCond(
      isPlainObject(invokeRes?.Invoke) && Array.isArray(invokeRes.Invoke.events) &&
        invokeRes.Invoke.events.some((ev) => ev?.output === 'Pure WASM unit converter executed inside sandbox') &&
        invokeRes.Invoke.events.some((ev) => ev?.completed === true),
      `wasm-host Invoke failed: ${JSON.stringify(invokeRes)}`,
    );
    const tamperedRes = await client.request(buildInvokeFrame('dogfood-invoke-tampered-1', `sha256:${'0'.repeat(64)}`, workflowHash));
    assertCond(
      isPlainObject(tamperedRes?.Error) && typeof tamperedRes.Error.message === 'string' && /mismatch/i.test(tamperedRes.Error.message),
      `wasm-host failed to reject tampered dependency_lock_hash: ${JSON.stringify(tamperedRes)}`,
    );
    const tamperedWfRes = await client.request(buildInvokeFrame('dogfood-invoke-tampered-wf-1', lockHash, `sha256:${'e'.repeat(64)}`));
    assertCond(
      isPlainObject(tamperedWfRes?.Error) && typeof tamperedWfRes.Error.message === 'string' && /workflow_hash mismatch/i.test(tamperedWfRes.Error.message),
      `wasm-host failed to reject tampered Invoke expected_workflow_hash: ${JSON.stringify(tamperedWfRes)}`,
    );
  } finally {
    if (client) client.close();
    if (!exited && child.pid) {
      if (isWin) {
        try { child.kill(); } catch { /* gone */ }
        await Promise.race([exitPromise, sleep(2500)]);
      } else {
        try { process.kill(-child.pid, 'SIGTERM'); } catch { /* gone */ }
        await Promise.race([exitPromise, sleep(2500)]);
        if (!exited) { try { process.kill(-child.pid, 'SIGKILL'); } catch { /* gone */ } await Promise.race([exitPromise, sleep(2000)]); }
      }
    }
    const cleanupDeadline = Date.now() + 1500;
    while (child.pid && isProcessAlive(child.pid, platform) && Date.now() < cleanupDeadline) await sleep(25);
    const leftover = Boolean(child.pid && isProcessAlive(child.pid, platform));
    if (socketDir) fs.rmSync(socketDir, { recursive: true, force: true });
    if (leftover) throw new Error(`sparkflow-wasm-host left orphaned child process(es) (pid ${child.pid})`);
  }
  return {
    id: 'starter.wasm-unit-converter', mode: isWin ? 'wasm-host-named-pipe' : 'wasm-host-uds',
    queriesChecked: 4, staleDropVerified: true, invokeVerified: true, workflowHashVerified: true,
    tamperedWorkflowHashRejected: true, tamperedLockRejected: true, childCleanupVerified: true, wasmBytes: wasmBytes.length,
  };
}

export async function runStarterPluginsE2EStep({ pluginsDir, binDir, workDir, env, platform = process.platform }) {
  const python = resolvePythonInterpreter(env, platform);
  const gitStatus = verifyGitQuickStatusPlugin({ pluginDir: path.join(pluginsDir, 'git-quick-status'), workDir, env, platform });
  const timestamp = verifyTimestampConverterPlugin({ pluginDir: path.join(pluginsDir, 'timestamp-converter'), env, platform, python });
  const devTools = verifySmartDevToolsPlugin({ pluginDir: path.join(pluginsDir, 'smart-dev-tools'), env, platform, python });
  const uuidGenerator = verifyUuidGeneratorPlugin({ pluginDir: path.join(pluginsDir, 'uuid-generator'), workDir, env, platform, python });
  const wasmConverter = await verifyWasmUnitConverterPlugin({ pluginDir: path.join(pluginsDir, 'wasm-unit-converter'), binDir, workDir, env, platform });
  const expectedMode = platform === 'win32' ? 'wasm-host-named-pipe' : 'wasm-host-uds';
  assertCond(
    wasmConverter.mode === expectedMode && wasmConverter.staleDropVerified === true &&
      wasmConverter.invokeVerified === true && wasmConverter.workflowHashVerified === true &&
      wasmConverter.tamperedWorkflowHashRejected === true && wasmConverter.tamperedLockRejected === true &&
      wasmConverter.childCleanupVerified === true,
    `wasm-unit-converter must verify live host on ${platform}: ${JSON.stringify(wasmConverter)}`,
  );
  return { executedCount: 5, gitStatus, timestamp, devTools, uuidGenerator, wasmConverter };
}

function walkTreeFingerprint(dirPath, baseDir = dirPath, out = []) {
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dirPath, entry.name);
    const rel = path.relative(baseDir, full);
    const st = fs.lstatSync(full);
    if (st.isSymbolicLink()) out.push(`${rel}:symlink`);
    else if (st.isDirectory()) { out.push(`${rel}:dir`); walkTreeFingerprint(full, baseDir, out); }
    else if (st.isFile()) out.push(`${rel}:file:${st.size}:${Math.trunc(st.mtimeMs)}`);
    else out.push(`${rel}:other`);
  }
  return out;
}

export function snapshotHomeState(env = process.env, platform = process.platform) {
  const norm = (v) => (platform === 'win32' ? v.toLowerCase() : v);
  const rawRoots = [env.HOME, env.USERPROFILE].filter((e) => typeof e === 'string' && e.trim().length > 0);
  if (rawRoots.length === 0) rawRoots.push(os.homedir());
  const seen = new Set();
  const roots = [];
  for (const raw of rawRoots) {
    const resolved = path.resolve(raw);
    const key = norm(resolved);
    if (seen.has(key) || !fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) continue;
    seen.add(key);
    const topLevel = {};
    for (const entry of fs.readdirSync(resolved, { withFileTypes: true })) {
      try {
        const st = fs.lstatSync(path.join(resolved, entry.name));
        if (st.isSymbolicLink()) topLevel[entry.name] = 'symlink';
        else if (st.isDirectory()) topLevel[entry.name] = 'dir';
        else if (st.isFile()) topLevel[entry.name] = `file:${st.size}:${Math.trunc(st.mtimeMs)}`;
        else topLevel[entry.name] = 'other';
      } catch { /* ignore transient */ }
    }
    const sparkflowPaths = {};
    for (const rel of SPARKFLOW_HOME_REL_PATHS) {
      const target = path.join(resolved, rel);
      if (!fs.existsSync(target)) sparkflowPaths[rel] = 'absent';
      else {
        const st = fs.lstatSync(target);
        sparkflowPaths[rel] = st.isDirectory() ? walkTreeFingerprint(target).join('|') : `file:${st.size}:${Math.trunc(st.mtimeMs)}`;
      }
    }
    roots.push({ root: resolved, topLevel, sparkflowPaths });
  }
  return { roots };
}

export function assertHomeUnchanged(before, env = process.env, platform = process.platform) {
  const after = snapshotHomeState(env, platform);
  const afterByRoot = new Map(after.roots.map((entry) => [entry.root, entry]));
  const diffs = [];
  for (const prev of before.roots) {
    const curr = afterByRoot.get(prev.root);
    if (!curr) { diffs.push(`home directory vanished: ${prev.root}`); continue; }
    for (const name of [...new Set([...Object.keys(prev.topLevel), ...Object.keys(curr.topLevel)])].sort()) {
      if (prev.topLevel[name] !== curr.topLevel[name]) {
        diffs.push(`${path.join(prev.root, name)} changed (${prev.topLevel[name] ?? 'absent'} -> ${curr.topLevel[name] ?? 'absent'})`);
      }
    }
    for (const rel of SPARKFLOW_HOME_REL_PATHS) {
      if (prev.sparkflowPaths[rel] !== curr.sparkflowPaths[rel]) diffs.push(`${path.join(prev.root, rel)} mutated`);
    }
  }
  if (diffs.length > 0) {
    throw new Error(`HOME/USERPROFILE mutation detected (zero-pollution invariant violated): ${diffs.join('; ')}`);
  }
  return { checkedRoots: before.roots.length, clean: true };
}

export function runSigningStep({ binDir, repoRoot, workDir, env, platform = process.platform }) {
  const signerBin = resolveBinary(binDir, 'sparkflow-package-signer', platform);
  const signingDir = path.join(workDir, 'signing');
  fs.rmSync(signingDir, { recursive: true, force: true }); fs.mkdirSync(signingDir, { recursive: true });
  const privateKey = path.join(signingDir, 'publisher.key'), publicKey = path.join(signingDir, 'publisher.pub'), keyId = 'dogfood-publisher-key-1';
  runCommand(signerBin, ['keygen', '--private-key', privateKey, '--public-key', publicKey], { env, label: 'sparkflow-package-signer keygen' });
  assertCond(/^[0-9a-f]{64}$/i.test(fs.readFileSync(privateKey, 'utf8').trim()) && /^[0-9a-f]{64}$/i.test(fs.readFileSync(publicKey, 'utf8').trim()), 'generated Ed25519 key files must contain 64-char hex keys');
  let privateKeyMode = 'windows-acl';
  if (platform !== 'win32') {
    const mode = fs.statSync(privateKey).mode & 0o777;
    privateKeyMode = `0${mode.toString(8)}`;
    assertCond(mode === 0o600, `expected Ed25519 private key permissions 0600, got ${privateKeyMode}`);
  }
  const installedUuid = path.join(workDir, 'plugins', 'uuid-generator');
  const sourceUuid = fs.existsSync(installedUuid) ? installedUuid : path.join(repoRoot, 'examples', 'plugins', 'uuid-generator');
  const pkgV1 = path.join(signingDir, 'pkg-v1'), pkgV2 = path.join(signingDir, 'pkg-v2');
  copyDirNoSymlinks(sourceUuid, pkgV1); copyDirNoSymlinks(sourceUuid, pkgV2);
  const v2ManifestPath = path.join(pkgV2, 'manifest.json'), v2Manifest = JSON.parse(fs.readFileSync(v2ManifestPath, 'utf8'));
  v2Manifest.version = '1.1.0';
  v2Manifest.capabilities = [...(Array.isArray(v2Manifest.capabilities) ? v2Manifest.capabilities : []), { name: 'network.http', resources: ['https://api.sparkflow.example/v1/publish'], effect: 'irreversible' }];
  fs.writeFileSync(v2ManifestPath, `${JSON.stringify(v2Manifest, null, 2)}\n`);
  const v1Env = path.join(signingDir, 'v1.envelope.json'), v2Env = path.join(signingDir, 'v2.envelope.json'), indexPath = path.join(signingDir, 'index.json');
  const validateEnvelope = (p, ver) => {
    const e = JSON.parse(fs.readFileSync(p, 'utf8'));
    assertCond(e?.signer_key_id === keyId && /^[0-9a-f]{128}$/i.test(String(e?.signature_hex ?? '')) && e?.manifest?.version === ver &&
      /^[0-9a-f]{64}$/i.test(String(e?.manifest?.canonical_workflow_hash ?? '')) && /^[0-9a-f]{64}$/i.test(String(e?.manifest?.dependency_lock_hash ?? '')) &&
      /^[0-9a-f]{64}$/i.test(String(e?.manifest?.artifact_sha256 ?? '')), `signed package envelope failed validation: ${p}`);
  };
  for (const [pkg, envPath, ver] of [[pkgV1, v1Env, '1.0.0'], [pkgV2, v2Env, '1.1.0']]) {
    runCommand(signerBin, ['sign', '--package-dir', pkg, '--private-key', privateKey, '--signer-key-id', keyId, '--output', envPath], { env, label: `sparkflow-package-signer sign ${ver}` });
    validateEnvelope(envPath, ver);
    runCommand(signerBin, ['verify', '--envelope', envPath, '--package-dir', pkg, '--public-key', publicKey], { env, label: `sparkflow-package-signer verify ${ver}` });
  }
  const diffRes = runCommand(signerBin, ['diff', '--old', v1Env, '--new', v2Env], { env, label: 'sparkflow-package-signer diff' });
  let diff; try { diff = JSON.parse(diffRes.stdout); } catch (err) { throw new Error(`sparkflow-package-signer diff emitted invalid JSON: ${err.message}`); }
  assertCond(diff?.escalated === true, `expected permission escalation diff escalated===true, got ${JSON.stringify(diff)}`);
  assertCond(Array.isArray(diff.added_capabilities) && diff.added_capabilities.includes('network.http'), `expected added_capabilities to include 'network.http', got ${JSON.stringify(diff.added_capabilities)}`);
  runCommand(signerBin, ['build-index', '--output', indexPath, '--private-key', privateKey, '--signer-key-id', keyId, v1Env, v2Env], { env, label: 'sparkflow-package-signer build-index' });
  const index = JSON.parse(fs.readFileSync(indexPath, 'utf8'));
  assertCond(Array.isArray(index.packages) && index.packages.length === 2 && index.signer_key_id === keyId && /^[0-9a-f]{128}$/i.test(String(index.signature_hex ?? '')), `signed static index failed validation: ${indexPath}`);
  return { keyId, privateKeyMode, verifiedVersions: ['1.0.0', '1.1.0'], escalated: diff.escalated, addedCapabilities: diff.added_capabilities, indexPackages: index.packages.length };
}

const formatMs = (value) => (Number.isFinite(value) ? `${value.toFixed(3)} ms` : 'n/a');

export function formatMarkdownSummary(result) {
  const { benchmark, cli, barRss, studioExit, plugins, pluginE2E, signing, homeIsolation, platform, arch, nodeVersion, workDir } = result;
  const lines = [
    `## Sparkflow Release Dogfood E2E Summary (${platform}/${arch})`, '',
    `- **Status**: PASS`, `- **Runtime**: Node ${nodeVersion}`, `- **Isolated work dir**: \`${workDir}\``, '',
    '### Step 1 — Release Hot-Path Performance Budgets', '',
    `- **5k hot index cold query p95**: ${formatMs(benchmark.highlights.hot5kP95Ms)}`,
    `- **50k mixed CJK/emoji cold query p95**: ${formatMs(benchmark.highlights.full50kP95Ms)}`,
    `- **Selection move + UI snapshot p95**: ${formatMs(benchmark.highlights.selectionP95Ms)}`,
    `- **100-plugin fanout**: ${benchmark.fanout.plugins} plugins x ${benchmark.fanout.batches} batches (p95 ${formatMs(benchmark.highlights.fanoutP95Ms)}, accepted=${benchmark.fanout.accepted}, timed_out=${benchmark.fanout.timed_out}, failed=${benchmark.fanout.failed}, stale_dropped=${benchmark.fanout.stale_dropped}, timeout=${benchmark.fanout.timeout_ms}ms)`,
  ];
  if (Number.isFinite(benchmark.memory?.rss_bytes)) lines.push(`- **Benchmark runner RSS**: ${(benchmark.memory.rss_bytes / (1024 * 1024)).toFixed(2)} MiB (${benchmark.memory.source})`);
  if (barRss) lines.push(`- **Direct \`sparkflow-bar\` steady RSS**: ${barRss.rssMiB.toFixed(2)} MiB (${barRss.rssBytes} bytes, render=${formatMs(barRss.renderMs)}, source=${barRss.source})`);
  if (studioExit) lines.push(`- **\`sparkflow-studio\` cold-path exit**: mode=\`${studioExit.mode}\`, authenticated=${studioExit.authenticated}, methods=${studioExit.methodsCalled.join(',')}, exitedCleanly=${studioExit.exitedCleanly}, processGone=${studioExit.processGone}, ipcCleaned=${studioExit.ipcCleaned}`);
  lines.push('', '| Metric | p50 (ms) | p95 (ms) | p99 (ms) | Budget (ms) | Status |', '|---|---:|---:|---:|---:|---|');
  for (const m of benchmark.metrics) {
    lines.push(`| ${m.name} | ${m.percentile.p50_ms.toFixed(3)} | ${m.percentile.p95_ms.toFixed(3)} | ${m.percentile.p99_ms.toFixed(3)} | ${Number.isFinite(m.budget_ms) ? m.budget_ms.toFixed(3) : 'n/a'} | ${m.passed ? 'PASS' : 'FAIL'} |`);
  }
  lines.push('', '### Step 2 — CLI Sanity & Cold-Path Lifecycle', '');
  for (const item of cli) lines.push(`- \`${item.binary}\`: \`${item.version}\` (\`--help\`: ${item.helpLines} lines)`);
  lines.push(
    '', '### Step 3 — Starter Plugins Install & Validation', '',
    `- **Install method**: \`${plugins.method}\``,
    `- **Plugins verified**: ${plugins.plugins.length} (${plugins.plugins.map((p) => `\`${p.id}\``).join(', ')})`,
    `- **WASM magic checks**: ${plugins.wasmFilesChecked}`,
  );
  if (pluginE2E) {
    const wc = pluginE2E.wasmConverter;
    lines.push(
      '', '### Step 4 — Starter Plugins End-to-End Execution', '',
      `- **Plugins executed end-to-end**: ${pluginE2E.executedCount}/5`,
      `- \`starter.git-status\`: ${pluginE2E.gitStatus.items} Alfred v2 items (branch \`${pluginE2E.gitStatus.branch}\`, 1 modified + 1 untracked)`,
      `- \`starter.timestamp\`: ${pluginE2E.timestamp.queriesChecked} queries verified (1700000000 -> \`${pluginE2E.timestamp.isoUtc}\`)`,
      `- \`starter.dev-tools\`: ${pluginE2E.devTools.queriesChecked} queries verified (menu, b64, url, color + mods/autocomplete/text.copy/quicklookurl/variables)`,
      `- \`starter.uuid-generator\`: ${pluginE2E.uuidGenerator.invocations} runs verified (RFC-4122 UUIDv4, distinct=${pluginE2E.uuidGenerator.distinctUuids})`,
      `- \`starter.wasm-unit-converter\`: mode=\`${wc.mode}\` (${wc.queriesChecked} queries, staleDrop=${wc.staleDropVerified}, invoke=${wc.invokeVerified}, workflowHash=${wc.workflowHashVerified}, tamperedWorkflowHashRejected=${wc.tamperedWorkflowHashRejected}, tamperedLockRejected=${wc.tamperedLockRejected}, childCleanup=${wc.childCleanupVerified}, ${wc.wasmBytes}B)`,
    );
  }
  lines.push(
    '', '### Step 5 — Ed25519 Signed Store Loop & Home Isolation', '',
    `- **Private key permissions**: \`${signing.privateKeyMode}\``,
    `- **Sign & verify**: ${signing.verifiedVersions.join(' -> ')} (\`${signing.keyId}\`)`,
    `- **Privilege escalation diff**: \`escalated=${signing.escalated}\` (added: ${signing.addedCapabilities.join(', ')})`,
    `- **Static index built**: ${signing.indexPackages} signed packages`,
    ...(homeIsolation ? [`- **HOME/USERPROFILE isolation**: clean (${homeIsolation.checkedRoots} root(s) verified unchanged)`] : []), '',
  );
  return lines.join('\n');
}

export async function runDogfoodE2E(rawOptions = {}, { platform = process.platform, env = process.env } = {}) {
  const repoRoot = path.resolve(rawOptions.repoRoot ?? DEFAULT_REPO_ROOT);
  const binDir = path.resolve(rawOptions.binDir ?? path.join(repoRoot, 'target', 'release'));
  const workDir = rawOptions.workDir ? path.resolve(rawOptions.workDir) : fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-dogfood-'));
  assertIsolatedWorkDir(workDir, env, platform);
  fs.mkdirSync(workDir, { recursive: true });
  const isolatedEnv = {
    ...env,
    SPARKFLOW_DATA_DIR: path.join(workDir, 'data'), XDG_DATA_HOME: path.join(workDir, 'xdg-data'),
    XDG_CONFIG_HOME: path.join(workDir, 'xdg-config'), XDG_CACHE_HOME: path.join(workDir, 'xdg-cache'),
    PYTHONDONTWRITEBYTECODE: '1', PYTHONNOUSERSITE: '1', PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8',
  };
  for (const d of [isolatedEnv.SPARKFLOW_DATA_DIR, isolatedEnv.XDG_DATA_HOME, isolatedEnv.XDG_CONFIG_HOME, isolatedEnv.XDG_CACHE_HOME]) fs.mkdirSync(d, { recursive: true });

  const homeBefore = snapshotHomeState(env, platform);
  const benchmark = runBenchmarkStep({ binDir, env: isolatedEnv, platform });
  const cli = runCliSanityStep({ binDir, env: isolatedEnv, platform });
  const plugins = runPluginInstallStep({ repoRoot, workDir, env: isolatedEnv, platform });
  const barRss = runBarRssStep({ binDir, workDir, pluginsDir: plugins.pluginsDir, env: isolatedEnv, platform });
  const studioExit = await runStudioExitStep({ binDir, workDir, env: isolatedEnv, platform });
  const pluginE2E = await runStarterPluginsE2EStep({ pluginsDir: plugins.pluginsDir, binDir, workDir, env: isolatedEnv, platform });
  const signing = runSigningStep({ binDir, repoRoot, workDir, env: isolatedEnv, platform });
  const homeIsolation = assertHomeUnchanged(homeBefore, env, platform);

  const result = { platform, arch: process.arch, nodeVersion: process.version, workDir, benchmark, cli, barRss, studioExit, plugins, pluginE2E, signing, homeIsolation };
  const summary = formatMarkdownSummary(result);
  const reportPath = path.join(workDir, 'dogfood-summary.md');
  const jsonReportPath = path.join(workDir, 'dogfood-summary.json');
  fs.writeFileSync(reportPath, summary, 'utf8');
  fs.writeFileSync(jsonReportPath, `${JSON.stringify(result, null, 2)}\n`, 'utf8');
  const summaryFile = rawOptions.summaryFile !== undefined ? rawOptions.summaryFile : env.GITHUB_STEP_SUMMARY ? path.resolve(env.GITHUB_STEP_SUMMARY) : null;
  if (summaryFile) { fs.mkdirSync(path.dirname(summaryFile), { recursive: true }); fs.appendFileSync(summaryFile, `${summary}\n`, 'utf8'); }
  return { ...result, summary, reportPath, jsonReportPath, summaryFile };
}

async function main() {
  let options;
  try { options = parseArgs(process.argv.slice(2), process.env); }
  catch (error) { console.error(`Error: ${error.message}\n\n${usage()}`); process.exitCode = 2; return; }
  if (options.help) { console.log(usage()); return; }
  try { console.log((await runDogfoodE2E(options)).summary); }
  catch (error) { console.error(`Dogfood E2E failed: ${error.message}`); process.exitCode = 1; }
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  await main();
}
