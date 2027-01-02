#!/usr/bin/env node
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assertCond, assertHomeUnchanged, assertIsolatedWorkDir, buildWindowsWasmHostPipePath,
  connectFramedIpcWithRetry, copyDirNoSymlinks, copyStarterPlugins, createFramedIpcClient,
  createPrivateSocketEndpoint, decodeProtoFields, formatBytesMiB, formatMs, isPlainObject,
  isProcessAlive, parseAndValidateAlfredV2, pbBytes, pbVarint, resolveBinary, resolvePosixShell,
  resolvePythonInterpreter, runCommand, sleep, snapshotHomeState, toMiB,
  validateInstalledPluginsDir, validateWasmMagic, validateWasmQuota, waitUpTo,
} from './dogfood-helpers.mjs';

export {
  assertHomeUnchanged, assertIsolatedWorkDir, buildWindowsWasmHostPipePath,
  connectFramedIpcWithRetry, copyStarterPlugins, parseAndValidateAlfredV2, resolveBinary,
  resolvePosixShell, resolvePythonInterpreter, snapshotHomeState, validateInstalledPluginsDir,
  validateWasmMagic, validateWasmQuota,
};

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_REPO_ROOT = path.resolve(SCRIPT_DIR, '../..');
const UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const REQUIRED_BENCHMARK_METRICS = [
  '5k_hot_index_cold_query', '50k_mixed_cjk_emoji_cold_query',
  'selection_move_and_ui_snapshot_rebuild', 'plugin_fanout_100_summary',
];
const BENCHMARK_P95_BUDGETS_MS = {
  '5k_hot_index_cold_query': 5.0,
  '50k_mixed_cjk_emoji_cold_query': 15.0,
  'selection_move_and_ui_snapshot_rebuild': 8.0,
};

export const MAX_BAR_STEADY_RSS_BYTES = 70 * 1024 * 1024; // 70 MiB per AGENTS.md 40-70 MB budget
export const WARM_PLUGIN_TARGET_MS = 50;
export const WARM_PLUGIN_HARD_CAP_MS = 120;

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
    if (Object.prototype.hasOwnProperty.call(BENCHMARK_P95_BUDGETS_MS, metric.name)) {
      const cap = BENCHMARK_P95_BUDGETS_MS[metric.name];
      assertCond(p.p95_ms <= cap, `benchmark metric '${metric.name}' p95 (${p.p95_ms}ms) exceeds budget (${cap}ms)`);
    }
    byName.set(metric.name, metric);
  }
  for (const required of REQUIRED_BENCHMARK_METRICS) assertCond(byName.has(required), `benchmark report missing required metric '${required}'`);
  const fanout = report.plugin_fanout;
  const intFields = ['plugins', 'batches', 'timeout_ms', 'accepted', 'timed_out', 'failed', 'stale_dropped'];
  assertCond(isPlainObject(fanout) && intFields.every((k) => Number.isInteger(fanout[k])), 'benchmark report missing valid plugin_fanout summary');
  assertCond(fanout.plugins >= 100 && fanout.accepted > 0 && fanout.stale_dropped >= fanout.batches, `plugin_fanout summary out of bounds: ${JSON.stringify(fanout)}`);
  const mem = report.memory ?? {};
  return {
    passed: true, releaseProfile: Boolean(report.release_profile), metrics: report.metrics,
    highlights: {
      hot5kP95Ms: byName.get('5k_hot_index_cold_query').percentile.p95_ms,
      full50kP95Ms: byName.get('50k_mixed_cjk_emoji_cold_query').percentile.p95_ms,
      selectionP95Ms: byName.get('selection_move_and_ui_snapshot_rebuild').percentile.p95_ms,
      keyboardP95Ms: byName.get('keyboard_three_state_and_permission_transition')?.percentile.p95_ms ?? null,
      steadyMultiturnP95Ms: byName.get('steady_state_multiturn_clipboard_256')?.percentile.p95_ms ?? null,
      fanoutP95Ms: byName.get('plugin_fanout_100_summary').percentile.p95_ms,
    },
    fanout,
    memory: {
      rss_bytes: Number.isFinite(mem.rss_bytes) ? mem.rss_bytes : null,
      phys_footprint_bytes: Number.isFinite(mem.phys_footprint_bytes) ? mem.phys_footprint_bytes : null,
      working_set_bytes: Number.isFinite(mem.working_set_bytes) ? mem.working_set_bytes : null,
      source: typeof mem.source === 'string' ? mem.source : 'unavailable',
    },
    steadyState: report.steady_state ?? null,
    fuzzy: report.fuzzy_queries_exercised ?? null,
  };
}

export function runBenchmarkStep({ binDir, env, platform = process.platform }) {
  const runnerBin = resolveBinary(binDir, 'sparkflow-benchmark-runner', platform);
  return parseAndVerifyBenchmarkReport(runCommand(runnerBin, ['--suite', 'all', '--json', '--enforce'], { env, label: 'sparkflow-benchmark-runner' }).stdout);
}

export function parseBarRssOutput(rawStdout, platform = process.platform) {
  const text = String(rawStdout ?? '').trim();
  const readNum = (k, re) => { const m = text.match(new RegExp(`\\b${k}=(${re})\\b`)); return m ? Number(m[1]) : null; };
  const rawPhysFootprint = readNum('phys_footprint', '-?\\d+');
  const rawResidentSize = readNum('resident_size', '-?\\d+');
  const rawRssKb = readNum('rss_kb', '-?\\d+');
  const rawWorkingSet = readNum('working_set_bytes', '-?\\d+');
  const renderMs = readNum('render_ms', '[0-9]+(?:\\.[0-9]+)?');

  for (const [label, raw] of [
    ['phys_footprint', rawPhysFootprint],
    ['resident_size', rawResidentSize],
    ['rss_kb', rawRssKb],
    ['working_set_bytes', rawWorkingSet],
  ]) {
    if (raw !== null && (!Number.isFinite(raw) || raw <= 0)) {
      throw new Error(`sparkflow-bar --measure-rss --steady emitted unparseable RSS output (non-positive ${label}=${raw}): ${text}`);
    }
  }

  // Keep distinct OS memory metrics strictly separate: never conflate phys_footprint or working_set_bytes as rssBytes.
  const physFootprintBytes = rawPhysFootprint;
  const residentSizeBytes = rawResidentSize;
  const workingSetBytes = rawWorkingSet;
  const rssBytes = rawRssKb !== null ? rawRssKb * 1024 : residentSizeBytes;

  const hasPositiveMetric = [rssBytes, physFootprintBytes, workingSetBytes].some((v) => v !== null && Number.isFinite(v) && v > 0);
  if (hasPositiveMetric) {
    return {
      rssBytes,
      rssMiB: toMiB(rssBytes),
      physFootprintBytes,
      physFootprintMiB: toMiB(physFootprintBytes),
      residentSizeBytes,
      workingSetBytes,
      workingSetMiB: toMiB(workingSetBytes),
      renderMs,
      source: `sparkflow-bar:--measure-rss --steady (${platform})`,
      needsHostWrapper: false,
    };
  }
  if (platform === 'linux' && text.includes('sparkflow-bar RSS measurement requested')) {
    return {
      rssBytes: null, rssMiB: null, physFootprintBytes: null, physFootprintMiB: null,
      residentSizeBytes: null, workingSetBytes: null, workingSetMiB: null, renderMs: null,
      source: 'sparkflow-bar:--measure-rss --steady (linux-rusage)', needsHostWrapper: true,
    };
  }
  throw new Error(`sparkflow-bar --measure-rss --steady emitted unparseable RSS output: ${text || '<empty>'}`);
}

export function assertBarMemoryWithinBudget(sample, maxBytes = MAX_BAR_STEADY_RSS_BYTES, platform = process.platform) {
  assertCond(isPlainObject(sample), 'bar memory sample must be an object');
  assertCond(Number.isFinite(maxBytes) && maxBytes > 0, `invalid maxBytes budget: ${maxBytes}`);
  const metrics = [
    ['rssBytes', sample.rssBytes ?? null],
    ['physFootprintBytes', sample.physFootprintBytes ?? null],
    ['workingSetBytes', sample.workingSetBytes ?? null],
    ['residentSizeBytes', sample.residentSizeBytes ?? null],
  ];
  const primaryCount = metrics.slice(0, 3).filter(([, val]) => val !== null).length;
  assertCond(primaryCount > 0, 'sparkflow-bar steady memory report has no measured rssBytes, physFootprintBytes, or workingSetBytes');
  if (platform === 'win32') assertCond(sample.workingSetBytes !== null, 'Windows sparkflow-bar steady memory report missing workingSetBytes');
  if (platform === 'linux') assertCond(sample.rssBytes !== null, 'Linux sparkflow-bar steady memory report missing rssBytes');
  if (platform === 'darwin') assertCond(sample.physFootprintBytes !== null || sample.rssBytes !== null, 'macOS sparkflow-bar steady memory report missing physFootprintBytes and rssBytes');

  for (const [name, value] of metrics) {
    if (value === null) continue;
    assertCond(Number.isFinite(value) && value > 0, `sparkflow-bar steady ${name} must be positive, got ${value}`);
  }

  // Enforce the 70 MiB budget against each OS's authoritative private/steady memory metric
  // (on macOS, `resident_size`/`rssBytes` includes ~60 MiB of read-only dyld_shared_cache AppKit
  // frameworks, whereas `phys_footprint` is Activity Monitor's authoritative memory footprint).
  const authoritative = platform === 'darwin'
    ? (sample.physFootprintBytes !== null ? ['physFootprintBytes', sample.physFootprintBytes] : ['rssBytes', sample.rssBytes])
    : platform === 'win32'
      ? ['workingSetBytes', sample.workingSetBytes]
      : ['rssBytes', sample.rssBytes];
  const [authName, authValue] = authoritative;
  const budgetMiB = toMiB(maxBytes);
  assertCond(
    authValue <= maxBytes,
    `sparkflow-bar steady ${authName} (${toMiB(authValue).toFixed(2)} MiB / ${authValue} bytes) exceeds ${budgetMiB.toFixed(2)} MiB budget (${maxBytes} bytes)`,
  );
}

export function runBarRssStep({ binDir, workDir, pluginsDir, env, platform = process.platform, maxRssBytes = MAX_BAR_STEADY_RSS_BYTES }) {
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
    parsed.rssMiB = toMiB(parsed.rssBytes);
  }
  assertBarMemoryWithinBudget(parsed, maxRssBytes, platform);
  return {
    binary: 'sparkflow-bar',
    steady: true,
    rssBytes: parsed.rssBytes,
    rssMiB: parsed.rssMiB,
    physFootprintBytes: parsed.physFootprintBytes,
    physFootprintMiB: parsed.physFootprintMiB,
    residentSizeBytes: parsed.residentSizeBytes,
    workingSetBytes: parsed.workingSetBytes,
    workingSetMiB: parsed.workingSetMiB,
    budgetBytes: maxRssBytes,
    budgetMiB: toMiB(maxRssBytes),
    withinBudget: true,
    renderMs: parsed.renderMs,
    source: parsed.source,
  };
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
    await waitUpTo(exitPromise, 10_000, 'sparkflow-studio --headless-smoke timed out after 10s');
    if (serverError) throw serverError;
    assertCond(exitCode === 0, `sparkflow-studio exited with code=${exitCode}, signal=${exitSignal}: ${stderrBuf.trim()}`);
    assertCond(authenticated, 'sparkflow-studio did not complete authenticated Protobuf Hello handshake');
    for (const m of ['workflow.list', 'audit.verify_chain', 'studio.close']) {
      assertCond(methodsCalled.includes(m), `sparkflow-studio did not execute '${m}' (called: ${methodsCalled.join(', ')})`);
    }
  } finally {
    if (!exited && child.pid) { try { child.kill(); } catch {} await waitUpTo(exitPromise, 2000); }
    await new Promise((res) => server.close(() => res()));
    if (!isWin) { try { fs.unlinkSync(endpointPath); } catch {} if (socketDir) fs.rmSync(socketDir, { recursive: true, force: true }); }
  }
  const dl = Date.now() + 1500;
  while (child.pid && isProcessAlive(child.pid, platform) && Date.now() < dl) await sleep(25);
  assertCond(!(child.pid && isProcessAlive(child.pid, platform)), `sparkflow-studio left orphaned process (pid ${child.pid})`);
  assertCond(isWin || !fs.existsSync(endpointPath), `sparkflow-studio left IPC endpoint behind: ${endpointPath}`);
  return { binary: 'sparkflow-studio', mode: isWin ? 'studio-named-pipe' : 'studio-uds', authenticated: true, methodsCalled, exitedCleanly: true, processGone: true, ipcCleaned: true };
}

export async function runScriptHostSmokeStep({ binDir, workDir, env, platform = process.platform }) {
  const hostBin = resolveBinary(binDir, 'sparkflow-script-host', platform);
  const isWin = platform === 'win32';
  const { socketDir } = isWin
    ? { socketDir: path.join(workDir, 'sh-win') }
    : createPrivateSocketEndpoint(workDir, 'sh', 'host.sock', platform);
  if (isWin) fs.mkdirSync(socketDir, { recursive: true });

  let stdoutBuf = '', stderrBuf = '', exited = false, exitCode = null, exitSignal = null, spawnErr = null;
  let lineResolver = null;
  const firstLinePromise = new Promise((resolve) => { lineResolver = resolve; });
  const child = spawn(hostBin, [], {
    cwd: workDir,
    env: { ...env, SPARKFLOW_SCRIPT_HOST_DIR: socketDir },
    detached: !isWin,
    windowsHide: true,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  child.stdout.on('data', (chunk) => {
    if (stdoutBuf.length < 16_384) stdoutBuf += chunk.toString('utf8');
    const nl = stdoutBuf.indexOf('\n');
    if (nl !== -1 && lineResolver) { const r = lineResolver; lineResolver = null; r(stdoutBuf.slice(0, nl).trim()); }
  });
  child.stderr.on('data', (chunk) => { if (stderrBuf.length < 4096) stderrBuf += chunk.toString('utf8'); });
  const exitPromise = new Promise((resolve) => {
    child.once('error', (error) => { exited = true; spawnErr = error; if (lineResolver) { const r = lineResolver; lineResolver = null; r(null); } resolve(); });
    child.once('exit', (code, signal) => { exited = true; exitCode = code; exitSignal = signal; if (lineResolver) { const r = lineResolver; lineResolver = null; r(null); } resolve(); });
  });

  let client = null, endpointPath = null;
  try {
    const firstLine = await waitUpTo(firstLinePromise, 5000, `sparkflow-script-host did not emit endpoint within 5s (stderr=${stderrBuf.trim()})`);
    if (spawnErr) throw new Error(`sparkflow-script-host failed to execute: ${spawnErr.message}`);

    if (firstLine === null) {
      await exitPromise;
      throw new Error(`sparkflow-script-host exited without binding endpoint (code=${exitCode}, signal=${exitSignal}, stderr=${stderrBuf.trim()})`);
    }

    let endpoint;
    try { endpoint = JSON.parse(firstLine); }
    catch (error) { throw new Error(`sparkflow-script-host emitted invalid endpoint JSON '${firstLine}': ${error.message}`); }
    assertCond(
      isPlainObject(endpoint) && typeof endpoint.socket === 'string' && endpoint.socket.length > 0 &&
        typeof endpoint.token === 'string' && /^[0-9a-f]{64}$/i.test(endpoint.token),
      `sparkflow-script-host emitted malformed endpoint descriptor: ${firstLine}`,
    );
    endpointPath = endpoint.socket;
    if (!isWin) {
      assertCond(fs.existsSync(endpointPath), `sparkflow-script-host socket does not exist: ${endpointPath}`);
      const mode = fs.statSync(endpointPath).mode & 0o777;
      assertCond(mode === 0o600, `sparkflow-script-host socket must have 0600 permissions, got 0${mode.toString(8)}`);
    }

    // Verify invalid one-time token is rejected without consuming the real token.
    const badToken = endpoint.token === '0'.repeat(64) ? '1'.repeat(64) : '0'.repeat(64);
    const badProbe = await connectFramedIpcWithRetry({
      endpointPath, isNamedPipe: isWin, isChildExited: () => exited,
      getExitDetail: () => `code=${exitCode}, signal=${exitSignal}: ${stderrBuf.trim()}`,
      timeoutMs: 3000, hostName: 'sparkflow-script-host',
    });
    try {
      const badReply = await badProbe.request({ Handshake: { token: badToken } }, 2000);
      assertCond(badReply?.Handshake?.accepted !== true, `sparkflow-script-host accepted invalid handshake token: ${JSON.stringify(badReply)}`);
    } catch (error) {
      assertCond(!/accepted invalid handshake token/i.test(error.message), error.message);
    } finally { badProbe.close(); }

    // Authenticate with real one-time token, check Ping -> Pong, and verify ungranted RunOneshot fails closed.
    client = await connectFramedIpcWithRetry({
      endpointPath, isNamedPipe: isWin, isChildExited: () => exited,
      getExitDetail: () => `code=${exitCode}, signal=${exitSignal}: ${stderrBuf.trim()}`,
      timeoutMs: 3000, hostName: 'sparkflow-script-host',
    });
    const hs = await client.request({ Handshake: { token: endpoint.token } }, 3000);
    assertCond(hs?.Handshake?.accepted === true, `sparkflow-script-host rejected valid handshake: ${JSON.stringify(hs)}`);
    assertCond((await client.request('Ping', 3000)) === 'Pong', 'sparkflow-script-host Ping failed');
    const deny = await client.request({
      RunOneshot: {
        request_id: 'dogfood-script-deny-1',
        spec: { program: isWin ? 'cmd.exe' : '/bin/sh', args: isWin ? ['/c', 'echo', 'denied'] : ['-c', 'echo denied'] },
      },
    }, 3000);
    assertCond(
      isPlainObject(deny?.Error) && deny.Error.denied === true,
      `sparkflow-script-host failed to deny ungranted RunOneshot: ${JSON.stringify(deny)}`,
    );

    client.close();
    client = null;
    if (child.stdin && !child.stdin.destroyed) child.stdin.end();
    await waitUpTo(exitPromise, 2500);
    assertCond(exited && exitCode === 0, `sparkflow-script-host did not exit cleanly on stdin EOF (exited=${exited}, code=${exitCode}, signal=${exitSignal}, stderr=${stderrBuf.trim()})`);
  } finally {
    if (client) client.close();
    if (child.stdin && !child.stdin.destroyed) { try { child.stdin.end(); } catch {} }
    if (!exited && child.pid) {
      if (isWin) { try { child.kill(); } catch {} await waitUpTo(exitPromise, 2000); }
      else {
        try { process.kill(-child.pid, 'SIGTERM'); } catch {}
        await waitUpTo(exitPromise, 2000);
        if (!exited) { try { process.kill(-child.pid, 'SIGKILL'); } catch {} await waitUpTo(exitPromise, 1500); }
      }
    }
    const dl = Date.now() + 1500;
    while (child.pid && isProcessAlive(child.pid, platform) && Date.now() < dl) await sleep(25);
    const leftover = Boolean(child.pid && isProcessAlive(child.pid, platform));
    if (socketDir) fs.rmSync(socketDir, { recursive: true, force: true });
    if (leftover) throw new Error(`sparkflow-script-host left orphaned process(es) (pid ${child.pid})`);
  }
  return {
    binary: 'sparkflow-script-host', mode: isWin ? 'script-host-named-pipe' : 'script-host-uds',
    binaryVerified: true, badTokenRejected: true, authenticated: true,
    pingVerified: true, unauthorizedExecDenied: true, exitedCleanly: true, processGone: true, ipcCleaned: true,
  };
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

export function verifyGitQuickStatusPlugin({ pluginDir, workDir, env, platform = process.platform }) {
  const meta = JSON.parse(fs.readFileSync(path.join(pluginDir, 'plugin.json'), 'utf8'));
  const scriptPath = path.join(pluginDir, meta.script);
  const usePython = meta.interpreter === 'python3';
  const py = usePython ? resolvePythonInterpreter(env, platform) : null;
  const shell = usePython ? null : resolvePosixShell(meta.interpreter, env, platform);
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
  const scriptArg = platform === 'win32' && !usePython ? scriptPath.replace(/\\/g, '/') : scriptPath;
  const [execCmd, execArgs] = usePython ? [py.command, [...py.prefixArgs, scriptArg, queryRepo]] : [shell, [scriptArg, queryRepo]];
  const data = parseAndValidateAlfredV2(runCommand(execCmd, execArgs, { cwd: workDir, env: gitEnv, label: 'git-quick-status E2E' }).stdout, 'git-quick-status', { minItems: 3 });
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

  let stderrBuf = '', exited = false, exitInfo = '', firstBatchMs = null, maxQueryMs = null;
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
      const startedNs = process.hrtime.bigint();
      const reply = await client.request({ Query: { plugin_id: manifest.id, request: { sequence, text, limit: 8 } } });
      const elapsedMs = Number(process.hrtime.bigint() - startedNs) / 1e6;
      assertCond(isPlainObject(reply?.Query), `wasm-host Query(${text}) failed: ${JSON.stringify(reply)}`);
      return { ...reply.Query, elapsedMs };
    };
    const kmRes = await runHostQuery(1, '100 km');
    const tempRes = await runHostQuery(2, '37 c');
    const helpRes = await runHostQuery(3, '');
    assertCond(!kmRes.stale && !tempRes.stale && !helpRes.stale, 'wasm-host marked fresh query stale');
    assertWasmQueryOutputs(kmRes.items, tempRes.items, helpRes.items, 'sparkflow-wasm-host');

    firstBatchMs = Number(kmRes.elapsedMs.toFixed(3));
    maxQueryMs = Number(Math.max(kmRes.elapsedMs, tempRes.elapsedMs, helpRes.elapsedMs).toFixed(3));
    assertCond(
      Number.isFinite(firstBatchMs) && firstBatchMs >= 0 && firstBatchMs <= WARM_PLUGIN_HARD_CAP_MS,
      `warm sparkflow-wasm-host first-batch latency (${firstBatchMs.toFixed(3)}ms) exceeded hard cap (${WARM_PLUGIN_HARD_CAP_MS}ms)`,
    );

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
        await waitUpTo(exitPromise, 2500);
      } else {
        try { process.kill(-child.pid, 'SIGTERM'); } catch { /* gone */ }
        await waitUpTo(exitPromise, 2500);
        if (!exited) { try { process.kill(-child.pid, 'SIGKILL'); } catch { /* gone */ } await waitUpTo(exitPromise, 2000); }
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
    queriesChecked: 4, firstBatchMs, firstBatchTargetMs: WARM_PLUGIN_TARGET_MS,
    firstBatchHardCapMs: WARM_PLUGIN_HARD_CAP_MS, firstBatchWithinTarget: firstBatchMs <= WARM_PLUGIN_TARGET_MS,
    maxQueryMs, staleDropVerified: true, invokeVerified: true, workflowHashVerified: true,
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
      wasmConverter.childCleanupVerified === true && Number.isFinite(wasmConverter.firstBatchMs) &&
      wasmConverter.firstBatchMs <= WARM_PLUGIN_HARD_CAP_MS,
    `wasm-unit-converter must verify live host on ${platform}: ${JSON.stringify(wasmConverter)}`,
  );
  return { executedCount: 5, gitStatus, timestamp, devTools, uuidGenerator, wasmConverter };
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

export function formatMarkdownSummary(result) {
  const { benchmark, cli, barRss, studioExit, scriptHost, plugins, pluginE2E, signing, homeIsolation, platform, arch, nodeVersion, workDir } = result;
  const lines = [
    `## Sparkflow Release Dogfood E2E Summary (${platform}/${arch})`, '',
    `- **Status**: PASS`, `- **Runtime**: Node ${nodeVersion}`, `- **Isolated work dir**: \`${workDir}\``, '',
    '### Step 1 — Release Hot-Path Performance Budgets', '',
    `- **5k hot index cold query p95**: ${formatMs(benchmark.highlights.hot5kP95Ms)}`,
    `- **50k mixed CJK/emoji cold query p95**: ${formatMs(benchmark.highlights.full50kP95Ms)}`,
    `- **Selection move + UI snapshot p95**: ${formatMs(benchmark.highlights.selectionP95Ms)}`,
    ...(Number.isFinite(benchmark.highlights.steadyMultiturnP95Ms) ? [`- **Steady-state multi-turn (256 Smart Clipboard) p95**: ${formatMs(benchmark.highlights.steadyMultiturnP95Ms)}`] : []),
    `- **100-plugin fanout**: ${benchmark.fanout.plugins} plugins x ${benchmark.fanout.batches} batches (p95 ${formatMs(benchmark.highlights.fanoutP95Ms)}, accepted=${benchmark.fanout.accepted}, timed_out=${benchmark.fanout.timed_out}, failed=${benchmark.fanout.failed}, stale_dropped=${benchmark.fanout.stale_dropped}, timeout=${benchmark.fanout.timeout_ms}ms)`,
  ];
  const bm = benchmark.memory ?? {};
  if ([bm.rss_bytes, bm.phys_footprint_bytes, bm.working_set_bytes].some((v) => Number.isFinite(v))) {
    lines.push(`- **Benchmark runner memory**: rss=${formatBytesMiB(bm.rss_bytes ?? null)}, phys_footprint=${formatBytesMiB(bm.phys_footprint_bytes ?? null)}, working_set=${formatBytesMiB(bm.working_set_bytes ?? null)} (${bm.source})`);
  }
  if (barRss) {
    const budgetText = Number.isFinite(barRss.budgetMiB) ? `${barRss.budgetMiB.toFixed(2)} MiB` : `${toMiB(MAX_BAR_STEADY_RSS_BYTES).toFixed(2)} MiB`;
    lines.push(`- **Direct \`sparkflow-bar\` steady memory** (budget <= ${budgetText}): rssBytes=${formatBytesMiB(barRss.rssBytes)}, physFootprintBytes=${formatBytesMiB(barRss.physFootprintBytes)}, workingSetBytes=${formatBytesMiB(barRss.workingSetBytes)}, render=${formatMs(barRss.renderMs)}, source=${barRss.source}`);
  }
  if (pluginE2E?.wasmConverter && Number.isFinite(pluginE2E.wasmConverter.firstBatchMs)) {
    const wc = pluginE2E.wasmConverter;
    lines.push(`- **Warm \`sparkflow-wasm-host\` first-batch latency**: ${formatMs(wc.firstBatchMs)} (target <= ${wc.firstBatchTargetMs ?? WARM_PLUGIN_TARGET_MS}ms, hard cap <= ${wc.firstBatchHardCapMs ?? WARM_PLUGIN_HARD_CAP_MS}ms)`);
  }
  if (studioExit) lines.push(`- **\`sparkflow-studio\` cold-path exit**: mode=\`${studioExit.mode}\`, authenticated=${studioExit.authenticated}, methods=${studioExit.methodsCalled.join(',')}, exitedCleanly=${studioExit.exitedCleanly}, processGone=${studioExit.processGone}, ipcCleaned=${studioExit.ipcCleaned}`);
  if (scriptHost) lines.push(`- **\`sparkflow-script-host\` smoke**: mode=\`${scriptHost.mode}\`, binaryVerified=${scriptHost.binaryVerified}, badTokenRejected=${scriptHost.badTokenRejected}, authenticated=${scriptHost.authenticated}, pingVerified=${scriptHost.pingVerified}, unauthorizedExecDenied=${scriptHost.unauthorizedExecDenied}, exitedCleanly=${scriptHost.exitedCleanly}, processGone=${scriptHost.processGone}`);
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
      `- \`starter.wasm-unit-converter\`: mode=\`${wc.mode}\` (${wc.queriesChecked} queries, firstBatchMs=${formatMs(wc.firstBatchMs)}, staleDrop=${wc.staleDropVerified}, invoke=${wc.invokeVerified}, workflowHash=${wc.workflowHashVerified}, tamperedWorkflowHashRejected=${wc.tamperedWorkflowHashRejected}, tamperedLockRejected=${wc.tamperedLockRejected}, childCleanup=${wc.childCleanupVerified}, ${wc.wasmBytes}B)`,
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
  const scriptHost = await runScriptHostSmokeStep({ binDir, workDir, env: isolatedEnv, platform });
  const pluginE2E = await runStarterPluginsE2EStep({ pluginsDir: plugins.pluginsDir, binDir, workDir, env: isolatedEnv, platform });
  const signing = runSigningStep({ binDir, repoRoot, workDir, env: isolatedEnv, platform });
  const homeIsolation = assertHomeUnchanged(homeBefore, env, platform);

  const result = { platform, arch: process.arch, nodeVersion: process.version, workDir, benchmark, cli, barRss, studioExit, scriptHost, plugins, pluginE2E, signing, homeIsolation };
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
