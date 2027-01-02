import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  MAX_BAR_STEADY_RSS_BYTES, WARM_PLUGIN_HARD_CAP_MS, assertBarMemoryWithinBudget, assertHomeUnchanged,
  buildWindowsWasmHostPipePath, computeCanonicalWasmWorkflowHash, connectFramedIpcWithRetry,
  copyStarterPlugins, formatMarkdownSummary, parseAndValidateAlfredV2, parseAndVerifyBenchmarkReport,
  parseArgs, parseBarRssOutput, resolveBinary, runBarRssStep, runScriptHostSmokeStep,
  runStarterPluginsE2EStep, runStudioExitStep, snapshotHomeState, validateInstalledPluginsDir,
  validateWasmMagic, validateWasmQuota, verifyGitQuickStatusPlugin, verifySmartDevToolsPlugin,
  verifyTimestampConverterPlugin, verifyUuidGeneratorPlugin, verifyWasmUnitConverterPlugin,
  verifyWorkflowDependencyLock,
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
      { name: '5k_hot_index_cold_query', percentile: { p50_ms: 0.41, p95_ms: 0.92, p99_ms: 1.12, samples: 13 }, budget_ms: 5.0, passed: true, detail: '13 queries' },
      { name: '50k_mixed_cjk_emoji_cold_query', percentile: { p50_ms: 3.1, p95_ms: 6.45, p99_ms: 7.2, samples: 13 }, budget_ms: 15.0, passed: true, detail: '13 queries' },
      { name: 'selection_move_and_ui_snapshot_rebuild', percentile: { p50_ms: 0.05, p95_ms: 0.14, p99_ms: 0.21, samples: 1000 }, budget_ms: 8.0, passed: true, detail: '1000/1000 snapshots validated' },
      { name: 'keyboard_three_state_and_permission_transition', percentile: { p50_ms: 0.02, p95_ms: 0.04, p99_ms: 0.08, samples: 2000 }, budget_ms: 20.0, passed: true, detail: '10000 transitions' },
      { name: 'steady_state_multiturn_clipboard_256', percentile: { p50_ms: 0.35, p95_ms: 0.72, p99_ms: 0.95, samples: 64 }, budget_ms: 15.0, passed: true, detail: '64 turns (256 Smart Clipboard entries)' },
      { name: 'plugin_fanout_100_summary', percentile: { p50_ms: 120.5, p95_ms: 124.2, p99_ms: 125.0, samples: 4 }, budget_ms: null, passed: true, detail: '100 plugins x 4 batches' },
    ],
    memory: { rss_bytes: 28 * 1024 * 1024, phys_footprint_bytes: null, working_set_bytes: null, source: 'ps:rss' },
    steady_state: { clipboard_entries: 256, turns: 64, queries_executed: 128, selection_moves: 192, snapshots_validated: 64 },
    fuzzy_queries_exercised: { total: 10, cjk: 6, ascii: 4 },
    plugin_fanout: { plugins: 100, batches: 4, timeout_ms: 120, accepted: 392, timed_out: 4, failed: 4, stale_dropped: 4 },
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

function mockWasmHostBody({
  acceptTamperedLock = false,
  acceptTamperedRegisterHash = false,
  acceptTamperedInvokeHash = false,
  badInvokeOutput = false,
  queryDelayMs = 0,
} = {}) {
  return `
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const socketPath = process.env.SPARKFLOW_WASM_HOST_SOCKET;
const expectedToken = Buffer.from(process.env.SPARKFLOW_WASM_HOST_SESSION_TOKEN || '', 'hex');
if (!socketPath || expectedToken.length !== 32) process.exit(2);
try { fs.unlinkSync(socketPath); } catch {}
const plugins = new Map();
const latestSeq = new Map();
const cmpUtf8 = (a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
const normalizeWfHash = (raw) => {
  if (typeof raw !== 'string' || !raw || raw !== raw.trim()) return null;
  const hex = raw.startsWith('sha256:') ? raw.slice(7) : raw;
  return /^[0-9a-f]{64}$/i.test(hex) ? 'sha256:' + hex.toLowerCase() : null;
};
const computeWfHash = (manifest, wasmBuf) => {
  const caps = (Array.isArray(manifest.capabilities) ? manifest.capabilities : []).map((c) => {
    const raw = Array.isArray(c.parameters) ? c.parameters.map(([k, v]) => [String(k), String(v)])
      : (c.parameters && typeof c.parameters === 'object') ? Object.entries(c.parameters).map(([k, v]) => [String(k), String(v)]) : [];
    const sorted = [...new Map(raw).entries()].sort(([a], [b]) => cmpUtf8(a, b));
    return { name: String(c.name), parameters: Object.fromEntries(sorted), sensitive: Boolean(c.sensitive) };
  }).sort((a, b) => cmpUtf8(a.name, b.name));
  const q = manifest.quota || {};
  const meta = {
    id: String(manifest.id), version: String(manifest.version), signer: String(manifest.signer), capabilities: caps,
    quota: {
      max_memory_bytes: q['max-memory-bytes'] ?? q.max_memory_bytes,
      max_fuel: q['max-fuel'] ?? q.max_fuel,
      max_output_bytes: q['max-output-bytes'] ?? q.max_output_bytes,
      max_duration_ms: Math.min(q['max-duration-ms'] ?? q.max_duration_ms, 120),
      max_concurrent_requests: q['max-concurrent-requests'] ?? q.max_concurrent_requests,
    },
  };
  const mBytes = Buffer.from(JSON.stringify(meta), 'utf8');
  const modDigest = crypto.createHash('sha256').update(wasmBuf).digest();
  const mLen = Buffer.alloc(8); mLen.writeBigUInt64LE(BigInt(mBytes.length));
  const wLen = Buffer.alloc(8); wLen.writeBigUInt64LE(BigInt(wasmBuf.length));
  return 'sha256:' + crypto.createHash('sha256')
    .update(Buffer.from('sparkflow:wasm-workflow:v1\\0', 'utf8'))
    .update(mLen).update(mBytes).update(wLen).update(modDigest).digest('hex');
};
const writeFrame = (sock, obj) => {
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  const hdr = Buffer.alloc(4);
  hdr.writeUInt32BE(body.length, 0);
  sock.write(Buffer.concat([hdr, body]));
};
const server = net.createServer((sock) => {
  let authed = false;
  let buf = Buffer.alloc(0);
  const processFrames = async () => {
    while (buf.length >= 4) {
      const len = buf.readUInt32BE(0);
      if (buf.length < 4 + len) return;
      const msg = JSON.parse(buf.subarray(4, 4 + len).toString('utf8'));
      buf = buf.subarray(4 + len);
      if (!authed) {
        const tok = Buffer.from(msg?.Hello?.token || []);
        if (tok.length === 32 && tok.equals(expectedToken)) {
          authed = true;
          writeFrame(sock, { Accepted: { session_id: [1, 2, 3, 4] } });
        } else {
          writeFrame(sock, { Rejected: { reason: 'bad token' } });
        }
        continue;
      }
      if (msg === 'Ping') {
        writeFrame(sock, 'Pong');
      } else if (msg?.Register) {
        const { plugin_id, wasm, manifest, expected_workflow_hash, dependency_lock_hash, policy_version } = msg.Register;
        if (!manifest || manifest.id !== plugin_id) {
          writeFrame(sock, { Error: { message: 'manifest id does not match plugin_id' } });
          continue;
        }
        const wasmBuf = Buffer.from(wasm);
        const actualWorkflowHash = computeWfHash(manifest, wasmBuf);
        if (!expected_workflow_hash) {
          writeFrame(sock, { Error: { message: 'expected_workflow_hash is required by mock' } });
          continue;
        }
        const normalizedExpected = normalizeWfHash(expected_workflow_hash);
        if (!normalizedExpected) {
          writeFrame(sock, { Error: { message: 'expected_workflow_hash must use sha256:<64-hex> or <64-hex>' } });
          continue;
        }
        if (${!acceptTamperedRegisterHash} && normalizedExpected !== actualWorkflowHash) {
          writeFrame(sock, { Error: { message: 'workflow_hash mismatch' } });
          continue;
        }
        if (dependency_lock_hash && !/^sha256:[0-9a-f]{64}$/i.test(dependency_lock_hash)) {
          writeFrame(sock, { Error: { message: 'dependency_lock_hash must use sha256:<64-hex>' } });
          continue;
        }
        const { instance } = await WebAssembly.instantiate(wasmBuf);
        plugins.set(plugin_id, {
          instance,
          manifest,
          workflow_hash: actualWorkflowHash,
          dependency_lock_hash: dependency_lock_hash || null,
          policy_version: policy_version || 'sparkflow.wasm-host.policy.v1',
        });
        writeFrame(sock, 'Registered');
      } else if (msg?.Query) {
        const { plugin_id, request } = msg.Query;
        const entry = plugins.get(plugin_id);
        if (!entry) { writeFrame(sock, { Error: { message: 'unknown plugin' } }); continue; }
        const prev = latestSeq.get(plugin_id) ?? 0;
        if (request.sequence <= prev) {
          writeFrame(sock, { Query: { sequence: request.sequence, items: [], stale: true } });
          continue;
        }
        latestSeq.set(plugin_id, request.sequence);
        if (${Number(queryDelayMs)} > 0) await new Promise((r) => setTimeout(r, ${Number(queryDelayMs)}));
        const { memory, alloc, query } = entry.instance.exports;
        const reqBytes = Buffer.from(JSON.stringify(request), 'utf8');
        const ptr = alloc(reqBytes.length);
        new Uint8Array(memory.buffer, ptr, reqBytes.length).set(reqBytes);
        const packed = query(ptr, reqBytes.length);
        const outPtr = Number((packed >> 32n) & 0xffffffffn);
        const outLen = Number(packed & 0xffffffffn);
        const items = JSON.parse(Buffer.from(memory.buffer, outPtr, outLen).toString('utf8'));
        writeFrame(sock, { Query: { sequence: request.sequence, items, stale: false } });
      } else if (msg?.Invoke) {
        const { plugin_id, request, effect, sensitive, batch, cross_boundary_write, expected_workflow_hash, dependency_lock_hash, policy_version } = msg.Invoke;
        const entry = plugins.get(plugin_id);
        if (!entry) { writeFrame(sock, { Error: { message: 'unknown plugin' } }); continue; }
        if (!expected_workflow_hash) {
          writeFrame(sock, { Error: { message: 'expected_workflow_hash is required by mock' } });
          continue;
        }
        const normalizedExpected = normalizeWfHash(expected_workflow_hash);
        if (!normalizedExpected) {
          writeFrame(sock, { Error: { message: 'expected_workflow_hash must use sha256:<64-hex> or <64-hex>' } });
          continue;
        }
        if (${!acceptTamperedInvokeHash} && normalizedExpected !== entry.workflow_hash) {
          writeFrame(sock, { Error: { message: 'workflow_hash mismatch' } });
          continue;
        }
        if (effect !== 'pure' || request?.capability !== 'pure.compute' || sensitive || batch || cross_boundary_write) {
          writeFrame(sock, { Error: { message: 'pure effect is only accepted for zero-capability pure.compute invocations' } });
          continue;
        }
        if (${!acceptTamperedLock} && entry.dependency_lock_hash && dependency_lock_hash && dependency_lock_hash !== entry.dependency_lock_hash) {
          writeFrame(sock, { Error: { message: 'dependency_lock_hash mismatch' } });
          continue;
        }
        if (policy_version && policy_version !== entry.policy_version) {
          writeFrame(sock, { Error: { message: 'policy_version mismatch' } });
          continue;
        }
        const { memory, execute } = entry.instance.exports;
        const packed = execute(0, 0);
        const outPtr = Number((packed >> 32n) & 0xffffffffn);
        const outLen = Number(packed & 0xffffffffn);
        const events = ${badInvokeOutput ? '[{ output: "unexpected" }]' : "JSON.parse(Buffer.from(memory.buffer, outPtr, outLen).toString('utf8'))"};
        writeFrame(sock, { Invoke: { events } });
      } else {
        writeFrame(sock, { Error: { message: 'unsupported request' } });
      }
    }
  };
  sock.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    processFrames().catch((err) => writeFrame(sock, { Error: { message: String(err) } }));
  });
});
const shutdown = () => {
  server.close(() => {
    try { fs.unlinkSync(socketPath); } catch {}
    process.exit(0);
  });
};
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
server.listen(socketPath, () => {
  try { fs.chmodSync(socketPath, 0o600); } catch {}
});
`;
}

function mockStudioBody({ skipClose = false, wrongToken = false } = {}) {
  return `
const net = require('node:net');
const args = process.argv.slice(2);
const opt = (f) => { const i = args.indexOf(f); return i >= 0 ? args[i + 1] : null; };
if (args.some((a) => a === '--token' || a.startsWith('--token='))) process.exit(3);
const sockPath = opt('--socket');
const tokenEnv = opt('--token-env') || 'SPARKFLOW_STUDIO_TOKEN';
const tokHex = process.env[tokenEnv] || '';
if (!sockPath || !/^[0-9a-f]{64}$/i.test(tokHex)) process.exit(2);
const tok = ${wrongToken ? 'Buffer.alloc(32, 0xff)' : "Buffer.from(tokHex, 'hex')"};
const encV = (val) => { let v = BigInt(val), out = []; do { let b = Number(v & 0x7fn); v >>= 7n; if (v > 0n) b |= 0x80; out.push(b); } while (v > 0n); return Buffer.from(out); };
const pbB = (n, buf) => { const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf, 'utf8'); return Buffer.concat([encV((n << 3) | 2), encV(b.length), b]); };
const pbV = (n, v) => Buffer.concat([encV(n << 3), encV(v)]);
const decPb = (buf) => {
  const m = new Map(); let o = 0;
  const rv = () => { let v = 0n, s = 0n; while (o < buf.length) { const b = buf[o++]; v |= BigInt(b & 0x7f) << s; if (!(b & 0x80)) return v; s += 7n; } throw new Error('eof'); };
  while (o < buf.length) {
    const t = Number(rv()), fn = t >> 3, w = t & 7;
    if (w === 0) m.set(fn, rv());
    else if (w === 2) { const l = Number(rv()); m.set(fn, buf.subarray(o, o + l)); o += l; }
    else if (w === 5) o += 4; else if (w === 1) o += 8;
  }
  return m;
};
const sendF = (sock, payload) => { const h = Buffer.alloc(4); h.writeUInt32BE(payload.length, 0); sock.write(Buffer.concat([h, payload])); };
const sock = net.connect(sockPath);
let buf = Buffer.alloc(0), sid = null;
const methods = ${skipClose ? "['workflow.list', 'audit.verify_chain']" : "['workflow.list', 'audit.verify_chain', 'studio.close']"};
let idx = 0;
const sendNext = () => {
  if (idx >= methods.length) { sock.end(); process.exit(0); }
  const m = methods[idx++];
  sendF(sock, Buffer.concat([pbB(1, 'req-' + idx), pbB(3, sid), pbB(5, m), pbB(6, '{}')]));
};
sock.once('connect', () => {
  sendF(sock, Buffer.concat([pbB(1, pbV(1, 1)), pbB(2, 'sparkflow-studio'), pbB(4, tok)]));
});
sock.on('data', (chunk) => {
  buf = Buffer.concat([buf, chunk]);
  while (buf.length >= 4) {
    const len = buf.readUInt32BE(0);
    if (buf.length < 4 + len) return;
    const f = decPb(buf.subarray(4, 4 + len));
    buf = buf.subarray(4 + len);
    if (!sid) {
      if (f.get(4) !== 1n) process.exit(4);
      sid = f.get(3);
      sendNext();
    } else {
      if (f.get(2) !== 200n) process.exit(5);
      sendNext();
    }
  }
});
sock.on('error', () => process.exit(6));
`;
}

function mockScriptHostBody({ acceptBadToken = false, badPing = false, allowUngrantedOneshot = false } = {}) {
  return `
const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const dir = process.env.SPARKFLOW_SCRIPT_HOST_DIR;
if (!dir) process.exit(2);
fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
const sockPath = path.join(dir, 'host.sock');
try { fs.unlinkSync(sockPath); } catch {}
const token = crypto.randomBytes(32).toString('hex');
let tokenConsumed = false;
const writeFrame = (sock, obj) => {
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  const hdr = Buffer.alloc(4); hdr.writeUInt32BE(body.length, 0);
  sock.write(Buffer.concat([hdr, body]));
};
const conns = new Set();
const server = net.createServer((sock) => {
  conns.add(sock); sock.on('close', () => conns.delete(sock));
  let authed = false, buf = Buffer.alloc(0);
  sock.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    while (buf.length >= 4) {
      const len = buf.readUInt32BE(0);
      if (buf.length < 4 + len) return;
      const msg = JSON.parse(buf.subarray(4, 4 + len).toString('utf8'));
      buf = buf.subarray(4 + len);
      if (!authed) {
        const candidate = msg?.Handshake?.token;
        if ((${Boolean(acceptBadToken)} || (!tokenConsumed && candidate === token))) {
          if (candidate === token) tokenConsumed = true;
          authed = true;
          writeFrame(sock, { Handshake: { accepted: true, error: null } });
        } else {
          sock.destroy(); return;
        }
      } else if (msg === 'Ping') {
        writeFrame(sock, ${badPing ? "{ Error: { request_id: null, message: 'bad ping', denied: false } }" : "'Pong'"});
      } else if (msg?.RunOneshot) {
        if (${Boolean(allowUngrantedOneshot)}) writeFrame(sock, { Result: { request_id: msg.RunOneshot.request_id, output: { stdout: [], stderr: [], status: 0, timed_out: false }, alfred: null } });
        else writeFrame(sock, { Error: { request_id: msg.RunOneshot.request_id, message: 'explicit Core-issued grant required', code: 'authorization_denied', denied: true } });
      }
    }
  });
});
const shutdown = () => { for (const s of conns) s.destroy(); server.close(() => { try { fs.unlinkSync(sockPath); } catch {} process.exit(0); }); };
process.stdin.resume();
process.stdin.on('end', shutdown);
process.on('SIGTERM', shutdown);
server.listen(sockPath, () => {
  try { fs.chmodSync(sockPath, 0o600); } catch {}
  console.log(JSON.stringify({ socket: sockPath, token }));
});
`;
}

function writeMockReleaseBinaries(binDir, { leakHomeFile = false, omitScriptHost = false, barRssStdout = null } = {}) {
  writeExecutableScript(
    binDir,
    'sparkflow-benchmark-runner',
    `console.log(${JSON.stringify(JSON.stringify(sampleBenchmarkReport()))});`,
  );
  writeExecutableScript(
    binDir,
    'sparkflow-bar',
    `
const fs = require('node:fs');
const path = require('node:path');
${leakHomeFile ? `if (process.env.HOME) fs.writeFileSync(path.join(process.env.HOME, 'leaked.txt'), 'boom');` : ''}
const args = process.argv.slice(2);
if (args[0] === '--help') console.log('Usage: sparkflow-bar [OPTIONS]\\n  --help\\n  --version\\n  --measure-rss\\n  --steady\\n  --data-dir <path>');
else if (args[0] === '--version') console.log('sparkflow-bar 0.1.0');
else if (args.includes('--measure-rss')) {
  const di = args.indexOf('--data-dir');
  if (di < 0 || !args[di + 1]) process.exit(3);
  const override = ${JSON.stringify(barRssStdout)};
  if (override) console.log(override);
  else if (process.platform === 'win32') console.log('working_set_bytes=44040192 render_ms=9.500');
  else if (process.platform === 'linux') console.log('sparkflow-bar RSS measurement requested');
  else console.log('phys_footprint=38797312 resident_size=44040192 rss_kb=43008 render_ms=11.420');
} else process.exit(2);
`,
  );
  writeExecutableScript(
    binDir,
    'sparkflow-helper',
    `
const arg = process.argv[2];
if (arg === '--help') console.log('sparkflow-helper\\nUSAGE:\\n  sparkflow-helper [OPTIONS]\\n  --help\\n  --version');
else if (arg === '--version') console.log('sparkflow-helper 0.1.0');
else process.exit(2);
`,
  );
  writeExecutableScript(binDir, 'sparkflow-wasm-host', mockWasmHostBody());
  if (!omitScriptHost) writeExecutableScript(binDir, 'sparkflow-script-host', mockScriptHostBody());
  writeExecutableScript(binDir, 'sparkflow-studio', mockStudioBody());
  writeExecutableScript(
    binDir,
    'sparkflow-package-signer',
    `
const fs = require('node:fs');
const path = require('node:path');
const args = process.argv.slice(2);
const cmd = args[0];
const opt = (flag) => { const idx = args.indexOf(flag); return idx >= 0 ? args[idx + 1] : null; };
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
    manifest, payload_bytes: [1, 2, 3], signer_key_id: opt('--signer-key-id'), signature_hex: 'c'.repeat(128),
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
    escalated: added.length > 0, added_capabilities: added, added_resources: [], elevated_effects: [],
    from_workflow_hash: oldEnv.manifest.canonical_workflow_hash, to_workflow_hash: newEnv.manifest.canonical_workflow_hash,
    from_dependency_lock_hash: oldEnv.manifest.dependency_lock_hash, to_dependency_lock_hash: newEnv.manifest.dependency_lock_hash,
  }));
} else if (cmd === 'build-index') {
  const envs = args.slice(1).filter((a, i, arr) => !a.startsWith('--') && !arr[i - 1]?.startsWith('--'));
  const packages = envs.map((p) => JSON.parse(fs.readFileSync(p, 'utf8')));
  fs.writeFileSync(opt('--output'), JSON.stringify({ packages, signer_key_id: opt('--signer-key-id'), signature_hex: 'd'.repeat(128) }));
} else {
  process.exit(2);
}
`,
  );
}

test('parseArgs parses options, defaults, and rejects invalid or home work-dir', () => {
  const parsed = parseArgs(
    ['--bin-dir', './custom-bin', '--work-dir=./tmp-work', '--summary-file', './summary.md'],
    { HOME: '/Users/tester' },
  );
  assert.equal(parsed.help, false);
  assert.equal(parsed.binDir, path.resolve('./custom-bin'));
  assert.equal(parsed.workDir, path.resolve('./tmp-work'));
  assert.equal(parsed.summaryFile, path.resolve('./summary.md'));
  assert.equal(parseArgs(['--help'], {}).help, true);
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

  assert.throws(() => parseAndVerifyBenchmarkReport(JSON.stringify(sampleBenchmarkReport({ passed: false }))), /benchmark gate failed/);
  assert.throws(() => parseAndVerifyBenchmarkReport('not-json'), /did not emit valid JSON/);
  const failedMetricReport = sampleBenchmarkReport();
  failedMetricReport.metrics[0].passed = false;
  assert.throws(() => parseAndVerifyBenchmarkReport(JSON.stringify(failedMetricReport)), /5k_hot_index_cold_query.*failed/);
  const overBudgetReport = sampleBenchmarkReport();
  overBudgetReport.metrics[0].percentile.p95_ms = 5.5;
  assert.throws(() => parseAndVerifyBenchmarkReport(JSON.stringify(overBudgetReport)), /exceeds budget \(5ms\)/);
  const winMemReport = sampleBenchmarkReport({
    memory: { rss_bytes: null, phys_footprint_bytes: null, working_set_bytes: 33 * 1024 * 1024, source: 'powershell:WorkingSet64' },
  });
  const winParsed = parseAndVerifyBenchmarkReport(JSON.stringify(winMemReport));
  assert.equal(winParsed.memory.rss_bytes, null);
  assert.equal(winParsed.memory.working_set_bytes, 33 * 1024 * 1024);
});

test('parseAndValidateAlfredV2 validates schema and rejects malformed or unknown-key payloads', () => {
  const valid = parseAndValidateAlfredV2(
    JSON.stringify({
      items: [{ title: 'ok', subtitle: 'sub', arg: 'val', valid: true, text: { copy: 'val' }, mods: { cmd: { arg: 'x', valid: true } } }],
      variables: { plugin: 'demo' },
    }),
    'demo',
  );
  assert.equal(valid.items.length, 1);
  assert.throws(() => parseAndValidateAlfredV2('{bad json', 'demo'), /invalid Alfred v2 JSON/);
  assert.throws(() => parseAndValidateAlfredV2('{"items":[]}', 'demo'), /expected at least 1 items/);
  assert.throws(() => parseAndValidateAlfredV2('{"items":[{"title":""}]}', 'demo'), /missing non-empty string title/);
  assert.throws(() => parseAndValidateAlfredV2('{"items":[{"title":"ok","bogus":1}]}', 'demo'), /unknown Alfred key 'bogus'/);
  assert.throws(() => parseAndValidateAlfredV2('{"items":[{"title":"ok"}],"extra":true}', 'demo'), /unknown top-level Alfred key 'extra'/);
});

test('validateWasmQuota and validateWasmMagic enforce strict kebab-case quotas and WASM v1 header', (t) => {
  validateWasmQuota(
    { 'max-memory-bytes': 1048576, 'max-fuel': 2000000, 'max-output-bytes': 65536, 'max-duration-ms': 120, 'max-concurrent-requests': 4 },
    'ok-manifest',
  );
  assert.throws(
    () => validateWasmQuota({ max_memory_bytes: 1048576, max_fuel: 2000000, max_output_bytes: 65536, max_duration_ms: 120, max_concurrent_requests: 4 }, 'snake'),
    /exact kebab-case keys/,
  );
  assert.throws(
    () => validateWasmQuota({ 'max-memory-bytes': 1048576, 'max-fuel': 2000000, 'max-output-bytes': 65536, 'max-duration-ms': 121, 'max-concurrent-requests': 4 }, 'slow'),
    /max-duration-ms must be an integer in 1..=120/,
  );

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-wasm-hdr-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const badVer = path.join(tmp, 'v2.wasm');
  fs.writeFileSync(badVer, Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x02, 0x00, 0x00, 0x00]));
  assert.throws(() => validateWasmMagic(badVer), /invalid WebAssembly magic header/);
});

test('formatMarkdownSummary includes benchmark, CLI, plugins, pluginE2E, signing, and home isolation', () => {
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
    barRss: {
      binary: 'sparkflow-bar', steady: true, rssBytes: 44_040_192, rssMiB: 42.0,
      physFootprintBytes: 38_797_312, physFootprintMiB: 37.0, residentSizeBytes: 44_040_192,
      workingSetBytes: null, workingSetMiB: null, budgetBytes: MAX_BAR_STEADY_RSS_BYTES, budgetMiB: 70.0,
      withinBudget: true, renderMs: 11.42, source: 'sparkflow-bar:--measure-rss --steady (darwin)',
    },
    studioExit: {
      binary: 'sparkflow-studio', mode: 'studio-uds', authenticated: true,
      methodsCalled: ['workflow.list', 'audit.verify_chain', 'studio.close'],
      exitedCleanly: true, processGone: true, ipcCleaned: true,
    },
    scriptHost: {
      binary: 'sparkflow-script-host', mode: 'script-host-uds', binaryVerified: true,
      badTokenRejected: true, authenticated: true, pingVerified: true,
      unauthorizedExecDenied: true, exitedCleanly: true, processGone: true, ipcCleaned: true,
    },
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
    pluginE2E: {
      executedCount: 5,
      gitStatus: { id: 'starter.git-status', items: 3, branch: 'main' },
      timestamp: { id: 'starter.timestamp', queriesChecked: 2, isoUtc: '2023-11-14T22:13:20Z' },
      devTools: { id: 'starter.dev-tools', queriesChecked: 4 },
      uuidGenerator: { id: 'starter.uuid-generator', invocations: 2, distinctUuids: true, lockHashVerified: true },
      wasmConverter: {
        id: 'starter.wasm-unit-converter', mode: 'wasm-host-uds', queriesChecked: 4,
        firstBatchMs: 3.45, firstBatchTargetMs: 50, firstBatchHardCapMs: 120, firstBatchWithinTarget: true,
        staleDropVerified: true, invokeVerified: true, workflowHashVerified: true,
        tamperedWorkflowHashRejected: true, tamperedLockRejected: true, childCleanupVerified: true, wasmBytes: 5161,
      },
    },
    signing: {
      keyId: 'dogfood-publisher-key-1', privateKeyMode: '0600', verifiedVersions: ['1.0.0', '1.1.0'],
      escalated: true, addedCapabilities: ['network.http'], indexPackages: 2,
    },
    homeIsolation: { checkedRoots: 1, clean: true },
  });

  assert.match(markdown, /5k hot index cold query p95.*0\.920 ms/);
  assert.match(markdown, /Direct `sparkflow-bar` steady memory.*budget <= 70\.00 MiB.*rssBytes=42\.00 MiB.*physFootprintBytes=37\.00 MiB.*workingSetBytes=n\/a/);
  assert.match(markdown, /Warm `sparkflow-wasm-host` first-batch latency.*3\.450 ms.*target <= 50ms, hard cap <= 120ms/);
  assert.match(markdown, /`sparkflow-studio` cold-path exit.*processGone=true, ipcCleaned=true/);
  assert.match(markdown, /`sparkflow-script-host` smoke.*authenticated=true, pingVerified=true, unauthorizedExecDenied=true/);
  assert.match(markdown, /Plugins executed end-to-end.*5\/5/);
  assert.match(markdown, /starter\.wasm-unit-converter.*wasm-host-uds/);
  assert.match(markdown, /firstBatchMs=3\.450 ms, staleDrop=true, invoke=true, workflowHash=true, tamperedWorkflowHashRejected=true, tamperedLockRejected=true, childCleanup=true/);
  assert.match(markdown, /HOME\/USERPROFILE isolation.*clean/);
  assert.match(markdown, /escalated=true/);
  assert.match(markdown, /2 signed packages/);
});

test('buildWindowsWasmHostPipePath generates validated unique pipe paths and connectFramedIpcWithRetry retries Named Pipe startup', async () => {
  const pipeA = buildWindowsWasmHostPipePath({ pid: 4242, now: 1700000000000, nonce: 123456 });
  assert.equal(pipeA, '\\\\.\\pipe\\sparkflow-dogfood-wasm-4242-1700000000000-123456');
  assert.match(pipeA, /^\\\\\.\\pipe\\sparkflow-[a-z0-9-]+$/);
  assert.ok(pipeA.length <= 256);

  const pipeB = buildWindowsWasmHostPipePath();
  const pipeC = buildWindowsWasmHostPipePath();
  assert.match(pipeB, /^\\\\\.\\pipe\\sparkflow-dogfood-wasm-\d+-\d+-\d+$/);
  assert.match(pipeC, /^\\\\\.\\pipe\\sparkflow-dogfood-wasm-\d+-\d+-\d+$/);
  assert.notEqual(pipeB, pipeC);

  assert.throws(
    () => buildWindowsWasmHostPipePath({ pid: '../evil', now: 1, nonce: 1 }),
    /invalid Windows Named Pipe path/,
  );

  // Named Pipe connection must retry ENOENT/EPIPE without calling fs.existsSync
  let attempts = 0;
  const fakeClient = { request: async () => 'Pong', close() {} };
  const connected = await connectFramedIpcWithRetry({
    endpointPath: pipeA,
    isNamedPipe: true,
    pollIntervalMs: 5,
    timeoutMs: 1000,
    connectFn: async (ep) => {
      assert.equal(ep, pipeA);
      attempts += 1;
      if (attempts === 1) throw Object.assign(new Error('pipe not created yet'), { code: 'ENOENT' });
      if (attempts === 2) throw Object.assign(new Error('pipe not listening yet'), { code: 'EPIPE' });
      return fakeClient;
    },
  });
  assert.equal(connected, fakeClient);
  assert.equal(attempts, 3);

  // Must fail closed immediately if child exits or returns non-retryable error
  await assert.rejects(
    () => connectFramedIpcWithRetry({
      endpointPath: pipeA,
      isNamedPipe: true,
      isChildExited: () => true,
      getExitDetail: () => 'code=1: fatal',
      pollIntervalMs: 5,
      timeoutMs: 1000,
      connectFn: async () => { throw Object.assign(new Error('no pipe'), { code: 'ENOENT' }); },
    }),
    /exited before accepting connections.*code=1: fatal/,
  );
  await assert.rejects(
    () => connectFramedIpcWithRetry({
      endpointPath: pipeA,
      isNamedPipe: true,
      pollIntervalMs: 5,
      timeoutMs: 1000,
      connectFn: async () => { throw Object.assign(new Error('access denied'), { code: 'EACCES' }); },
    }),
    /failed to connect to sparkflow-wasm-host.*access denied/,
  );
});

test('run-dogfood-e2e removes wasm-direct-abi-win32 shortcut and fails closed on non-runnable win32 host', async (t) => {
  const source = fs.readFileSync(SCRIPT_PATH, 'utf8');
  assert.equal(source.includes('wasm-direct-abi-win32'), false, 'wasm-direct-abi-win32 shortcut must not exist');
  assert.equal(source.includes('runWasmDirectAbiCheck'), false, 'direct WASM ABI bypass must not exist');
  assert.match(source, /wasm-host-named-pipe/);
  assert.match(source, /wasm-host-uds/);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-dogfood-win-fail-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const pluginsDir = path.join(tmp, 'plugins'), workDir = path.join(tmp, 'work'), binDir = path.join(tmp, 'bin');
  fs.mkdirSync(workDir, { recursive: true }); fs.mkdirSync(binDir, { recursive: true });
  copyStarterPlugins(path.join(REPO_ROOT, 'examples', 'plugins'), pluginsDir);
  fs.writeFileSync(path.join(binDir, 'sparkflow-wasm-host.exe'), 'not-a-real-binary');
  await assert.rejects(
    () => verifyWasmUnitConverterPlugin({ pluginDir: path.join(pluginsDir, 'wasm-unit-converter'), binDir, workDir, env: process.env, platform: 'win32' }),
    /sparkflow-wasm-host/,
  );
});

test('copyStarterPlugins and validateInstalledPluginsDir verify starter plugins and WASM magic', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-dogfood-plugins-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const pluginsDir = path.join(tmp, 'plugins');
  const copied = copyStarterPlugins(path.join(REPO_ROOT, 'examples', 'plugins'), pluginsDir);
  assert.deepEqual(copied, ['git-quick-status', 'smart-dev-tools', 'timestamp-converter', 'uuid-generator', 'wasm-unit-converter']);
  const validWasm = path.join(pluginsDir, 'uuid-generator', 'demo.wasm');
  fs.writeFileSync(validWasm, Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
  validateWasmMagic(validWasm);
  const validated = validateInstalledPluginsDir(pluginsDir);
  assert.equal(validated.length, 5);
  assert.equal(validated.find((p) => p.dirName === 'wasm-unit-converter')?.wasmFilesChecked, 1);
  fs.writeFileSync(validWasm, Buffer.from('not-wasm-bytes'));
  assert.throws(() => validateInstalledPluginsDir(pluginsDir), /invalid WebAssembly magic header/);
});

test('all 5 starter plugin E2E verifiers execute end-to-end against real starter plugins', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-dogfood-e2e-plugins-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const pluginsDir = path.join(tmp, 'plugins');
  const workDir = path.join(tmp, 'work');
  const binDir = path.join(tmp, 'bin');
  const fakeHome = path.join(tmp, 'fake-home');
  fs.mkdirSync(workDir, { recursive: true });
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(fakeHome, { recursive: true });
  copyStarterPlugins(path.join(REPO_ROOT, 'examples', 'plugins'), pluginsDir);

  const isolatedEnv = { ...process.env, HOME: fakeHome, USERPROFILE: fakeHome, PYTHONDONTWRITEBYTECODE: '1' };
  const before = snapshotHomeState(isolatedEnv);

  const gs = verifyGitQuickStatusPlugin({ pluginDir: path.join(pluginsDir, 'git-quick-status'), workDir, env: isolatedEnv });
  assert.equal(gs.id, 'starter.git-status');
  assert.equal(gs.items, 3);

  const ts = verifyTimestampConverterPlugin({ pluginDir: path.join(pluginsDir, 'timestamp-converter'), env: isolatedEnv });
  assert.equal(ts.isoUtc, '2023-11-14T22:13:20Z');

  const dev = verifySmartDevToolsPlugin({ pluginDir: path.join(pluginsDir, 'smart-dev-tools'), env: isolatedEnv });
  assert.equal(dev.queriesChecked, 4);

  const uuid = verifyUuidGeneratorPlugin({ pluginDir: path.join(pluginsDir, 'uuid-generator'), workDir, env: isolatedEnv });
  assert.equal(uuid.distinctUuids, true);
  assert.equal(uuid.lockHashVerified, true);

  if (process.platform !== 'win32') {
    writeExecutableScript(binDir, 'sparkflow-wasm-host', mockWasmHostBody());
    const wasm = await verifyWasmUnitConverterPlugin({
      pluginDir: path.join(pluginsDir, 'wasm-unit-converter'), binDir, workDir, env: isolatedEnv,
    });
    assert.equal(wasm.mode, 'wasm-host-uds');
    assert.equal(wasm.staleDropVerified, true);
    assert.equal(wasm.invokeVerified, true);
    assert.equal(wasm.workflowHashVerified, true);
    assert.equal(wasm.tamperedWorkflowHashRejected, true);
    assert.equal(wasm.tamperedLockRejected, true);
    assert.equal(wasm.childCleanupVerified, true);

    const stepResult = await runStarterPluginsE2EStep({ pluginsDir, binDir, workDir, env: isolatedEnv });
    assert.equal(stepResult.executedCount, 5);
    assert.equal(stepResult.wasmConverter.mode, 'wasm-host-uds');
    assert.equal(stepResult.wasmConverter.staleDropVerified, true);
    assert.equal(stepResult.wasmConverter.invokeVerified, true);
    assert.equal(stepResult.wasmConverter.workflowHashVerified, true);
    assert.equal(stepResult.wasmConverter.tamperedWorkflowHashRejected, true);
    assert.equal(stepResult.wasmConverter.tamperedLockRejected, true);
    assert.equal(stepResult.wasmConverter.childCleanupVerified, true);
  }

  assertHomeUnchanged(before, isolatedEnv);
});

test('computeCanonicalWasmWorkflowHash is deterministic, sorts capabilities/params, normalizes quota keys, and clamps duration at 120ms', () => {
  const wasmA = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x02]);
  const wasmB = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x03]);
  const kebabManifest = {
    id: 'demo.plugin',
    version: '1.2.3',
    signer: 'signer.demo',
    capabilities: [
      { name: 'z.cap', parameters: [['b', '2'], ['a', '1'], ['b', 'override']], sensitive: true },
      { name: 'B.cap', parameters: { z: 'last', a: 'first' }, sensitive: false },
    ],
    quota: {
      'max-memory-bytes': 1048576, 'max-fuel': 2000000, 'max-output-bytes': 65536,
      'max-duration-ms': 500, 'max-concurrent-requests': 4,
    },
  };
  const snakeManifestSorted = {
    id: 'demo.plugin',
    version: '1.2.3',
    signer: 'signer.demo',
    capabilities: [
      { name: 'B.cap', parameters: [['a', 'first'], ['z', 'last']], sensitive: false },
      { name: 'z.cap', parameters: { a: '1', b: 'override' }, sensitive: true },
    ],
    quota: {
      max_memory_bytes: 1048576, max_fuel: 2000000, max_output_bytes: 65536,
      max_duration_ms: 120, max_concurrent_requests: 4,
    },
  };
  const hashA = computeCanonicalWasmWorkflowHash(kebabManifest, wasmA);
  const hashB = computeCanonicalWasmWorkflowHash(snakeManifestSorted, wasmA);
  assert.match(hashA, /^sha256:[0-9a-f]{64}$/);
  assert.equal(hashA, hashB, 'kebab/snake quota, tuple/object params, capability order, and duration clamp >120ms must canonicalize identically');

  // Duration below 120ms must NOT clamp to 120ms
  const fasterManifest = { ...snakeManifestSorted, quota: { ...snakeManifestSorted.quota, max_duration_ms: 80 } };
  assert.notEqual(computeCanonicalWasmWorkflowHash(fasterManifest, wasmA), hashA);

  // Mutating WASM bytes or manifest fields must change the digest
  assert.notEqual(computeCanonicalWasmWorkflowHash(kebabManifest, wasmB), hashA);
  assert.notEqual(computeCanonicalWasmWorkflowHash({ ...kebabManifest, id: 'demo.plugin.other' }, wasmA), hashA);
  assert.notEqual(computeCanonicalWasmWorkflowHash({ ...kebabManifest, signer: 'signer.other' }, wasmA), hashA);

  // Verify exact Rust canonical_workflow_hash wire encoding (including UTF-8 BTreeMap ordering for numeric parameter keys)
  const numericParamManifest = {
    id: 'demo.num', version: '1.0.0', signer: 'signer.num',
    capabilities: [{ name: 'cap.a', parameters: [['2', 'two'], ['10', 'ten']], sensitive: false }],
    quota: { 'max-memory-bytes': 1024, 'max-fuel': 2048, 'max-output-bytes': 512, 'max-duration-ms': 250, 'max-concurrent-requests': 2 },
  };
  const expectedJson = Buffer.from(
    '{"id":"demo.num","version":"1.0.0","signer":"signer.num","capabilities":[{"name":"cap.a","parameters":{"10":"ten","2":"two"},"sensitive":false}],"quota":{"max_memory_bytes":1024,"max_fuel":2048,"max_output_bytes":512,"max_duration_ms":120,"max_concurrent_requests":2}}',
    'utf8',
  );
  const mLen = Buffer.alloc(8); mLen.writeBigUInt64LE(BigInt(expectedJson.length));
  const wLen = Buffer.alloc(8); wLen.writeBigUInt64LE(BigInt(wasmA.length));
  const expectedDigest = `sha256:${crypto.createHash('sha256')
    .update(Buffer.from('sparkflow:wasm-workflow:v1\0', 'utf8'))
    .update(mLen).update(expectedJson).update(wLen)
    .update(crypto.createHash('sha256').update(wasmA).digest())
    .digest('hex')}`;
  assert.equal(computeCanonicalWasmWorkflowHash(numericParamManifest, wasmA), expectedDigest);
});

test('verifyWasmUnitConverterPlugin fails closed on tampered workflow_hash, tampered lock, or bad Invoke output', async (t) => {
  if (process.platform === 'win32') return;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-dogfood-wasm-neg-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const pluginsDir = path.join(tmp, 'plugins'), workDir = path.join(tmp, 'work'), binDir = path.join(tmp, 'bin');
  fs.mkdirSync(workDir, { recursive: true }); fs.mkdirSync(binDir, { recursive: true });
  copyStarterPlugins(path.join(REPO_ROOT, 'examples', 'plugins'), pluginsDir);
  const pluginDir = path.join(pluginsDir, 'wasm-unit-converter');

  for (const [opts, pattern] of [
    [{ acceptTamperedRegisterHash: true }, /failed to reject tampered Register expected_workflow_hash/],
    [{ acceptTamperedInvokeHash: true }, /failed to reject tampered Invoke expected_workflow_hash/],
    [{ acceptTamperedLock: true }, /failed to reject tampered dependency_lock_hash/],
    [{ badInvokeOutput: true }, /wasm-host Invoke failed/],
    [{ queryDelayMs: 160 }, /first-batch latency.*exceeded hard cap \(120ms\)/],
  ]) {
    writeExecutableScript(binDir, 'sparkflow-wasm-host', mockWasmHostBody(opts));
    await assert.rejects(() => verifyWasmUnitConverterPlugin({ pluginDir, binDir, workDir, env: process.env }), pattern);
  }
});

test('verifyWorkflowDependencyLock normalizes CRLF dependency.lock and rejects tampering', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-dogfood-lock-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const pluginsDir = path.join(tmp, 'plugins');
  copyStarterPlugins(path.join(REPO_ROOT, 'examples', 'plugins'), pluginsDir);

  const uuidDir = path.join(pluginsDir, 'uuid-generator');
  const lockPath = path.join(uuidDir, 'dependency.lock');
  const lfContent = fs.readFileSync(lockPath, 'utf8').replace(/\r\n/g, '\n');
  fs.writeFileSync(lockPath, lfContent.replace(/\n/g, '\r\n'), 'utf8');
  const sha = verifyWorkflowDependencyLock(uuidDir, 'uuid', 'uuid-generator');
  assert.match(sha, /^[0-9a-f]{64}$/);

  fs.writeFileSync(lockPath, `${lfContent}\n# tampered\n`, 'utf8');
  assert.throws(
    () => verifyWorkflowDependencyLock(uuidDir, 'uuid', 'uuid-generator'),
    /workflow\.toml hash or keyword trigger mismatch/,
  );
});

test('plugin E2E verifiers fail closed on malformed plugin JSON or failing script exit', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-dogfood-neg-plugin-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const badJsonDir = path.join(tmp, 'bad-json');
  fs.mkdirSync(badJsonDir, { recursive: true });
  fs.writeFileSync(path.join(badJsonDir, 'plugin.json'), JSON.stringify({
    id: 'starter.timestamp', name: 'Bad', keyword: 'ts', script: 'run.py', interpreter: 'python3', timeout_ms: 120,
  }));
  fs.writeFileSync(path.join(badJsonDir, 'run.py'), 'print("{not-valid-json")\n');
  assert.throws(
    () => verifyTimestampConverterPlugin({ pluginDir: badJsonDir, env: process.env }),
    /invalid Alfred v2 JSON/,
  );

  const crashDir = path.join(tmp, 'crash-uuid');
  fs.mkdirSync(crashDir, { recursive: true });
  fs.writeFileSync(path.join(crashDir, 'run.py'), 'import sys; sys.stderr.write("boom\\n"); sys.exit(3)\n');
  assert.throws(
    () => verifyUuidGeneratorPlugin({ pluginDir: crashDir, workDir: tmp, env: process.env }),
    /exit code 3/,
  );
});

test('snapshotHomeState and assertHomeUnchanged detect HOME and .sparkflow mutations', (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-home-snap-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const fakeHome = path.join(tmp, 'home');
  fs.mkdirSync(fakeHome, { recursive: true });
  const env = { HOME: fakeHome, USERPROFILE: fakeHome };

  const snap1 = snapshotHomeState(env);
  assert.equal(assertHomeUnchanged(snap1, env).clean, true);

  fs.writeFileSync(path.join(fakeHome, 'leaked.txt'), 'nope');
  assert.throws(() => assertHomeUnchanged(snap1, env), /HOME\/USERPROFILE mutation detected/);

  const snap2 = snapshotHomeState(env);
  fs.mkdirSync(path.join(fakeHome, '.sparkflow'), { recursive: true });
  fs.writeFileSync(path.join(fakeHome, '.sparkflow', 'state.db'), 'dirty');
  assert.throws(() => assertHomeUnchanged(snap2, env), /HOME\/USERPROFILE mutation detected/);
});

test('resolveBinary resolves Windows .exe and fails closed when binary is missing', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-dogfood-bin-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  assert.throws(() => resolveBinary(dir, 'sparkflow-benchmark-runner'), /missing required binary 'sparkflow-benchmark-runner'/);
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

  const res = spawnSync(process.execPath, [SCRIPT_PATH, '--bin-dir', binDir, '--work-dir', workDir], { encoding: 'utf8' });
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
  writeExecutableScript(binDir, 'sparkflow-benchmark-runner', `console.log(${JSON.stringify(JSON.stringify(sampleBenchmarkReport({ passed: false })))});`);

  const res = spawnSync(process.execPath, [SCRIPT_PATH, '--bin-dir', binDir, '--work-dir', workDir], { encoding: 'utf8' });
  assert.equal(res.status, 1);
  assert.match(res.stderr, /benchmark gate failed/);
});

test('CLI executes full isolated dogfood pipeline with all 5 starter plugins without touching HOME', (t) => {
  if (process.platform === 'win32') return;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-dogfood-full-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const binDir = path.join(tmp, 'bin');
  const workDir = path.join(tmp, 'work');
  const fakeHome = path.join(tmp, 'fake-home');
  const summaryFile = path.join(tmp, 'github-step-summary.md');
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(fakeHome, { recursive: true });

  writeMockReleaseBinaries(binDir);

  const res = spawnSync(
    process.execPath,
    [SCRIPT_PATH, '--bin-dir', binDir, '--work-dir', workDir, '--repo-root', REPO_ROOT],
    { encoding: 'utf8', env: { ...process.env, HOME: fakeHome, USERPROFILE: fakeHome, GITHUB_STEP_SUMMARY: summaryFile } },
  );
  assert.equal(res.status, 0, `expected status 0, stderr=${res.stderr}\nstdout=${res.stdout}`);
  assert.match(res.stdout, /Sparkflow Release Dogfood E2E Summary/);
  assert.match(res.stdout, /Plugins executed end-to-end.*5\/5/);
  assert.match(res.stdout, /starter\.wasm-unit-converter.*wasm-host-uds/);
  assert.match(res.stdout, /staleDrop=true, invoke=true, workflowHash=true, tamperedWorkflowHashRejected=true, tamperedLockRejected=true, childCleanup=true/);
  assert.match(res.stdout, /HOME\/USERPROFILE isolation.*clean/);
  assert.match(res.stdout, /escalated=true/);
  assert.equal(fs.readdirSync(fakeHome).length, 0, 'HOME directory must remain untouched');
  assert.equal(fs.existsSync(path.join(workDir, 'plugins', 'uuid-generator', 'manifest.json')), true);
  assert.equal(fs.existsSync(path.join(workDir, 'dogfood-summary.md')), true);
  assert.equal(fs.existsSync(path.join(workDir, 'dogfood-summary.json')), true);
  const jsonReport = JSON.parse(fs.readFileSync(path.join(workDir, 'dogfood-summary.json'), 'utf8'));
  assert.equal(jsonReport.barRss.binary, 'sparkflow-bar');
  assert.equal(jsonReport.barRss.steady, true);
  assert.equal(jsonReport.barRss.budgetBytes, MAX_BAR_STEADY_RSS_BYTES);
  assert.equal(jsonReport.barRss.withinBudget, true);
  assert.ok(jsonReport.barRss.rssBytes > 0 && jsonReport.barRss.rssBytes <= MAX_BAR_STEADY_RSS_BYTES);
  assert.equal(jsonReport.studioExit.binary, 'sparkflow-studio');
  assert.equal(jsonReport.studioExit.authenticated, true);
  assert.equal(jsonReport.studioExit.processGone, true);
  assert.equal(jsonReport.studioExit.ipcCleaned, true);
  assert.equal(jsonReport.scriptHost.binary, 'sparkflow-script-host');
  assert.equal(jsonReport.scriptHost.authenticated, true);
  assert.equal(jsonReport.scriptHost.pingVerified, true);
  assert.equal(jsonReport.scriptHost.unauthorizedExecDenied, true);
  assert.equal(jsonReport.scriptHost.processGone, true);
  assert.equal(jsonReport.pluginE2E.wasmConverter.mode, 'wasm-host-uds');
  assert.ok(Number.isFinite(jsonReport.pluginE2E.wasmConverter.firstBatchMs) && jsonReport.pluginE2E.wasmConverter.firstBatchMs <= WARM_PLUGIN_HARD_CAP_MS);
  assert.equal(jsonReport.pluginE2E.wasmConverter.staleDropVerified, true);
  assert.equal(jsonReport.pluginE2E.wasmConverter.invokeVerified, true);
  assert.equal(jsonReport.pluginE2E.wasmConverter.workflowHashVerified, true);
  assert.equal(jsonReport.pluginE2E.wasmConverter.tamperedWorkflowHashRejected, true);
  assert.equal(jsonReport.pluginE2E.wasmConverter.tamperedLockRejected, true);
  assert.equal(jsonReport.pluginE2E.uuidGenerator.lockHashVerified, true);
  const ghSummary = fs.readFileSync(summaryFile, 'utf8');
  assert.match(ghSummary, /5k hot index cold query p95/);
  assert.match(ghSummary, /invoke=true, workflowHash=true, tamperedWorkflowHashRejected=true, tamperedLockRejected=true/);
  assert.match(ghSummary, /Static index built.*2 signed packages/);
});

test('CLI fails closed with exit code 1 when any step mutates HOME', (t) => {
  if (process.platform === 'win32') return;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-dogfood-home-leak-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const binDir = path.join(tmp, 'bin');
  const workDir = path.join(tmp, 'work');
  const fakeHome = path.join(tmp, 'fake-home');
  fs.mkdirSync(binDir, { recursive: true });
  fs.mkdirSync(fakeHome, { recursive: true });

  writeMockReleaseBinaries(binDir, { leakHomeFile: true });

  const res = spawnSync(
    process.execPath,
    [SCRIPT_PATH, '--bin-dir', binDir, '--work-dir', workDir, '--repo-root', REPO_ROOT],
    { encoding: 'utf8', env: { ...process.env, HOME: fakeHome, USERPROFILE: fakeHome } },
  );
  assert.equal(res.status, 1);
  assert.match(res.stderr, /HOME\/USERPROFILE mutation detected/);
});

test('parseBarRssOutput, assertBarMemoryWithinBudget, and runBarRssStep enforce distinct fields and 70 MiB ceiling', (t) => {
  const mac = parseBarRssOutput('phys_footprint=38797312 resident_size=44040192 rss_kb=43008 render_ms=11.420', 'darwin');
  assert.equal(mac.physFootprintBytes, 38_797_312);
  assert.equal(mac.rssBytes, 43_008 * 1024); // NEVER conflated with phys_footprint
  assert.equal(mac.workingSetBytes, null);
  assert.equal(mac.renderMs, 11.42);
  assert.equal(mac.needsHostWrapper, false);
  assertBarMemoryWithinBudget(mac, MAX_BAR_STEADY_RSS_BYTES, 'darwin');

  const macFootprintOnly = parseBarRssOutput('phys_footprint=38797312 resident_size=unavailable rss_kb=unavailable render_ms=9.0', 'darwin');
  assert.equal(macFootprintOnly.physFootprintBytes, 38_797_312);
  assert.equal(macFootprintOnly.rssBytes, null); // phys_footprint must NOT populate rssBytes

  const win = parseBarRssOutput('working_set_bytes=52428800 render_ms=8.125', 'win32');
  assert.equal(win.workingSetBytes, 52_428_800);
  assert.equal(win.workingSetMiB, 50);
  assert.equal(win.rssBytes, null); // working_set_bytes must NOT populate rssBytes
  assert.equal(win.physFootprintBytes, null);
  assertBarMemoryWithinBudget(win, MAX_BAR_STEADY_RSS_BYTES, 'win32');

  const lin = parseBarRssOutput('sparkflow-bar RSS measurement requested', 'linux');
  assert.equal(lin.needsHostWrapper, true);
  assert.throws(() => parseBarRssOutput('phys_footprint=unavailable resident_size=unavailable rss_kb=unavailable', 'darwin'), /unparseable RSS output/);
  assert.throws(() => parseBarRssOutput('working_set_bytes=0 render_ms=1.0', 'win32'), /unparseable RSS output/);
  assert.throws(() => parseBarRssOutput('phys_footprint=0 resident_size=44040192 rss_kb=43008', 'darwin'), /unparseable RSS output/);

  // Hard 70 MiB ceiling fails closed for each platform's authoritative metric, while macOS
  // keeps reporting `rssBytes` (which includes dyld_shared_cache AppKit) distinctly without false failure.
  const over70MiB = MAX_BAR_STEADY_RSS_BYTES + 1024;
  assertBarMemoryWithinBudget({ rssBytes: 76 * 1024 * 1024, physFootprintBytes: 42 * 1024 * 1024, workingSetBytes: null }, MAX_BAR_STEADY_RSS_BYTES, 'darwin');
  assert.throws(() => assertBarMemoryWithinBudget({ rssBytes: over70MiB, physFootprintBytes: null, workingSetBytes: null }, MAX_BAR_STEADY_RSS_BYTES, 'linux'), /rssBytes.*exceeds 70\.00 MiB budget/);
  assert.throws(() => assertBarMemoryWithinBudget({ rssBytes: 40 * 1024 * 1024, physFootprintBytes: over70MiB, workingSetBytes: null }, MAX_BAR_STEADY_RSS_BYTES, 'darwin'), /physFootprintBytes.*exceeds 70\.00 MiB budget/);
  assert.throws(() => assertBarMemoryWithinBudget({ rssBytes: null, physFootprintBytes: null, workingSetBytes: over70MiB }, MAX_BAR_STEADY_RSS_BYTES, 'win32'), /workingSetBytes.*exceeds 70\.00 MiB budget/);

  if (process.platform !== 'win32') {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-bar-rss-step-'));
    t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
    const binDir = path.join(tmp, 'bin'), workDir = path.join(tmp, 'work');
    fs.mkdirSync(binDir, { recursive: true }); fs.mkdirSync(workDir, { recursive: true });
    writeMockReleaseBinaries(binDir);
    const out = runBarRssStep({ binDir, workDir, pluginsDir: null, env: process.env });
    assert.equal(out.binary, 'sparkflow-bar');
    assert.equal(out.steady, true);
    assert.equal(out.withinBudget, true);
    assert.ok(out.rssBytes > 0 && out.rssBytes <= MAX_BAR_STEADY_RSS_BYTES);
    if (process.platform === 'darwin') {
      assert.equal(out.physFootprintBytes, 38_797_312);
      assert.equal(out.rssBytes, 44_040_192);
      assert.equal(out.workingSetBytes, null);
    }

    // runBarRssStep must fail closed when sparkflow-bar reports > 70 MiB steady memory
    writeMockReleaseBinaries(binDir, {
      barRssStdout: `phys_footprint=${over70MiB} resident_size=${over70MiB} rss_kb=75000 render_ms=9.5`,
    });
    assert.throws(
      () => runBarRssStep({ binDir, workDir, pluginsDir: null, env: process.env }),
      /exceeds 70\.00 MiB budget/,
    );
  }
});

test('runScriptHostSmokeStep verifies real UDS handshake/Ping/fail-closed deny and rejects missing binary', async (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-script-host-smoke-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const binDir = path.join(tmp, 'bin'), workDir = path.join(tmp, 'work');
  fs.mkdirSync(binDir, { recursive: true }); fs.mkdirSync(workDir, { recursive: true });

  // Missing sparkflow-script-host binary MUST fail closed
  await assert.rejects(
    () => runScriptHostSmokeStep({ binDir, workDir, env: process.env }),
    /missing required binary 'sparkflow-script-host'/,
  );

  if (process.platform !== 'win32') {
    const fakeHome = path.join(tmp, 'fake-home');
    fs.mkdirSync(fakeHome, { recursive: true });
    const isoEnv = { ...process.env, HOME: fakeHome, USERPROFILE: fakeHome };
    const before = snapshotHomeState(isoEnv);

    writeExecutableScript(binDir, 'sparkflow-script-host', mockScriptHostBody());
    const ok = await runScriptHostSmokeStep({ binDir, workDir, env: isoEnv });
    assert.equal(ok.binary, 'sparkflow-script-host');
    assert.equal(ok.mode, 'script-host-uds');
    assert.equal(ok.badTokenRejected, true);
    assert.equal(ok.authenticated, true);
    assert.equal(ok.pingVerified, true);
    assert.equal(ok.unauthorizedExecDenied, true);
    assert.equal(ok.exitedCleanly, true);
    assert.equal(ok.processGone, true);
    assertHomeUnchanged(before, isoEnv);

    // Fails closed if host accepts bad token, fails Ping, or allows ungranted RunOneshot
    writeExecutableScript(binDir, 'sparkflow-script-host', mockScriptHostBody({ acceptBadToken: true }));
    await assert.rejects(() => runScriptHostSmokeStep({ binDir, workDir, env: isoEnv }), /accepted invalid handshake token/);
    writeExecutableScript(binDir, 'sparkflow-script-host', mockScriptHostBody({ badPing: true }));
    await assert.rejects(() => runScriptHostSmokeStep({ binDir, workDir, env: isoEnv }), /sparkflow-script-host Ping failed/);
    writeExecutableScript(binDir, 'sparkflow-script-host', mockScriptHostBody({ allowUngrantedOneshot: true }));
    await assert.rejects(() => runScriptHostSmokeStep({ binDir, workDir, env: isoEnv }), /failed to deny ungranted RunOneshot/);

    // Full CLI fails closed when sparkflow-script-host is omitted from --bin-dir
    const missingDir = path.join(tmp, 'bin-no-sh');
    fs.mkdirSync(missingDir, { recursive: true });
    writeMockReleaseBinaries(missingDir, { omitScriptHost: true });
    const cliRes = spawnSync(
      process.execPath,
      [SCRIPT_PATH, '--bin-dir', missingDir, '--work-dir', path.join(tmp, 'w-no-sh'), '--repo-root', REPO_ROOT],
      { encoding: 'utf8', env: isoEnv },
    );
    assert.equal(cliRes.status, 1);
    assert.match(cliRes.stderr, /missing required binary 'sparkflow-script-host'/);
  }
});

test('runStudioExitStep verifies authenticated Protobuf lifecycle, process exit, IPC cleanup, and fails closed', async (t) => {
  if (process.platform === 'win32') return;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sparkflow-studio-exit-'));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const binDir = path.join(tmp, 'bin'), workDir = path.join(tmp, 'work');
  fs.mkdirSync(binDir, { recursive: true }); fs.mkdirSync(workDir, { recursive: true });

  writeExecutableScript(binDir, 'sparkflow-studio', mockStudioBody());
  const ok = await runStudioExitStep({ binDir, workDir, env: process.env });
  assert.equal(ok.authenticated, true);
  assert.deepEqual(ok.methodsCalled, ['workflow.list', 'audit.verify_chain', 'studio.close']);
  assert.equal(ok.exitedCleanly, true);
  assert.equal(ok.processGone, true);
  assert.equal(ok.ipcCleaned, true);

  // Fails closed if Studio skips `studio.close`
  writeExecutableScript(binDir, 'sparkflow-studio', mockStudioBody({ skipClose: true }));
  await assert.rejects(() => runStudioExitStep({ binDir, workDir, env: process.env }), /did not execute 'studio\.close'/);

  // Fails closed if Studio sends wrong session token
  writeExecutableScript(binDir, 'sparkflow-studio', mockStudioBody({ wrongToken: true }));
  await assert.rejects(() => runStudioExitStep({ binDir, workDir, env: process.env }), /sparkflow-studio exited with code=4/);
});
