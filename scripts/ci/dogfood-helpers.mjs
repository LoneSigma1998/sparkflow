import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

export const WASM_HEADER_V1 = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]); // \0asm\x01\0\0\0
export const REQUIRED_WASM_QUOTA_KEYS = [
  'max-concurrent-requests', 'max-duration-ms', 'max-fuel', 'max-memory-bytes', 'max-output-bytes',
];
export const ALFRED_TOP_KEYS = new Set(['items', 'rerun', 'variables', 'skipknowledge', 'cache']);
export const ALFRED_ITEM_KEYS = new Set([
  'uid', 'title', 'subtitle', 'arg', 'autocomplete', 'valid',
  'match', 'type', 'icon', 'mods', 'text', 'quicklookurl', 'variables',
]);
export const ALFRED_TEXT_KEYS = new Set(['copy', 'largetype']);
export const ALFRED_MOD_KEYS = new Set(['cmd', 'alt', 'ctrl', 'shift', 'fn']);
export const ALFRED_MOD_FIELDS = new Set(['subtitle', 'arg', 'valid', 'variables']);
export const SPARKFLOW_HOME_REL_PATHS = [
  '.sparkflow', path.join('.local', 'share', 'sparkflow'), path.join('.config', 'sparkflow'),
  path.join('Library', 'Application Support', 'Sparkflow'), path.join('Library', 'Application Support', 'sparkflow'),
  path.join('Library', 'Caches', 'Sparkflow'), path.join('AppData', 'Roaming', 'Sparkflow'), path.join('AppData', 'Local', 'Sparkflow'),
];
export const DEPENDENCY_LOCK_FILES = ['dependency.lock', 'dependency-lock.json', 'Cargo.lock', 'package-lock.json'];
export const REQUIRED_MANIFEST_KEYS = [
  'id', 'name', 'version', 'publisher_id', 'canonical_workflow_hash',
  'dependency_lock_hash', 'artifact_sha256', 'capabilities', 'entitlement_product', 'min_core_version',
];
export const REQUIRED_SCRIPT_PLUGIN_KEYS = ['id', 'name', 'keyword', 'script', 'interpreter', 'timeout_ms'];
export const WINDOWS_WASM_PIPE_RE = /^\\\\\.\\pipe\\sparkflow-[a-z0-9-]+$/;
export const RETRYABLE_IPC_CONNECT_CODES = new Set(['ENOENT', 'EPIPE', 'ECONNREFUSED', 'EBUSY', 'EAGAIN', 'ETIMEDOUT']);

export const isPlainObject = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
export const assertCond = (cond, msg) => { if (!cond) throw new Error(msg); };
export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
export function waitUpTo(promise, ms, timeoutMessage = null) {
  let timer;
  const timeoutPromise = new Promise((resolve, reject) => {
    timer = setTimeout(() => {
      if (timeoutMessage) reject(new Error(timeoutMessage));
      else resolve(undefined);
    }, ms);
  });
  return Promise.race([promise, timeoutPromise]).finally(() => clearTimeout(timer));
}
export const formatMs = (value) => (Number.isFinite(value) ? `${value.toFixed(3)} ms` : 'n/a');
export const toMiB = (bytes) => (bytes !== null && Number.isFinite(bytes) ? Number((bytes / (1024 * 1024)).toFixed(2)) : null);
export const formatBytesMiB = (bytes) => (
  bytes !== null && Number.isFinite(bytes) ? `${(bytes / (1024 * 1024)).toFixed(2)} MiB (${bytes} bytes)` : 'n/a'
);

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

export function runCommand(command, args, { cwd, env, label, timeoutMs = 120_000 } = {}) {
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

export function createPrivateSocketEndpoint(workDir, shortDir, sockFile, platform = process.platform) {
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

export function encodeVarint(val) {
  let v = BigInt(val), out = [];
  do { let b = Number(v & 0x7fn); v >>= 7n; if (v > 0n) b |= 0x80; out.push(b); } while (v > 0n);
  return Buffer.from(out);
}
export const pbBytes = (n, buf) => { const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf, 'utf8'); return Buffer.concat([encodeVarint((n << 3) | 2), encodeVarint(b.length), b]); };
export const pbVarint = (n, v) => Buffer.concat([encodeVarint(n << 3), encodeVarint(v)]);

export function decodeProtoFields(buf) {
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

export function copyDirNoSymlinks(srcDir, dstDir) {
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

export function buildWindowsWasmHostPipePath({ pid = process.pid, now = Date.now(), nonce = crypto.randomInt(0, 1_000_000) } = {}) {
  const pipePath = `\\\\.\\pipe\\sparkflow-dogfood-wasm-${pid}-${now}-${nonce}`;
  assertCond(pipePath.length <= 256 && WINDOWS_WASM_PIPE_RE.test(pipePath), `invalid Windows Named Pipe path: ${pipePath}`);
  return pipePath;
}

export function isProcessAlive(pid, platform = process.platform) {
  for (const target of platform === 'win32' ? [pid] : [-pid, pid]) {
    try { process.kill(target, 0); return true; }
    catch (error) { if (error && error.code === 'EPERM') return true; }
  }
  return false;
}

export function createFramedIpcClient(endpointPath, timeoutMs = 5000, label = 'ipc-host') {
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
      catch (error) { p.reject(new Error(`${label} emitted invalid JSON frame: ${error.message}`)); }
    };
    const connectTimer = setTimeout(() => {
      rejectConnect(Object.assign(new Error(`timed out connecting to ${label} endpoint: ${endpointPath}`), { code: 'ETIMEDOUT' }));
    }, timeoutMs);
    socket.once('connect', () => {
      if (settled) return;
      settled = true; clearTimeout(connectTimer);
      resolve({
        request(value, reqTimeoutMs = 5000) {
          if (closedError) return Promise.reject(closedError);
          if (pending) return Promise.reject(new Error(`concurrent ${label} request not supported`));
          const body = Buffer.from(JSON.stringify(value), 'utf8');
          const header = Buffer.alloc(4);
          header.writeUInt32BE(body.length, 0);
          return new Promise((res, rej) => {
            const timer = setTimeout(() => { pending = null; rej(new Error(`${label} request timed out after ${reqTimeoutMs}ms`)); }, reqTimeoutMs);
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
    socket.on('close', () => { const err = new Error(`${label} socket closed unexpectedly`); failPending(err); rejectConnect(err); });
  });
}

export async function connectFramedIpcWithRetry({
  endpointPath, isNamedPipe = false, isChildExited = () => false, getExitDetail = () => '',
  timeoutMs = 5000, pollIntervalMs = 30, connectFn = createFramedIpcClient, hostName = 'sparkflow-wasm-host',
}) {
  const deadline = Date.now() + timeoutMs;
  if (!isNamedPipe) {
    while (!fs.existsSync(endpointPath)) {
      if (isChildExited()) throw new Error(`${hostName} exited before binding socket (${getExitDetail()})`);
      if (Date.now() > deadline) throw new Error(`${hostName} did not bind socket within ${timeoutMs}ms (${getExitDetail()})`);
      await sleep(20);
    }
  }
  let lastErr = null;
  while (true) {
    if (isChildExited()) throw new Error(`${hostName} exited before accepting connections (${getExitDetail()})`);
    try { return await connectFn(endpointPath, Math.min(2000, Math.max(250, deadline - Date.now())), hostName); }
    catch (error) {
      lastErr = error;
      if (isChildExited() || (error?.code && !RETRYABLE_IPC_CONNECT_CODES.has(error.code)) || Date.now() >= deadline) break;
      await sleep(pollIntervalMs);
    }
  }
  throw new Error(`failed to connect to ${hostName} (${endpointPath}): ${lastErr?.message ?? 'unknown error'} (${getExitDetail()})`);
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
