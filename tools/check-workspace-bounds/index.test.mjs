import test from 'node:test';
import assert from 'node:assert/strict';
import { validateMetadata } from './index.mjs';

const pkg = (name, manifest, dependencies = []) => ({ name, manifest_path: `/fixture/${manifest}/Cargo.toml`, dependencies: dependencies.map((dep) => ({ name: dep })) });
const metadata = (...packages) => ({ packages });
const root = '/fixture';

test('accepts a layered workspace', () => {
  const value = metadata(
    pkg('sparkflow-core', 'crates/core-kernel', ['serde']),
    pkg('ui-protocol', 'crates/ui-protocol', ['serde']),
    pkg('platform-macos', 'crates/platform-macos', ['sparkflow-core']),
    pkg('sparkflow-bar', 'apps/sparkflow-bar', ['sparkflow-core']),
    pkg('serde', 'vendor/serde'),
  );
  assert.deepEqual(validateMetadata(value, { root }), []);
});

test('blocks core to app and concrete plugin edges', () => {
  const value = metadata(pkg('sparkflow-core', 'crates/core-kernel', ['sparkflow-bar', 'calendar-plugin']), pkg('sparkflow-bar', 'apps/sparkflow-bar'), pkg('calendar-plugin', 'plugins/calendar'));
  const rules = validateMetadata(value, { root }).map((item) => item.rule);
  assert.deepEqual(rules.sort(), ['core-no-app-dependency', 'core-no-external-plugin', 'core-no-ui-shell']);
});

test('blocks impure ui protocol dependencies', () => {
  const value = metadata(pkg('ui-protocol', 'crates/ui-protocol', ['rusqlite', 'tokio']));
  assert.equal(validateMetadata(value, { root }).length, 2);
});

test('blocks platform to studio and bar heavy dependencies', () => {
  const value = metadata(pkg('platform-windows', 'crates/platform-windows', ['sparkflow-studio']), pkg('sparkflow-studio', 'apps/sparkflow-studio'), pkg('sparkflow-bar', 'apps/sparkflow-bar', ['reqwest']));
  const rules = validateMetadata(value, { root }).map((item) => item.rule);
  assert.deepEqual(rules.sort(), ['bar-hot-path-pure', 'platform-no-studio']);
});

test('blocks core UI/platform edges and keeps plugin SDK as the only plugin dependency', () => {
  const value = metadata(
    pkg('sparkflow-core-ir', 'crates/core-ir', ['gpui', 'platform-macos', 'sparkflow-plugin-sdk', 'calendar-plugin']),
    pkg('platform-macos', 'crates/platform-macos'),
    pkg('sparkflow-plugin-sdk', 'crates/plugin-sdk'),
    pkg('calendar-plugin', 'plugins/calendar', ['sparkflow-plugin-sdk']),
    pkg('unsafe-plugin', 'plugins/unsafe', ['serde']),
  );
  const rules = validateMetadata(value, { root }).map((item) => item.rule);
  assert.deepEqual(rules.sort(), ['core-no-platform-dependency', 'core-no-ui-platform-dependency', 'core-no-external-plugin', 'plugin-sdk-only'].sort());
});

test('blocks expanded hot-path and ui-protocol dependency sets', () => {
  const value = metadata(
    pkg('sparkflow-ui-protocol', 'crates/ui-protocol', ['objc2-foundation', 'windows-sys', 'wasmtime-runtime', 'sparkflow-wasm-runtime']),
    pkg('sparkflow-bar', 'apps/sparkflow-bar', ['libsqlite3-sys', 'ureq', 'sparkflow-wasm-runtime', 'sparkflow-script-runtime', 'sparkflow-mcp-runtime', 'sparkflow-studio']),
    pkg('sparkflow-studio', 'apps/sparkflow-studio'),
  );
  const rules = validateMetadata(value, { root }).map((item) => item.rule);
  assert.equal(rules.filter((rule) => rule === 'ui-protocol-pure').length, 4);
  assert.equal(rules.filter((rule) => rule === 'bar-hot-path-pure').length, 6);
});

test('blocks heavy isolated runtime dependencies in core-* crates', () => {
  const value = metadata(
    pkg('sparkflow-core-workflow', 'crates/core-workflow', ['wasmtime', 'sparkflow-wasm-runtime', 'sparkflow-script-runtime', 'sparkflow-mcp-runtime']),
  );
  const rules = validateMetadata(value, { root }).map((item) => item.rule);
  assert.deepEqual(rules, ['core-no-heavy-runtime', 'core-no-heavy-runtime', 'core-no-heavy-runtime', 'core-no-heavy-runtime']);
});

test('blocks direct SQLite dependencies in core-kernel', () => {
  const value = metadata(pkg('sparkflow-core-kernel', 'crates/core-kernel', ['rusqlite', 'libsqlite3-sys']));
  const rules = validateMetadata(value, { root }).map((item) => item.rule);
  assert.deepEqual(rules, ['core-kernel-no-sqlite', 'core-kernel-no-sqlite']);
});
