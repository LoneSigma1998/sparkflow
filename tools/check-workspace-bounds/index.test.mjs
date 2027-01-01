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
  assert.deepEqual(rules.sort(), ['core-no-app-dependency', 'core-no-external-plugin']);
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
