import {describe, expect, it} from 'vitest';
import {createMemoryControlPlane} from '../src/bridge/controlPlane';

const workflow = {
  id: 'clipboard-to-notes',
  toml: `schema_version = 1\nid = "clipboard-to-notes"\nname = "Clipboard to Notes"\n\n[[nodes]]\nid = "start"\nkind = "start"\neffect = "pure"\n\n[[nodes]]\nid = "transform"\nkind = "transform"\neffect = "pure"\n\n[[nodes]]\nid = "write"\nkind = "write_file"\neffect = "reversible"\ncapabilities = [{ name = "filesystem.write" }]\nresources = [{ kind = "filesystem", resource = "/tmp/notes.md" }]\n\n[[nodes]]\nid = "done"\nkind = "end"\neffect = "pure"\n\n[[edges]]\nfrom = "start"\nto = "transform"\n\n[[edges]]\nfrom = "transform"\nto = "write"\n\n[[edges]]\nfrom = "write"\nto = "done"\n`,
  layout: JSON.stringify({schema_version: 1, workflow_id: 'clipboard-to-notes', nodes: [{id: 'start', x: 0, y: 0}, {id: 'transform', x: 200, y: 0}, {id: 'write', x: 400, y: 0}, {id: 'done', x: 600, y: 0}]}),
};

describe('strict snake_case control plane', () => {
  it('returns workflow.list summaries', async () => {
    const bridge = createMemoryControlPlane();
    const result = await bridge.call('workflow.list', {});
    expect(result.workflows[0]).toEqual(expect.objectContaining({id: 'clipboard-to-notes', content_hash: expect.any(String), updated_at_ms: expect.any(Number)}));
  });

  it('gets and saves workflow_toml/layout_json', async () => {
    const bridge = createMemoryControlPlane();
    const saved = await bridge.call('workflow.save', {id: workflow.id, workflow_toml: workflow.toml, layout_json: workflow.layout});
    expect(saved).toEqual({id: workflow.id, content_hash: expect.any(String), valid: true});
    const result = await bridge.call('workflow.get', {id: workflow.id});
    expect(result).toEqual(expect.objectContaining({id: workflow.id, workflow_toml: workflow.toml, layout_json: workflow.layout, content_hash: saved.content_hash}));
  });

  it('validates valid and invalid core-ir documents', async () => {
    const bridge = createMemoryControlPlane();
    expect((await bridge.call('workflow.validate', {workflow_toml: workflow.toml, layout_json: workflow.layout})).valid).toBe(true);
    const invalid = await bridge.call('workflow.validate', {workflow_toml: 'id = "bad"', layout_json: '{}'});
    expect(invalid.valid).toBe(false);
    expect(invalid.errors.length).toBeGreaterThan(0);
  });

  it('simulates and cancels using the real execution_id', async () => {
    const bridge = createMemoryControlPlane();
    const simulation = await bridge.call('workflow.simulate', {id: workflow.id});
    expect(simulation.steps[0]).toEqual(expect.objectContaining({node_id: 'start', status: 'succeeded'}));
    const execution = await bridge.call('workflow.execute', {id: workflow.id});
    expect(execution.execution_id).toMatch(/^execution-/);
    const cancelled = await bridge.call('workflow.cancel', {execution_id: execution.execution_id, reason: 'test'});
    expect(cancelled).toEqual({execution_id: execution.execution_id, cancelled: true});
  });

  it('rejects skipping AI stages', async () => {
    const bridge = createMemoryControlPlane();
    const draft = await bridge.call('ai.draft', {prompt: 'Write notes', target_platform: 'macos'});
    await expect(bridge.call('ai.permission_diff', {draft_id: draft.draft_id})).rejects.toThrow();
    await expect(bridge.call('ai.install', {draft_id: draft.draft_id, approved_by_user: true})).rejects.toThrow();
  });

  it('runs the complete AI state machine with real data', async () => {
    const bridge = createMemoryControlPlane();
    const draft = await bridge.call('ai.draft', {prompt: 'Write notes', provider: 'Ollama', target_platform: 'macos'});
    const checked = await bridge.call('ai.typecheck', {draft_id: draft.draft_id});
    expect(checked).toEqual(expect.objectContaining({stage: 'TypeCheck', valid: true, workflow_id: expect.any(String)}));
    const diff = await bridge.call('ai.permission_diff', {draft_id: draft.draft_id});
    expect(diff.capabilities[0]).toEqual(expect.objectContaining({capability: expect.any(String), requires_confirmation: expect.any(Boolean)}));
    const simulated = await bridge.call('ai.simulate', {draft_id: draft.draft_id});
    expect(simulated.stage).toBe('Simulated');
    expect((await bridge.call('ai.install', {draft_id: draft.draft_id, approved_by_user: true})).stage).toBe('LocalInstall');
  });

  it('requires approved_by_user for install', async () => {
    const bridge = createMemoryControlPlane();
    const draft = await bridge.call('ai.draft', {prompt: 'Install', target_platform: 'windows'});
    await bridge.call('ai.typecheck', {draft_id: draft.draft_id});
    await bridge.call('ai.permission_diff', {draft_id: draft.draft_id});
    await bridge.call('ai.simulate', {draft_id: draft.draft_id});
    await expect(bridge.call('ai.install', {draft_id: draft.draft_id, approved_by_user: false as true})).rejects.toThrow(/approved_by_user/);
  });

  it('revokes grants and activates the kill switch', async () => {
    const bridge = createMemoryControlPlane();
    const before = await bridge.call('capability.list_grants', {});
    const result = await bridge.call('capability.kill_switch', {reason: 'security test'});
    expect(result).toEqual(expect.objectContaining({kill_switch_active: true, revoked_count: before.grants.length, audit_hash: expect.any(String)}));
    expect((await bridge.call('capability.list_grants', {})).grants).toEqual([]);
  });

  it('returns the exact revoke contract and persists theme mode', async () => {
    const bridge = createMemoryControlPlane();
    const grants = await bridge.call('capability.list_grants', {});
    expect(await bridge.call('capability.revoke', {grant_id: grants.grants[0].id})).toEqual({grant_id: grants.grants[0].id, revoked: true});
    const theme = await bridge.call('theme.get_tokens', {});
    expect((await bridge.call('theme.set_tokens', {mode: 'dark', tokens: theme.tokens}))).toEqual({saved: true, mode: 'dark', tokens: theme.tokens});
    expect((await bridge.call('theme.get_tokens', {})).mode).toBe('dark');
  });

  it('returns audit, theme and hotkey contract shapes', async () => {
    const bridge = createMemoryControlPlane();
    expect((await bridge.call('audit.verify_chain', {}))).toEqual(expect.objectContaining({valid: true, count: expect.any(Number)}));
    expect((await bridge.call('audit.export_jsonl', {})).jsonl).toContain('studio.open');
    const theme = await bridge.call('theme.get_tokens', {});
    expect(theme.tokens.colors.surface).toEqual({value: '#FFFFFF'});
    expect(Object.keys(theme.tokens.colors)).toEqual(['surface', 'surface_subtle', 'text', 'text_muted', 'accent', 'risk', 'success', 'border']);
    expect(theme.tokens.typography).toEqual(expect.objectContaining({body_size: 14, caption_size: 12, heading_size: 16, body_weight: 'medium', heading_weight: 'semibold'}));
    expect((await bridge.call('theme.set_tokens', {mode: 'dark', tokens: theme.tokens})).saved).toBe(true);
    await expect(bridge.call('theme.set_tokens', {tokens: {...theme.tokens, colors: {...theme.tokens.colors, surface: '#FFFFFF'}}} as never)).rejects.toThrow(/invalid color token/);
    expect((await bridge.call('hotkey.list_leases', {})).leases[0]).toHaveProperty('lease_id');
    expect((await bridge.call('hotkey.check_conflicts', {scope: 'global', hotkey: '⌘⇧S'})).has_conflicts).toBe(true);
  });

  it('supports platform rewrite and studio close', async () => {
    const bridge = createMemoryControlPlane();
    const rewrite = await bridge.call('ai.rewrite_platform', {workflow_toml: workflow.toml, layout_json: workflow.layout, target_platform: 'windows'});
    expect(rewrite.changes[0]).toEqual(expect.any(String));
    expect(rewrite.permission_diff).toEqual(expect.objectContaining({capabilities: expect.any(Array), highest_risk: expect.any(String)}));
    expect(await bridge.call('studio.close', {})).toEqual({closed: true});
  });

  it('resets an active draft to Draft after platform rewrite', async () => {
    const bridge = createMemoryControlPlane();
    const draft = await bridge.call('ai.draft', {prompt: 'Rewrite notes', target_platform: 'macos'});
    await bridge.call('ai.typecheck', {draft_id: draft.draft_id});
    const rewrite = await bridge.call('ai.rewrite_platform', {draft_id: draft.draft_id, target_platform: 'windows'});
    expect(rewrite.changes.every((change) => typeof change === 'string')).toBe(true);
    expect((await bridge.call('ai.typecheck', {draft_id: draft.draft_id})).stage).toBe('TypeCheck');
  });
});
