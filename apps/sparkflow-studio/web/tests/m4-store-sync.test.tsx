import {fireEvent, render, screen, waitFor} from '@testing-library/react';
import {describe, expect, it, vi} from 'vitest';
import {createMemoryControlPlane} from '../src/bridge/controlPlane';
import {ExtensionsStoreView} from '../src/views/ExtensionsStoreView';
import {SyncAndUpdatesView} from '../src/views/SyncAndUpdatesView';

describe('M4 store, E2EE sync, and signed updates', () => {
  it('exposes source, package, conflict, and update contracts', async () => {
    const bridge = createMemoryControlPlane();
    expect((await bridge.call('store.list_sources', {})).sources).toEqual(expect.arrayContaining([expect.objectContaining({kind: 'official'})]));
    expect((await bridge.call('store.search', {source_id: 'official'})).packages[0]).toEqual(expect.objectContaining({id: 'clipboard-notes', signer_key_id: expect.stringContaining('ed25519'), verified: true}));
    expect((await bridge.call('sync.status', {}))).toEqual(expect.objectContaining({backend: 'git', clipboard_sync_enabled: false, conflict_count: 2}));
    expect((await bridge.call('sync.list_conflicts', {})).conflicts[0]).toEqual(expect.objectContaining({base_json: expect.any(String), local_json: expect.any(String), remote_json: expect.any(String)}));
    expect((await bridge.call('updater.check', {channel: 'stable'})).candidate).toEqual(expect.objectContaining({signer_key_id: expect.stringContaining('ed25519'), sha256: expect.any(String)}));
  });

  it('rejects privilege escalation without reapproval at the bridge and rolls back approved upgrades', async () => {
    const bridge = createMemoryControlPlane();
    const preview = await bridge.call('store.preview_upgrade', {package_id: 'clipboard-notes', target_version: '1.2.0'});
    expect(preview).toEqual(expect.objectContaining({escalated: true, requires_reapproval: true, added_capabilities: ['network.write']}));
    await expect(bridge.call('store.install', {package_id: 'clipboard-notes', version: '1.2.0'})).rejects.toThrow(/reapproved_by_user/);
    await expect(bridge.call('store.install', {package_id: 'clipboard-notes', version: '1.2.0', reapproved_by_user: false})).rejects.toThrow(/reapproved_by_user/);
    await expect(bridge.call('store.install', {package_id: 'clipboard-notes', version: '1.2.0', reapproved_by_user: true, expected_workflow_hash: 'stale-workflow-hash', expected_dependency_lock_hash: preview.to_dependency_lock_hash})).rejects.toThrow(/workflow_hash/);
    expect(await bridge.call('store.install', {package_id: 'clipboard-notes', version: '1.2.0', reapproved_by_user: true})).toEqual(expect.objectContaining({installed: true, version: '1.2.0'}));
    expect(await bridge.call('store.rollback', {package_id: 'clipboard-notes'})).toEqual(expect.objectContaining({active_version: '1.1.0', rolled_back_from: '1.2.0'}));
  });

  it('binds store.install to the preview workflow and dependency hashes', async () => {
    const base = createMemoryControlPlane();
    const preview = await base.call('store.preview_upgrade', {package_id: 'clipboard-notes', target_version: '1.2.0'});
    let installParams: Record<string, unknown> | undefined;
    const bridge = {call: async (method: any, params: any) => { if (method === 'store.install') installParams = params; return base.call(method, params); }} as any;
    render(<ExtensionsStoreView bridge={bridge} />);
    await waitFor(() => expect(screen.getByText('Clipboard Notes')).toBeInTheDocument());
    fireEvent.click(screen.getAllByRole('button', {name: 'Upgrade'})[0]);
    await waitFor(() => expect(screen.getByText('Privilege Escalation Diff')).toBeInTheDocument());
    fireEvent.click(screen.getByLabelText(/I reviewed this privilege escalation/));
    fireEvent.click(screen.getByRole('button', {name: 'Confirm upgrade'}));
    await waitFor(() => expect(installParams).toEqual(expect.objectContaining({expected_workflow_hash: preview.to_workflow_hash, expected_dependency_lock_hash: preview.to_dependency_lock_hash})));
  });

  it('renders multiple versions of the same package id with stable version keys', async () => {
    const base = createMemoryControlPlane();
    const packageVersion = (version: string) => ({id: 'clipboard-notes', name: 'Clipboard Notes', version, publisher_id: 'sparkflow-labs', signer_key_id: 'ed25519:test', verified: true, description: 'Versioned package', capabilities: [], entitlement_active: true});
    const bridge = {call: async (method: any, params: any) => method === 'store.search' ? {packages: [packageVersion('1.2.0'), packageVersion('2.0.0')]} : base.call(method, params)} as any;
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    render(<ExtensionsStoreView bridge={bridge} />);
    await waitFor(() => expect(screen.getByText('v1.2.0')).toBeInTheDocument());
    expect(screen.getByText('v2.0.0')).toBeInTheDocument();
    expect(screen.getAllByText('Clipboard Notes')).toHaveLength(2);
    expect(consoleError.mock.calls.some(([message]) => String(message).includes('same key'))).toBe(false);
    consoleError.mockRestore();
  });

  it('requires the review checkbox before a store upgrade can be confirmed', async () => {
    const bridge = createMemoryControlPlane();
    render(<ExtensionsStoreView bridge={bridge} />);
    await waitFor(() => expect(screen.getByText('Clipboard Notes')).toBeInTheDocument());
    fireEvent.click(screen.getAllByRole('button', {name: 'Upgrade'})[0]);
    await waitFor(() => expect(screen.getByText('Privilege Escalation Diff')).toBeInTheDocument());
    const confirm = screen.getByRole('button', {name: 'Confirm upgrade'});
    expect(confirm).toBeDisabled();
    fireEvent.click(screen.getByLabelText(/I reviewed this privilege escalation/));
    expect(confirm).toBeEnabled();
    fireEvent.click(confirm);
    await waitFor(() => expect(screen.getByText(/Installed clipboard-notes 1.2.0/)).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', {name: 'Rollback'}));
    await waitFor(() => expect(screen.getByText(/Rolled back Clipboard Notes to 1.1.0/)).toBeInTheDocument());
  });

  it('keeps local and manually merges conflicts while rejecting invalid JSON', async () => {
    const bridge = createMemoryControlPlane();
    render(<SyncAndUpdatesView bridge={bridge} />);
    await waitFor(() => expect(screen.getByText('workflow/clipboard-to-notes')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', {name: 'Keep Local'}));
    await waitFor(() => {
      expect(screen.getByText('1 remaining')).toBeInTheDocument();
      expect(screen.getByRole('button', {name: 'Save Manual Merge'})).toBeEnabled();
      expect((screen.getByLabelText('Manual merge JSON') as HTMLTextAreaElement).value).toContain('density');
    });
    fireEvent.change(screen.getByLabelText('Manual merge JSON'), {target: {value: '{invalid'}});
    expect(screen.getByLabelText('Manual merge JSON')).toHaveValue('{invalid');
    fireEvent.click(screen.getByRole('button', {name: 'Save Manual Merge'}));
    await waitFor(() => expect(screen.getByText('Manual merge JSON must be valid JSON.')).toBeInTheDocument());
    expect((await bridge.call('sync.list_conflicts', {})).conflicts).toHaveLength(1);
    fireEvent.change(screen.getByLabelText('Manual merge JSON'), {target: {value: '{"density":"compact","accent":"#2563EB"}'}});
    fireEvent.click(screen.getByRole('button', {name: 'Save Manual Merge'}));
    await waitFor(() => expect(screen.getByText('No unresolved conflicts.')).toBeInTheDocument());
    expect((await bridge.call('sync.status', {})).conflict_count).toBe(0);
  });

  it('applies a signed update and rolls back to the previous version', async () => {
    const bridge = createMemoryControlPlane();
    render(<SyncAndUpdatesView bridge={bridge} />);
    await waitFor(() => expect(screen.getByText(/Ed25519 key/)).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', {name: /Apply update/}));
    await waitFor(() => expect(screen.getByText(/Startup health probe passed/)).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', {name: 'Rollback previous'}));
    await waitFor(() => expect(screen.getByText(/Rolled back from 1.1.0 to 1.0.0/)).toBeInTheDocument());
    expect((await bridge.call('updater.check', {channel: 'stable'})).current_version).toBe('1.0.0');
  });

  it('uses the error banner when a health probe auto-rolls back an update', async () => {
    const base = createMemoryControlPlane();
    const bridge = {call: async (method: any, params: any) => method === 'updater.stage_and_apply' ? {applied: false, active_version: '1.0.0', auto_rolled_back: true, message: 'Health probe failed. Automatically rolled back.'} : base.call(method, params)} as any;
    render(<SyncAndUpdatesView bridge={bridge} />);
    await waitFor(() => expect(screen.getByText(/Ed25519 key/)).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', {name: /Apply update/}));
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Health probe failed. Automatically rolled back.'));
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });
});
