import {describe, expect, it} from 'vitest';
import {createMemoryControlPlane, plainSurfaceTokens} from '../src/bridge/controlPlane';

describe('offline control plane', () => {
  it('persists workflow changes', async () => {
    const bridge = createMemoryControlPlane();
    const before = await bridge.call('workflow.list', {});
    const saved = await bridge.call('workflow.save', {workflow: {...before[0], name: 'Renamed workflow'}});
    expect(saved.name).toBe('Renamed workflow');
    expect((await bridge.call('workflow.get', {workflowId: saved.id})).name).toBe('Renamed workflow');
  });

  it('runs dry-run and execution traces', async () => {
    const bridge = createMemoryControlPlane();
    const simulation = await bridge.call('workflow.simulate', {workflowId: 'clipboard-to-notes'});
    const execution = await bridge.call('workflow.execute', {workflowId: 'clipboard-to-notes'});
    expect(simulation.sideEffects).toEqual([]);
    expect(execution.events.length).toBeGreaterThan(0);
    expect(execution.sideEffects.length).toBeGreaterThan(0);
  });

});
