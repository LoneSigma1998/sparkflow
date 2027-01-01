import {fireEvent, render, screen, waitFor} from '@testing-library/react';
import {describe, expect, it, vi} from 'vitest';
import {createAiDraftParams, mapWorkflowEvents} from '../src/bridge/viewAdapters';
import {AiAuthoringView} from '../src/views/AiAuthoringView';

describe('Round 2 contract regressions', () => {
  it('strips the view-only platform key from ai.draft RPC payloads', async () => {
    const params = createAiDraftParams({prompt: 'Write notes', provider: 'Ollama (local)', platform: 'Windows'});
    expect(params).toEqual(expect.objectContaining({prompt: 'Write notes', target_platform: 'windows'}));
    expect(params).not.toHaveProperty('platform');
  });

  it('maps completed, simulated, failed and rejected execution events to terminal trace states', () => {
    const mapped = mapWorkflowEvents({execution_id: 'execution-1', events: [
      {node_id: 'a', status: 'completed'},
      {node_id: 'b', status: 'simulated'},
      {node_id: 'c', status: 'failed'},
      {node_id: 'd', status: 'rejected'},
    ]});
    expect(mapped.events.map((event) => event.state)).toEqual(['success', 'success', 'failed', 'failed']);
  });

  it('resets active draft review state after a platform rewrite', async () => {
    const bridge = {
      ai: {
        draft: vi.fn(async () => ({draft_id: 'draft-1'})),
        typecheck: vi.fn(async () => ({})),
        permission_diff: vi.fn(async () => ({capabilities: [{capability: 'filesystem.write', resources: ['/tmp'], effect: 'reversible', requires_confirmation: false}]})),
        simulate: vi.fn(async () => ({steps: [{node_id: 'write', status: 'simulated'}], warnings: []})),
        rewrite_platform: vi.fn(async () => ({changes: ['mapped command'], permission_diff: {}})),
        install: vi.fn(async () => ({})),
      },
    };
    render(<AiAuthoringView bridge={bridge} />);
    fireEvent.click(screen.getByRole('button', {name: /^Draft$/}));
    await waitFor(() => expect(screen.getByRole('button', {name: /^TypeCheck$/})).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', {name: /^TypeCheck$/}));
    await waitFor(() => expect(screen.getByRole('button', {name: /^Permission Review$/})).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', {name: /^Permission Review$/}));
    await waitFor(() => expect(screen.getByText('filesystem.write')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', {name: /^Dry-Run Simulated$/}));
    await waitFor(() => expect(screen.getByRole('button', {name: /Install locally/})).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', {name: 'Use Windows'}));
    await waitFor(() => expect(screen.getByRole('button', {name: /^TypeCheck$/})).toBeInTheDocument());
    expect(screen.getByText('Platform rewrite complete. Draft review restarted.')).toBeInTheDocument();
    expect(screen.getByText('Run TypeCheck then Permission Review to load the diff.')).toBeInTheDocument();
    expect(screen.getByText('mapped command')).toBeInTheDocument();
  });
});
