import type {ExecutionState, WorkflowNodeData} from '../views/WorkflowCanvasView';

export function createAiDraftParams(input: {prompt: string; provider?: string; model?: string; context?: string; platform: string}) {
  const {platform, ...rest} = input;
  return {...rest, target_platform: platform === 'Windows' ? 'windows' : 'macos'};
}

export function mapWorkflowEvents(result: {execution_id: string; events: Array<{node_id?: string; status: string; duration_ms?: number}>}) {
  return {
    execution_id: result.execution_id,
    events: result.events.map((event) => ({
      nodeId: event.node_id,
      state: (event.status === 'completed' || event.status === 'succeeded' || event.status === 'simulated' ? 'success' : event.status === 'failed' || event.status === 'rejected' ? 'failed' : event.status === 'cancelled' ? 'cancelled' : 'running') as ExecutionState,
      durationMs: event.duration_ms,
      permission: 'allowed' as WorkflowNodeData['permission'],
    })),
  };
}
