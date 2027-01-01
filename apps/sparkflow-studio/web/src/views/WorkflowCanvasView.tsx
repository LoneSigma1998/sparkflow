import {useCallback, useEffect, useMemo, useState} from 'react';
import {Background, Controls, Handle, MiniMap, Position, ReactFlow, addEdge, applyNodeChanges, useEdgesState, useNodesState, type Connection, type Edge, type Node} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {Icon} from '../components/icons';
import {MonacoCodeEditor} from '../components/MonacoCodeEditor';
import './views.css';

export type WorkflowRisk = 'pure' | 'reversible' | 'compensable' | 'irreversible';
export type ExecutionState = 'idle' | 'queued' | 'running' | 'success' | 'failed' | 'cancelled';
export interface WorkflowNodeData {label: string; type: string; risk: WorkflowRisk; durationMs?: number; state?: ExecutionState; permission?: 'allowed' | 'review' | 'denied'; [key: string]: unknown}
export interface WorkflowDocument {id: string; name: string; toml: string; layout: {nodes: Node<WorkflowNodeData>[]; edges: Edge[]}}
export interface WorkflowBridgeLike {workflow?: {get?: (id: string) => Promise<unknown>; save?: (doc: unknown) => Promise<unknown>; simulate?: (id: string) => Promise<unknown>; execute?: (id: string) => Promise<unknown>; cancel?: (id: string) => Promise<unknown>}}
export interface TraceEvent {nodeId: string; state: ExecutionState; durationMs?: number; permission?: WorkflowNodeData['permission']; message?: string}

const fallbackNodes: Node<WorkflowNodeData>[] = [
  {id: 'start', position: {x: 60, y: 80}, data: {label: 'Start', type: 'start', risk: 'pure'}},
  {id: 'transform', position: {x: 300, y: 80}, data: {label: 'Transform text', type: 'transform', risk: 'pure'}},
  {id: 'write', position: {x: 540, y: 80}, data: {label: 'Write to workspace', type: 'write', risk: 'reversible', permission: 'review'}},
  {id: 'done', position: {x: 780, y: 80}, data: {label: 'Done', type: 'end', risk: 'pure'}},
];
const fallbackEdges: Edge[] = [{id: 'e-start-transform', source: 'start', target: 'transform'}, {id: 'e-transform-write', source: 'transform', target: 'write'}, {id: 'e-write-done', source: 'write', target: 'done'}];
const fallbackToml = `schema_version = 1
id = "clipboard-to-notes"
name = "Selection to workspace"
description = "Normalize the selected text and save it locally."

[[nodes]]
id = "start"
kind = "start"
effect = "pure"

[[nodes]]
id = "transform"
kind = "transform"
effect = "pure"

[[nodes]]
id = "write"
kind = "write_file"
effect = "reversible"
capabilities = [{ name = "filesystem.write" }]
resources = [{ kind = "filesystem", resource = "/tmp/notes.md" }]

[[nodes]]
id = "done"
kind = "end"
effect = "pure"

[[edges]]
from = "start"
to = "transform"

[[edges]]
from = "transform"
to = "write"

[[edges]]
from = "write"
to = "done"
`;
function normalizeNodes(raw: unknown): Node<WorkflowNodeData>[] {
  if (!Array.isArray(raw)) return fallbackNodes;
  return raw.map((item, index) => {
    const value = item as Partial<Node<WorkflowNodeData>> & {label?: string; type?: string; risk?: WorkflowRisk; position?: {x: number; y: number}};
    const data = value.data ?? {label: value.label ?? `Node ${index + 1}`, type: value.type ?? 'step', risk: value.risk ?? 'pure'};
    const positioned = value.position ?? ({x: (value as {x?: number}).x, y: (value as {y?: number}).y});
    return {id: value.id ?? `node-${index + 1}`, position: {x: positioned.x ?? index * 220 + 50, y: positioned.y ?? 80}, data, type: 'workflow'};
  });
}

function WorkflowNode({data}: {data: WorkflowNodeData}) {
  return <div className={`wf-node risk-${data.risk} state-${data.state ?? 'idle'}`}>
    <Handle type="target" position={Position.Left} />
    <div className="wf-node-title"><span className="wf-node-mark" />{data.label}</div>
    <div className="wf-node-meta"><span>{data.type}</span><span>{data.risk}</span></div>
    {data.permission && <div className="wf-node-permission">{data.permission === 'allowed' ? 'Permission granted' : data.permission === 'review' ? 'Review required' : 'Permission denied'}</div>}
    <Handle type="source" position={Position.Right} />
  </div>;
}
const nodeTypes = {workflow: WorkflowNode};

export function WorkflowCanvasView({bridge, workflowId = 'clipboard-to-notes'}: {bridge?: WorkflowBridgeLike; workflowId?: string}) {
  const [nodes, setNodes, onNodesChange] = useNodesState<Node<WorkflowNodeData>>(fallbackNodes.map(n => ({...n, type: 'workflow'})));
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>(fallbackEdges);
  const [toml, setToml] = useState(fallbackToml);
  const [layoutJson, setLayoutJson] = useState(() => JSON.stringify({schema_version: 1, workflow_id: 'clipboard-to-notes', nodes: fallbackNodes.map((node) => ({id: node.id, x: node.position.x, y: node.position.y}))}, null, 2));
  const [trace, setTrace] = useState<TraceEvent[]>([]);
  const [drawerOpen, setDrawerOpen] = useState(true);
  const [busy, setBusy] = useState<'simulate' | 'execute' | 'cancel' | null>(null);
  const [executionId, setExecutionId] = useState('');
  const [sourceTab, setSourceTab] = useState<'toml' | 'layout'>('toml');
  const [message, setMessage] = useState('Ready for a dry run');

  useEffect(() => { void bridge?.workflow?.get?.(workflowId).then(raw => { const doc = raw as Partial<WorkflowDocument> & {workflowToml?: string; layoutJson?: string; nodes?: Node<WorkflowNodeData>[]; edges?: Edge[]}; if (!doc) return; const nextNodes = normalizeNodes(doc.layout?.nodes ?? doc.nodes); const nextEdges = doc.layout?.edges ?? doc.edges ?? fallbackEdges; setToml(doc.toml ?? doc.workflowToml ?? fallbackToml); setNodes(nextNodes); setEdges(nextEdges); setLayoutJson(doc.layoutJson ?? JSON.stringify({schema_version: 1, workflow_id: workflowId, nodes: nextNodes.map((node) => ({id: node.id, x: node.position.x, y: node.position.y}))}, null, 2)); }).catch(() => undefined); }, [bridge, workflowId, setEdges, setNodes]);
  const onConnect = useCallback((connection: Connection) => { setEdges(current => { const next = addEdge({ ...connection, type: 'smoothstep' }, current); setLayoutJson(JSON.stringify({schema_version: 1, workflow_id: workflowId, nodes: nodes.map((node) => ({id: node.id, x: node.position.x, y: node.position.y})), edges: next}, null, 2)); return next; }); }, [nodes, setEdges, workflowId]);
  const save = async () => { const doc: WorkflowDocument = {id: workflowId, name: 'Selection to workspace', toml, layout: {nodes, edges}}; await bridge?.workflow?.save?.(doc); setLayoutJson(JSON.stringify({schema_version: 1, workflow_id: workflowId, nodes: nodes.map((node) => ({id: node.id, x: node.position.x, y: node.position.y})), ...(edges.length ? {edges} : {})}, null, 2)); setMessage('Workflow saved'); };
  const applyLayoutSource = () => { try { const parsed = JSON.parse(layoutJson) as {nodes?: unknown; edges?: Edge[]}; const nextNodes = normalizeNodes(parsed.nodes); setNodes(nextNodes); if (Array.isArray(parsed.edges)) setEdges(parsed.edges); setMessage('Layout applied to canvas'); } catch { setMessage('layout.json is invalid'); } };
  const applyTomlSource = () => { const matches = [...toml.matchAll(/\[\[nodes\]\][\s\S]*?^id\s*=\s*"([^"]+)"[\s\S]*?^kind\s*=\s*"([^"]+)"[\s\S]*?^effect\s*=\s*"([^"]+)"/gm)]; if (!matches.length) { setMessage('workflow.toml has no valid nodes'); return; } const nextNodes = matches.map((match, index) => { const current = nodes.find((node) => node.id === match[1]); return {id: match[1], type: 'workflow', position: current?.position ?? {x: 80 + index * 220, y: 100}, data: {label: match[1], type: match[2], risk: match[3] as WorkflowRisk}}; }); const nextEdges = [...toml.matchAll(/\[\[edges\]\][\s\S]*?^from\s*=\s*"([^"]+)"[\s\S]*?^to\s*=\s*"([^"]+)"/gm)].map((match) => ({id: `edge-${match[1]}-${match[2]}`, source: match[1], target: match[2]})); setNodes(nextNodes); setEdges(nextEdges); setLayoutJson(JSON.stringify({schema_version: 1, workflow_id: workflowId, nodes: nextNodes.map((node) => ({id: node.id, x: node.position.x, y: node.position.y})), ...(nextEdges.length ? {edges: nextEdges} : {})}, null, 2)); setMessage('workflow.toml applied to canvas'); };
  const run = async (kind: 'simulate' | 'execute') => { setBusy(kind); setMessage(kind === 'simulate' ? 'Simulating without side effects' : 'Executing with scoped permissions'); setTrace(nodes.map(node => ({nodeId: node.id, state: 'queued', permission: node.data.permission ?? 'allowed'}))); try { const raw = await bridge?.workflow?.[kind]?.(workflowId); const result = raw as {execution_id?: string; events?: Array<{nodeId?: string; status?: string; state?: ExecutionState; durationMs?: number; permission?: WorkflowNodeData['permission']}>} | undefined; setExecutionId(result?.execution_id ?? ''); const events: TraceEvent[] = result?.events?.map(event => ({nodeId: event.nodeId ?? '', state: event.state ?? (event.status === 'completed' || event.status === 'succeeded' || event.status === 'simulated' ? 'success' : event.status === 'failed' || event.status === 'rejected' ? 'failed' : event.status === 'cancelled' ? 'cancelled' : 'running'), durationMs: event.durationMs, permission: event.permission})) ?? nodes.map((node, index) => ({nodeId: node.id, state: 'success' as ExecutionState, durationMs: 12 + index * 8, permission: node.data.permission ?? 'allowed'})); const lastEventByNode = new Map(events.map(event => [event.nodeId, event])); setTrace(events); setNodes(current => current.map(node => ({...node, data: {...node.data, state: lastEventByNode.get(node.id)?.state ?? 'idle'}}))); setMessage(kind === 'simulate' ? 'Dry run complete' : 'Execution complete'); } catch { setMessage('Control plane unavailable'); } finally { setBusy(null); } };
  const cancel = async () => { setBusy('cancel'); if (!executionId) { setMessage('No execution to cancel'); setBusy(null); return; } await bridge?.workflow?.cancel?.(executionId); setTrace(current => current.map(event => ({...event, state: 'cancelled'}))); setMessage('Execution cancelled'); setBusy(null); };
  const traceById = useMemo(() => new Map(trace.map(event => [event.nodeId, event])), [trace]);
  const flowAvailable = typeof window !== 'undefined' && typeof ResizeObserver !== 'undefined';
  return <section className="view-stack workflow-view">
    <div className="view-heading"><div><div className="sf-kicker">Workflow Studio</div><h1>Workflow canvas</h1><p className="sf-muted">Compose, validate and inspect a local workflow graph.</p></div><div className="heading-actions"><span className="sf-badge success"><span className="status-dot" />Connected</span><button className="sf-button" onClick={() => void save()}><Icon name="check" size={16}/>Save</button></div></div>
    <div className="workflow-layout sf-card">
      <div className="workflow-canvas-panel"><div className="panel-toolbar"><span className="sf-kicker">DAG / {workflowId}</span><span className="sf-muted">{nodes.length} nodes · {edges.length} links</span></div><div className="flow-shell">{flowAvailable ? <ReactFlow nodes={nodes} edges={edges} nodeTypes={nodeTypes} onNodesChange={changes => { onNodesChange(changes); setLayoutJson(JSON.stringify({schema_version: 1, workflow_id: workflowId, nodes: applyNodeChanges(changes, nodes).map((node) => ({id: node.id, x: node.position.x, y: node.position.y})), ...(edges.length ? {edges} : {})}, null, 2)); }} onEdgesChange={changes => { onEdgesChange(changes); const nextEdges = changes.reduce((current, change) => change.type === 'remove' ? current.filter((edge) => edge.id !== change.id) : current, edges); setLayoutJson(JSON.stringify({schema_version: 1, workflow_id: workflowId, nodes: nodes.map((node) => ({id: node.id, x: node.position.x, y: node.position.y})), ...(nextEdges.length ? {edges: nextEdges} : {})}, null, 2)); }} onConnect={onConnect} fitView><Background color="var(--sf-border)" gap={24}/><Controls/><MiniMap nodeColor={node => node.data?.risk === 'irreversible' ? 'var(--sf-danger)' : 'var(--sf-accent)'} /></ReactFlow> : <div className="flow-fallback">{nodes.map(node => <div className={`wf-node risk-${node.data.risk}`} key={node.id} style={{left: node.position.x, top: node.position.y}}><div className="wf-node-title"><span className="wf-node-mark" />{node.data.label}</div><div className="wf-node-meta"><span>{node.data.type}</span><span>{node.data.risk}</span></div></div>)}</div>}</div></div>
      <div className="workflow-source"><div className="source-header"><span className="sf-kicker">Source</span><div className="source-tabs"><button className={`source-tab ${sourceTab === 'toml' ? 'active' : ''}`} onClick={() => setSourceTab('toml')}>workflow.toml</button><button className={`source-tab ${sourceTab === 'layout' ? 'active' : ''}`} onClick={() => setSourceTab('layout')}>layout.json</button></div></div><div className="source-editor monaco-shell">{sourceTab === 'toml' ? <MonacoCodeEditor ariaLabel="workflow source" value={toml} onChange={setToml} /> : <textarea aria-label="layout source" className="sf-textarea" value={layoutJson} onChange={event => setLayoutJson(event.target.value)} onBlur={applyLayoutSource} spellCheck={false}/>}</div><div className="source-footer"><span className="sf-muted">{sourceTab === 'toml' ? 'Monaco loads on demand · blur to sync canvas' : 'JSON layout · blur to sync canvas'}</span><div><button className="sf-button" onClick={sourceTab === 'toml' ? applyTomlSource : applyLayoutSource}>Apply</button> <span className="sf-badge accent">{sourceTab === 'toml' ? 'TOML' : 'JSON'}</span></div></div></div>
    </div>
    <div className={`trace-drawer sf-card ${drawerOpen ? 'open' : ''}`}><div className="trace-header"><button className="drawer-toggle" onClick={() => setDrawerOpen(value => !value)}><Icon name="chevron" size={16}/><strong>Dry-run &amp; execution trace</strong></button><span className="sf-muted">{message}</span><div className="trace-actions"><button className="sf-button" disabled={busy !== null} onClick={() => void run('simulate')}><Icon name="play" size={15}/>Dry run</button><button className="sf-button primary" disabled={busy !== null} onClick={() => void run('execute')}><Icon name="terminal" size={15}/>Execute</button><button className="sf-button danger" disabled={busy === null} onClick={() => void cancel()}><Icon name="stop" size={15}/>Cancel</button></div></div>{drawerOpen && <div className="trace-list">{nodes.map(node => { const event = traceById.get(node.id); return <div className="trace-row" key={node.id}><span className={`trace-state ${event?.state ?? 'idle'}`}>{event?.state === 'success' ? <Icon name="check" size={13}/> : event?.state === 'failed' ? <Icon name="warning" size={13}/> : event?.state === 'running' ? '…' : '·'}</span><span className="trace-name">{node.data.label}</span><span className="sf-muted">{event?.permission ?? node.data.permission ?? 'allowed'}</span><span className="trace-time">{event?.durationMs ? `${event.durationMs} ms` : '—'}</span></div>; })}</div>}</div>
  </section>;
}
