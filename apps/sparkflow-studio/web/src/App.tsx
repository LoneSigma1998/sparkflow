import {useEffect, useMemo, useState} from 'react';
import {Icon} from './components/icons';
import {createControlPlane, SparkflowBridge} from './bridge/controlPlane';
import {AiAuthoringView} from './views/AiAuthoringView';
import {GovernanceCenterView} from './views/GovernanceCenterView';
import {ThemeEditorView} from './views/ThemeEditorView';
import {UiPreviewView} from './views/UiPreviewView';
import {WorkflowCanvasView} from './views/WorkflowCanvasView';
import './styles.css';
import './components/plain-surface.css';

type ViewId = 'workflow' | 'ai' | 'ui' | 'governance' | 'theme';
type ViewBridge = any;
const nav = [['workflow', 'Workflow canvas', 'workflow'], ['ai', 'AI authoring', 'spark'], ['ui', 'ui.json preview', 'preview'], ['governance', 'Governance center', 'shield'], ['theme', 'Theme tokens', 'theme']] as const;

function parseWorkflowLayout(toml: string, layoutJson: string) {
  const layout = JSON.parse(layoutJson) as {nodes: Array<{id: string; x?: number; y?: number; position?: {x: number; y: number}}>; edges?: Array<{id?: string; source?: string; target?: string}>};
  const nodeBlocks = toml.split('[[nodes]]').slice(1);
  const labels = new Map(nodeBlocks.map((block) => [block.match(/^id\s*=\s*"([^"]+)"/m)?.[1] ?? '', {label: block.match(/^id\s*=\s*"([^"]+)"/m)?.[1] ?? 'Node', kind: block.match(/^kind\s*=\s*"([^"]+)"/m)?.[1] ?? 'action', effect: block.match(/^effect\s*=\s*"([^"]+)"/m)?.[1] ?? 'pure'}]));
  const nodes = layout.nodes.map((node) => { const meta = labels.get(node.id) ?? {label: node.id, kind: 'action', effect: 'pure'}; return {id: node.id, type: 'workflow', position: node.position ?? {x: node.x ?? 0, y: node.y ?? 0}, data: {label: meta.label, type: meta.kind, risk: meta.effect}}; });
  const edges = layout.edges?.filter((edge) => edge.source && edge.target).map((edge) => ({id: edge.id ?? `edge-${edge.source}-${edge.target}`, source: edge.source!, target: edge.target!})) ?? nodes.slice(1).map((node, index) => ({id: `edge-${nodes[index].id}-${node.id}`, source: nodes[index].id, target: node.id}));
  return {nodes, edges};
}
function adaptBridge(rpc: SparkflowBridge): ViewBridge {
  let draftId = '';
  const call = (method: any, params: any) => rpc.call(method, params);
  const mapEvents = (result: any) => ({execution_id: result.execution_id, events: result.events.map((event: any) => ({nodeId: event.node_id, state: event.status === 'succeeded' || event.status === 'simulated' ? 'success' : event.status === 'cancelled' ? 'cancelled' : 'running', durationMs: event.duration_ms, permission: 'allowed'}))});
  return {
    workflow: {
      get: async (id: string) => { const result = await call('workflow.get', {id}); return {id: result.id, name: 'Clipboard to Notes', toml: result.workflow_toml, workflowToml: result.workflow_toml, layoutJson: result.layout_json, layout: parseWorkflowLayout(result.workflow_toml, result.layout_json)}; },
      save: (doc: any) => { const layout = {schema_version: 1, workflow_id: doc.id, nodes: doc.layout.nodes.map((node: any) => ({id: node.id, x: node.position.x, y: node.position.y}))}; return call('workflow.save', {id: doc.id, workflow_toml: doc.toml, layout_json: JSON.stringify(layout)}); },
      validate: (payload: any) => call('workflow.validate', payload),
      simulate: async (id: string) => mapEvents(await call('workflow.execute', {id, dry_run: true})),
      execute: async (id: string) => mapEvents(await call('workflow.execute', {id})),
      cancel: (executionId: string) => call('workflow.cancel', {execution_id: executionId}),
    },
    ai: {
      draft: async (input: any) => { const result = await call('ai.draft', {...input, target_platform: input.platform === 'Windows' ? 'windows' : 'macos'}); draftId = result.draft_id; return result; },
      typecheck: () => call('ai.typecheck', {draft_id: draftId}),
      permission_diff: () => call('ai.permission_diff', {draft_id: draftId}),
      simulate: () => call('ai.simulate', {draft_id: draftId}),
      install: (approved_by_user = true) => call('ai.install', {draft_id: draftId, approved_by_user}),
      rewrite_platform: (platform: string) => call('ai.rewrite_platform', {draft_id: draftId, target_platform: platform === 'macOS' ? 'macos' : 'windows'}),
    },
    capability: {
      list_grants: async () => (await call('capability.list_grants', {})).grants.map((grant: any) => ({id: grant.id, capability: grant.capability, scope: grant.resources.join(', '), ttl: grant.kind, expiresAt: grant.expires_at ? new Date(grant.expires_at).toLocaleTimeString() : '—'})),
      revoke: (id: string) => call('capability.revoke', {grant_id: id}),
      kill_switch: () => call('capability.kill_switch', {reason: 'Studio emergency kill switch'}),
    },
    audit: {
      query: async () => (await call('audit.query', {})).entries.map((entry: any) => ({id: entry.id, action: entry.action, timestamp: new Date(entry.timestamp_ms).toLocaleTimeString(), actor: entry.actor, hash: entry.hash})),
      verify_chain: () => call('audit.verify_chain', {}),
      export_jsonl: async () => (await call('audit.export_jsonl', {})).jsonl,
    },
    hotkey: {check_conflicts: async (scope: string, hotkey: string) => ({conflicts: (await call('hotkey.check_conflicts', {scope, hotkey})).conflicts.map((lease: any) => `${lease.owner}: ${lease.hotkey}`)})},
    theme: {
      get_tokens: async () => { const result = await call('theme.get_tokens', {}); const make = (tokens: any) => ({background: tokens.colors.background ?? '#F9F9FB', surface: tokens.colors.surface, border: tokens.colors.border ?? '#E5E6EB', text: tokens.colors.text, muted: tokens.colors.muted ?? '#6B7280', accent: tokens.colors.accent, danger: tokens.colors.danger, radius: tokens.radii.card}); return {light: make(result.tokens), dark: make({...result.tokens, colors: {...result.tokens.colors, background: '#18181B', surface: '#242428'}})}; },
      set_tokens: async (tokens: any, mode: 'light' | 'dark' = 'light') => { const palette = tokens[mode]; return call('theme.set_tokens', {mode, tokens: {colors: {surface: palette.surface, text: palette.text, accent: palette.accent, danger: palette.danger, background: palette.background, border: palette.border, muted: palette.muted}, typography: {family: 'Inter', size: 14, weight: 500}, radii: {window: palette.radius, card: palette.radius, control: 6}, spacing: {xs: 4, sm: 8, md: 12, lg: 20}, density: 'comfortable'}}); },
    },
  };
}

function App() {
  const [active, setActive] = useState<ViewId>('workflow');
  const [dark, setDark] = useState(false);
  const [connected, setConnected] = useState(true);
  const rpc = useMemo(() => createControlPlane(), []);
  const bridge = useMemo(() => adaptBridge(rpc), [rpc]);
  useEffect(() => { document.documentElement.dataset.theme = dark ? 'dark' : 'light'; }, [dark]);
  const title = nav.find(([id]) => id === active)?.[1] ?? 'Sparkflow Studio';
  const closeStudio = async () => { try { await rpc.call('studio.close', {}); } finally { setConnected(false); } };
  return <div className="studio-shell"><aside className="sidebar"><div className="sidebar-brand"><span className="brand-mark"><Icon name="workflow" size={16}/></span><span>Sparkflow Studio</span></div><nav className="nav-list" aria-label="Studio views">{nav.map(([id, label, icon]) => <button className={`nav-item ${active === id ? 'active' : ''}`} key={id} onClick={() => setActive(id as ViewId)}><span className="nav-icon"><Icon name={icon} size={18}/></span><span>{label}</span></button>)}</nav><div className="sidebar-footer"><span>Cold path control plane</span><span className="mono">v1 · local session</span></div></aside><main className="main-shell"><header className="topbar"><span className="topbar-title">{title}</span><div className="topbar-actions"><span className="connection"><span className={`connection-dot ${connected ? '' : 'offline'}`} />{connected ? 'Connected' : 'Offline'}</span><button className="icon-button" aria-label={dark ? 'Use light theme' : 'Use dark theme'} onClick={() => setDark((value) => !value)}><Icon name={dark ? 'sun' : 'moon'} size={17}/></button><button className="icon-button" aria-label="Close Studio" onClick={() => void closeStudio()}><Icon name="close" size={17}/></button></div></header><div className="view-container">{active === 'workflow' && <WorkflowCanvasView bridge={bridge}/>} {active === 'ai' && <AiAuthoringView bridge={bridge}/>} {active === 'ui' && <UiPreviewView bridge={bridge}/>} {active === 'governance' && <GovernanceCenterView bridge={bridge}/>} {active === 'theme' && <ThemeEditorView bridge={bridge}/>}</div></main></div>;
}
export default App;
