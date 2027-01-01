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
type ViewBridge = {
  workflow: {get: (id: string) => Promise<any>; save: (doc: any) => Promise<any>; validate: (payload: any) => Promise<{valid: boolean; errors?: string[]}>; simulate: (id: string) => Promise<any>; execute: (id: string) => Promise<any>; cancel: (id: string) => Promise<any>};
  ai: {draft: (input: {prompt: string; provider: string; platform: string}) => Promise<unknown>; typecheck: () => Promise<unknown>; permission_diff: () => Promise<unknown>; simulate: () => Promise<unknown>; install: () => Promise<unknown>; rewrite_platform: (platform: string) => Promise<unknown>};
  capability: {list_grants: () => Promise<any[]>; revoke: (id: string) => Promise<any>; kill_switch: () => Promise<any>};
  audit: {query: () => Promise<any[]>; verify_chain: () => Promise<{valid: boolean}>; export_jsonl: () => Promise<string>};
  hotkey: {check_conflicts: (scope: string, hotkey: string) => Promise<{conflicts?: string[]}>};
  theme: {get_tokens: () => Promise<any>; set_tokens: (tokens: any) => Promise<any>};
};

const nav = [
  ['workflow', 'Workflow canvas', 'workflow'],
  ['ai', 'AI authoring', 'spark'],
  ['ui', 'ui.json preview', 'preview'],
  ['governance', 'Governance center', 'shield'],
  ['theme', 'Theme tokens', 'theme'],
] as const;

function adaptBridge(rpc: SparkflowBridge | undefined): ViewBridge | undefined {
  if (!rpc) return undefined;
  const call = (method: any, params?: any) => rpc.call(method, params);
  let draftId = '';
  return {
    workflow: {
      get: async (id) => { const record = await call('workflow.get', {workflowId: id}); return {id: record.id, name: record.name, toml: record.workflowToml, layout: {nodes: record.nodes.map((node: any) => ({id: node.id, type: 'workflow', position: node.position, data: {label: node.label, type: node.type, risk: node.risk}})), edges: record.edges}}; },
      save: (doc) => call('workflow.save', {workflow: {id: doc.id, name: doc.name, description: '', enabled: true, risk: 'reversible', updatedAt: new Date().toISOString(), workflowToml: doc.toml, layoutJson: JSON.stringify(doc.layout), nodes: doc.layout.nodes.map((node: any) => ({id: node.id, label: node.data.label, type: node.data.type, risk: node.data.risk, position: node.position})), edges: doc.layout.edges}}),
      validate: (payload) => call('workflow.validate', {workflow: payload}),
      simulate: async (id) => { const result = await call('workflow.simulate', {workflowId: id}); return {...result, events: result.events.map((event: any) => ({nodeId: event.nodeId, state: event.status === 'succeeded' ? 'success' : event.status === 'cancelled' ? 'cancelled' : event.status === 'failed' ? 'failed' : event.status, durationMs: event.durationMs, permission: event.permission === 'granted' ? 'allowed' : event.permission === 'denied' ? 'denied' : 'review'}))}; },
      execute: async (id) => { const result = await call('workflow.execute', {workflowId: id}); return {...result, events: result.events.map((event: any) => ({nodeId: event.nodeId, state: event.status === 'succeeded' ? 'success' : event.status === 'cancelled' ? 'cancelled' : event.status === 'failed' ? 'failed' : event.status, durationMs: event.durationMs, permission: event.permission === 'granted' ? 'allowed' : event.permission === 'denied' ? 'denied' : 'review'}))}; },
      cancel: (id) => call('workflow.cancel', {executionId: id}),
    },
    ai: {
      draft: async (input) => { const result = await call('ai.draft', input); draftId = result.draftId; return result; },
      typecheck: () => call('ai.typecheck', {draftId}),
      permission_diff: () => call('ai.permission_diff', {draftId}),
      simulate: () => call('ai.simulate', {draftId}),
      install: () => call('ai.install', {draftId}),
      rewrite_platform: (platform) => call('ai.rewrite_platform', {draftId, sourcePlatform: platform === 'macOS' ? 'Windows' : 'macOS', targetPlatform: platform}),
    },
    capability: {
      list_grants: async () => (await call('capability.list_grants')).map((grant: any) => ({id: grant.id, capability: grant.capability, scope: grant.resourceScope, ttl: grant.trust, expiresAt: new Date(grant.expiresAt).toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'})})),
      revoke: (id) => call('capability.revoke', {grantId: id}),
      kill_switch: () => call('capability.kill_switch', {confirmation: 'REVOKE ALL'}),
    },
    audit: {
      query: async () => (await call('audit.query')).entries.map((entry: any) => ({id: entry.id, action: entry.action, timestamp: new Date(entry.at).toLocaleTimeString(), actor: entry.actor, hash: entry.hash})),
      verify_chain: () => call('audit.verify_chain'),
      export_jsonl: () => call('audit.export_jsonl'),
    },
    hotkey: {check_conflicts: async (scope, hotkey) => { const result = await call('hotkey.check_conflicts', {scope, hotkey}); return {conflicts: result.leases.map((lease: any) => `${lease.owner}: ${lease.hotkey}`)}; }},
    theme: {
      get_tokens: async () => { const tokens = await call('theme.get_tokens'); return {light: {...tokens.light, muted: tokens.light.mutedText}, dark: {...tokens.dark, muted: tokens.dark.mutedText}} as any; },
      set_tokens: (tokens: any) => call('theme.set_tokens', {tokens: {light: {...tokens.light, mutedText: tokens.light.muted}, dark: {...tokens.dark, mutedText: tokens.dark.muted}}}),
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
  const closeStudio = async () => { try { await rpc.call('studio.close', undefined); } finally { setConnected(false); } };
  return <div className="studio-shell">
    <aside className="sidebar">
      <div className="sidebar-brand"><span className="brand-mark"><Icon name="workflow" size={16}/></span><span>Sparkflow Studio</span></div>
      <nav className="nav-list" aria-label="Studio views">{nav.map(([id, label, icon]) => <button className={`nav-item ${active === id ? 'active' : ''}`} key={id} onClick={() => setActive(id as ViewId)}><span className="nav-icon"><Icon name={icon} size={18}/></span><span>{label}</span></button>)}</nav>
      <div className="sidebar-footer"><span>Cold path control plane</span><span className="mono">v1 · local session</span></div>
    </aside>
    <main className="main-shell">
      <header className="topbar"><span className="topbar-title">{title}</span><div className="topbar-actions"><span className="connection"><span className={`connection-dot ${connected ? '' : 'offline'}`} />{connected ? 'Connected' : 'Offline'}</span><button className="icon-button" aria-label={dark ? 'Use light theme' : 'Use dark theme'} onClick={() => setDark(value => !value)}><Icon name={dark ? 'sun' : 'moon'} size={17}/></button><button className="icon-button" aria-label="Close Studio" onClick={() => void closeStudio()}><Icon name="close" size={17}/></button></div></header>
      <div className="view-container">
        {active === 'workflow' && <WorkflowCanvasView bridge={bridge} />}
        {active === 'ai' && <AiAuthoringView bridge={bridge} />}
        {active === 'ui' && <UiPreviewView bridge={bridge} />}
        {active === 'governance' && <GovernanceCenterView bridge={bridge} />}
        {active === 'theme' && <ThemeEditorView bridge={bridge} />}
      </div>
    </main>
  </div>;
}

export default App;
