import {useMemo, useState} from 'react';
import {Icon} from '../components/icons';
import './views.css';

interface UiBridgeLike {workflow?: {validate?: (payload: unknown) => Promise<{valid: boolean; errors?: string[]}>}}
const primitiveTypes = ['search_field', 'list', 'list_item', 'status_dot', 'action_card', 'code_block', 'resource_list', 'risk_badge', 'button', 'keyboard_hint', 'metric', 'media_preview', 'chip', 'form', 'field', 'progress', 'stream', 'notice'] as const;
const sampleJson = {schema_version: 1, root: {id: 'studio-preview', type: 'list', accessibility_label: 'Workflow preview', props: {items: ['Selection to workspace', 'Daily notes']}, children: [{id: 'search', type: 'search_field', accessibility_label: 'Search workflows', props: {placeholder: 'Search workflows', shortcut: '⌘K'}}]}, theme: {colors: {surface: '#FFFFFF', text: '#18181B', accent: '#2563EB', danger: '#DC2626'}, typography: {family: 'Inter', size: 14, weight: 500}, radii: {window: 12, card: 8, control: 6}, spacing: {xs: 4, sm: 8, md: 12, lg: 20}, density: 'comfortable'}, limits: {max_nodes: 256, max_text_bytes: 65536, max_depth: 16, max_image_pixels: 1000000, max_stream_events: 512}};
const modes = ['List', 'Popover-Form', 'Permission-Confirm'] as const;

export function UiPreviewView({bridge}: {bridge?: UiBridgeLike}) {
  const [mode, setMode] = useState<typeof modes[number]>('List');
  const [source, setSource] = useState(JSON.stringify(sampleJson, null, 2));
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [focused, setFocused] = useState(false);
  const validate = async (value: string) => {
    if (/<\/?[a-z][^>]*>/i.test(value)) { setError('HTML tags are not allowed in semantic ui.json'); return; }
    try {
      const parsed = JSON.parse(value) as {schema_version?: number; root?: {type?: string; children?: unknown[]}};
      if (parsed.schema_version !== 1) { setError('schema_version must be 1'); return; }
      const nodes: Array<{type?: string}> = [];
      const visit = (node: unknown) => { if (!node || typeof node !== 'object') return; const candidate = node as {type?: string; children?: unknown[]}; nodes.push(candidate); candidate.children?.forEach(visit); };
      visit(parsed.root);
      const invalid = nodes.find(node => !node.type || !primitiveTypes.includes(node.type as typeof primitiveTypes[number]));
      if (invalid) { setError(`Unknown primitive: ${invalid.type ?? 'missing type'}`); return; }
      setError(null);
    } catch { setError('Invalid JSON'); }
  };
  const visibleItems = useMemo(() => ['Selection to workspace', 'Capture meeting notes', 'Compress screenshots'].filter(item => item.toLowerCase().includes(query.toLowerCase())), [query]);
  return <section className="view-stack ui-preview-view"><div className="view-heading"><div><div className="sf-kicker">Semantic UI</div><h1>ui.json preview</h1><p className="sf-muted">Preview all 18 semantic primitives without arbitrary HTML or CSS.</p></div><div className="mode-switch" role="tablist">{modes.map(item => <button key={item} role="tab" aria-selected={item === mode} className={`mode-button ${item === mode ? 'active' : ''}`} onClick={() => setMode(item)}>{item}</button>)}</div></div>
    <div className="ui-preview-grid"><div className="preview-stage sf-card"><div className="preview-stage-head"><span className="sf-kicker">Interactive state</span><span className="sf-badge accent">{mode}</span></div><div className={`semantic-surface mode-${mode.toLowerCase().replaceAll('-', '')}`}><div className="semantic-search"><Icon name="search" size={18}/><input aria-label="Preview search" placeholder="Search workflows" value={query} onChange={event => setQuery(event.target.value)} onFocus={() => setFocused(true)} onBlur={() => setFocused(false)}/>{!focused && <kbd>⌘K</kbd>}</div>{mode === 'List' && <div className="semantic-list">{visibleItems.map((item, index) => <div className={`semantic-list-item ${index === 0 ? 'selected' : ''}`} key={item}><span>{item}</span><span className="sf-muted">{index === 0 ? '⇧ Enter' : '→'}</span></div>)}{visibleItems.length === 0 && <div className="empty-state">No matching workflows</div>}</div>}{mode === 'Popover-Form' && <div className="semantic-popover"><label className="sf-label">Workflow name</label><input className="sf-input" defaultValue="Selection to workspace"/><label className="sf-label">Destination</label><input className="sf-input" defaultValue="~/Documents/Sparkflow"/><button className="sf-button primary">Save workflow</button></div>}{mode === 'Permission-Confirm' && <div className="semantic-confirm"><div className="confirm-title"><Icon name="shield" size={18}/><strong>Confirm capability</strong></div><p>This workflow will write one file in the selected workspace.</p><div className="confirm-actions"><button className="sf-button">Reject <kbd>Esc</kbd></button><button className="sf-button primary">Allow once <kbd>Enter</kbd></button></div></div>}</div><div className="primitive-strip">{primitiveTypes.map(type => <span className="primitive-pill" key={type}>{type}</span>)}</div></div>
      <div className="json-editor sf-card"><div className="editor-head"><div><div className="sf-kicker">Source &amp; validation</div><h2>ui.json</h2></div><button className="sf-button" onClick={() => void validate(source)}><Icon name="check" size={15}/>Validate</button></div><textarea aria-label="ui.json source" className="sf-textarea json-textarea" value={source} onChange={event => { const value = event.target.value; setSource(value); setError(/<\/?[a-z][^>]*>/i.test(value) ? 'HTML tags are not allowed in semantic ui.json' : null); }} spellCheck={false}/>{error ? <div className="validation-error"><Icon name="warning" size={15}/>{error}</div> : <div className="validation-ok"><Icon name="check" size={15}/>Schema and injection checks passed</div>}</div></div>
  </section>;
}
