import {useMemo, useState} from 'react';
import {Icon} from '../components/icons';
import './views.css';

interface UiBridgeLike {workflow?: {validate?: (payload: unknown) => Promise<{valid: boolean; errors?: string[]}>}}
const primitiveTypes = ['search_field', 'list', 'list_item', 'status_dot', 'action_card', 'code_block', 'resource_list', 'risk_badge', 'button', 'keyboard_hint', 'metric', 'media_preview', 'chip', 'form', 'field', 'progress', 'stream', 'notice'] as const;
const sampleJson = {schema_version: 1, root: {id: 'studio-preview', type: 'list', accessibility_label: 'Workflow preview', props: {items: ['Selection to workspace', 'Daily notes']}, children: [{id: 'search', type: 'search_field', accessibility_label: 'Search workflows', props: {placeholder: 'Search workflows', shortcut: '⌘K'}}]}, theme: {colors: {surface: '#FFFFFF', text: '#18181B', accent: '#2563EB', danger: '#DC2626'}, typography: {family: 'Inter', size: 14, weight: 500}, radii: {window: 12, card: 8, control: 6}, spacing: {xs: 4, sm: 8, md: 12, lg: 20}, density: 'comfortable'}, limits: {max_nodes: 256, max_text_bytes: 65536, max_depth: 16, max_image_pixels: 1000000, max_stream_events: 512}};
const modes = ['List', 'Popover-Form', 'Permission-Confirm'] as const;
const limitBounds: Record<string, [number, number]> = {max_nodes: [1, 10000], max_text_bytes: [1, 1048576], max_depth: [1, 64], max_image_pixels: [1, 50000000], max_stream_events: [1, 65536]};
const propFields = ['placeholder', 'query', 'shortcut', 'items', 'selected_index', 'empty_label', 'title', 'subtitle', 'status', 'state', 'summary', 'risk', 'reason', 'language', 'code', 'line_numbers', 'resources', 'level', 'text', 'action', 'label', 'kind', 'disabled', 'keys', 'value', 'unit', 'trend', 'source', 'alt', 'alt_text', 'width', 'height', 'tone', 'removable', 'field_ids', 'submit_label', 'name', 'input_type', 'required', 'indeterminate', 'lines', 'done', 'body', 'selection_mode', 'mime_type', 'cancel_action', 'options', 'error', 'message'];

export function UiPreviewView({bridge}: {bridge?: UiBridgeLike}) {
  const [mode, setMode] = useState<typeof modes[number]>('List');
  const [source, setSource] = useState(JSON.stringify(sampleJson, null, 2));
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [focused, setFocused] = useState(false);
  const validate = async (value: string) => {
    if (/<\/?[a-z][^>]*>/i.test(value)) { setError('HTML tags are not allowed in semantic ui.json'); return; }
    try {
      const parsed = JSON.parse(value) as Record<string, unknown>;
      const rejectUnknown = (object: Record<string, unknown>, allowed: string[]) => Object.keys(object).find((key) => !allowed.includes(key));
      const topUnknown = rejectUnknown(parsed, ['schema_version', 'root', 'theme', 'limits', 'capabilities']);
      if (topUnknown) { setError(`Unknown ui.json field: ${topUnknown}`); return; }
      if (parsed.schema_version !== 1) { setError('schema_version must be 1'); return; }
      const limits = parsed.limits as Record<string, unknown> | undefined;
      const requiredLimits = Object.keys(limitBounds);
      if (!limits || rejectUnknown(limits, requiredLimits) || requiredLimits.some((key) => typeof limits[key] !== 'number' || !Number.isInteger(limits[key]) || limits[key] < limitBounds[key][0] || limits[key] > limitBounds[key][1])) { setError('limits values are out of bounds'); return; }
      const theme = parsed.theme as Record<string, any> | undefined;
      const colors = theme?.colors as Record<string, unknown> | undefined;
      if (!theme || rejectUnknown(theme, ['colors', 'typography', 'radii', 'spacing', 'density']) || !theme.typography || !theme.radii || !theme.spacing || theme.density === undefined) { setError('theme has unknown or missing fields'); return; }
      if (!colors || rejectUnknown(colors, ['surface', 'text', 'accent', 'danger']) || ['surface', 'text', 'accent', 'danger'].some((key) => typeof colors[key] !== 'string' || !/^#[0-9A-Fa-f]{6}$/.test(colors[key] as string))) { setError('Color tokens must be six-digit hex values'); return; }
      const typography = theme.typography as Record<string, unknown>;
      const typographySize = typography.size;
      const typographyWeight = typography.weight;
      if (rejectUnknown(typography, ['family', 'size', 'weight']) || typeof typography.family !== 'string' || typeof typographySize !== 'number' || typographySize < 8 || typographySize > 32 || typeof typographyWeight !== 'number' || !Number.isInteger(typographyWeight) || typographyWeight < 300 || typographyWeight > 800) { setError('typography tokens are invalid'); return; }
      const radii = theme.radii as Record<string, unknown>;
      const spacing = theme.spacing as Record<string, unknown>;
      if (rejectUnknown(radii, ['window', 'card', 'control']) || Object.values(radii).some((item) => typeof item !== 'number' || item < 0 || item > 32) || rejectUnknown(spacing, ['xs', 'sm', 'md', 'lg']) || Object.values(spacing).some((item) => typeof item !== 'number' || item < 0 || item > 128) || !['compact', 'comfortable', 'spacious'].includes(theme.density)) { setError('theme geometry or density is invalid'); return; }
      const nodes: Array<Record<string, unknown>> = [];
      const visit = (node: unknown) => { if (!node || typeof node !== 'object') throw new Error('Node must be an object'); const candidate = node as Record<string, unknown>; const unknown = rejectUnknown(candidate, ['id', 'type', 'accessibility_label', 'props', 'children']); if (unknown) throw new Error(`Unknown node field: ${unknown}`); if (typeof candidate.id !== 'string' || typeof candidate.type !== 'string' || typeof candidate.accessibility_label !== 'string' || !candidate.props || typeof candidate.props !== 'object') throw new Error('Node id, type, label and props are required'); const propsUnknown = rejectUnknown(candidate.props as Record<string, unknown>, propFields); if (propsUnknown) throw new Error(`Unknown props field: ${propsUnknown}`); nodes.push(candidate); if (!primitiveTypes.includes(candidate.type as typeof primitiveTypes[number])) throw new Error(`Unknown primitive: ${String(candidate.type)}`); if (candidate.children) { if (!Array.isArray(candidate.children)) throw new Error('children must be an array'); candidate.children.forEach(visit); } };
      visit(parsed.root);
      if (!nodes.length) { setError('root node is required'); return; }
      setError(null);
    } catch (reason) { setError(reason instanceof Error ? reason.message : 'Invalid JSON'); }
  };
  const visibleItems = useMemo(() => ['Selection to workspace', 'Capture meeting notes', 'Compress screenshots'].filter(item => item.toLowerCase().includes(query.toLowerCase())), [query]);
  return <section className="view-stack ui-preview-view"><div className="view-heading"><div><div className="sf-kicker">Semantic UI</div><h1>ui.json preview</h1><p className="sf-muted">Preview all 18 semantic primitives without arbitrary HTML or CSS.</p></div><div className="mode-switch" role="tablist">{modes.map(item => <button key={item} role="tab" aria-selected={item === mode} className={`mode-button ${item === mode ? 'active' : ''}`} onClick={() => setMode(item)}>{item}</button>)}</div></div>
    <div className="ui-preview-grid"><div className="preview-stage sf-card"><div className="preview-stage-head"><span className="sf-kicker">Interactive state</span><span className="sf-badge accent">{mode}</span></div><div className={`semantic-surface mode-${mode.toLowerCase().replaceAll('-', '')}`}><div className="semantic-search"><Icon name="search" size={18}/><input aria-label="Preview search" placeholder="Search workflows" value={query} onChange={event => setQuery(event.target.value)} onFocus={() => setFocused(true)} onBlur={() => setFocused(false)}/>{!focused && <kbd>⌘K</kbd>}</div>{mode === 'List' && <div className="semantic-list">{visibleItems.map((item, index) => <div className={`semantic-list-item ${index === 0 ? 'selected' : ''}`} key={item}><span>{item}</span><span className="sf-muted">{index === 0 ? '⇧ Enter' : '→'}</span></div>)}{visibleItems.length === 0 && <div className="empty-state">No matching workflows</div>}</div>}{mode === 'Popover-Form' && <div className="semantic-popover"><label className="sf-label">Workflow name</label><input className="sf-input" defaultValue="Selection to workspace"/><label className="sf-label">Destination</label><input className="sf-input" defaultValue="~/Documents/Sparkflow"/><button className="sf-button primary">Save workflow</button></div>}{mode === 'Permission-Confirm' && <div className="semantic-confirm"><div className="confirm-title"><Icon name="shield" size={18}/><strong>Confirm capability</strong></div><p>This workflow will write one file in the selected workspace.</p><div className="confirm-actions"><button className="sf-button">Reject <kbd>Esc</kbd></button><button className="sf-button primary">Allow once <kbd>Enter</kbd></button></div></div>}</div><div className="primitive-strip">{primitiveTypes.map(type => <span className="primitive-pill" key={type}>{type}</span>)}</div></div>
      <div className="json-editor sf-card"><div className="editor-head"><div><div className="sf-kicker">Source &amp; validation</div><h2>ui.json</h2></div><button className="sf-button" onClick={() => void validate(source)}><Icon name="check" size={15}/>Validate</button></div><textarea aria-label="ui.json source" className="sf-textarea json-textarea" value={source} onChange={event => { const value = event.target.value; setSource(value); setError(/<\/?[a-z][^>]*>/i.test(value) ? 'HTML tags are not allowed in semantic ui.json' : null); }} spellCheck={false}/>{error ? <div className="validation-error"><Icon name="warning" size={15}/>{error}</div> : <div className="validation-ok"><Icon name="check" size={15}/>Schema and injection checks passed</div>}</div></div>
  </section>;
}
