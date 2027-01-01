import {useState} from 'react';
import {Icon} from '../components/icons';
import './views.css';

type Stage = 'Draft' | 'TypeCheck' | 'Permission Review' | 'Dry-Run Simulated' | 'Local Install';
type Provider = 'OpenAI (BYOK)' | 'Anthropic (BYOK)' | 'Gemini (BYOK)' | 'Ollama (local)';
interface AiBridgeLike {ai?: {draft?: (input: {prompt: string; provider: Provider; platform: string}) => Promise<any>; typecheck?: () => Promise<any>; permission_diff?: () => Promise<any>; simulate?: () => Promise<any>; install?: (approved?: boolean) => Promise<any>; rewrite_platform?: (platform: string) => Promise<any>}}
const stages: Stage[] = ['Draft', 'TypeCheck', 'Permission Review', 'Dry-Run Simulated', 'Local Install'];

export function AiAuthoringView({bridge}: {bridge?: AiBridgeLike}) {
  const [prompt, setPrompt] = useState('Create a workflow that formats the selected text and saves a dated copy in my workspace.');
  const [provider, setProvider] = useState<Provider>('Ollama (local)');
  const [platform, setPlatform] = useState<'macOS' | 'Windows'>('macOS');
  const [stage, setStage] = useState(-1);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState('Describe the desired workflow to begin.');
  const [approved, setApproved] = useState(false);
  const [permissionDiff, setPermissionDiff] = useState<any[]>([]);
  const [simulation, setSimulation] = useState<any>(null);
  const [rewrite, setRewrite] = useState<any>(null);
  const advance = async () => {
    if (busy || stage >= 4) return;
    const index = stage + 1;
    if (index === 4 && !approved) { setStatus('Review the permission diff and approve local installation first.'); return; }
    setBusy(true);
    try {
      if (index === 0) await bridge?.ai?.draft?.({prompt, provider, platform});
      if (index === 1) await bridge?.ai?.typecheck?.();
      if (index === 2) { const result = await bridge?.ai?.permission_diff?.(); setPermissionDiff(result?.capabilities ?? []); }
      if (index === 3) { const result = await bridge?.ai?.simulate?.(); setSimulation(result); }
      if (index === 4) await bridge?.ai?.install?.(true);
      setStage(index); setStatus(`${stages[index]} complete.`);
    } catch { setStatus('Step failed closed. No side effects were performed.'); }
    finally { setBusy(false); }
  };
  const rewritePlatform = async (target: 'macOS' | 'Windows') => { if (stage < 0) { setStatus('Create a draft before rewriting platforms.'); return; } setPlatform(target); try { const result = await bridge?.ai?.rewrite_platform?.(target); setRewrite(result); setStage(0); setApproved(false); setPermissionDiff([]); setSimulation(null); setStatus('Platform rewrite complete. Draft review restarted.'); } catch { setStatus('Platform rewrite failed closed.'); } };
  return <section className="view-stack ai-view"><div className="view-heading"><div><div className="sf-kicker">AI Authoring</div><h1>Custom workflow workshop</h1><p className="sf-muted">Generate a workflow through an explicit safety state machine.</p></div><span className="sf-badge accent"><Icon name="spark" size={14}/>Local-first authoring</span></div>
    <div className="ai-grid"><div className="ai-main sf-card"><div className="field-row"><label><span className="sf-label">Provider</span><select className="sf-select" value={provider} onChange={event => setProvider(event.target.value as Provider)}><option>OpenAI (BYOK)</option><option>Anthropic (BYOK)</option><option>Gemini (BYOK)</option><option>Ollama (local)</option></select></label><label><span className="sf-label">Target platform</span><select className="sf-select" value={platform} onChange={event => setPlatform(event.target.value as 'macOS' | 'Windows')}><option>macOS</option><option>Windows</option></select></label></div><label><span className="sf-label">Workflow intent</span><textarea className="sf-textarea prompt-input" value={prompt} onChange={event => setPrompt(event.target.value)} /></label><div className="stage-stepper">{stages.map((name, index) => <div className={`stage-step ${index <= stage ? 'complete' : ''} ${index === stage + 1 && stage < 4 ? 'current' : ''}`} key={name}><span className="stage-index">{index < stage ? <Icon name="check" size={13}/> : index + 1}</span><span>{name}</span>{index < stages.length - 1 && <span className="stage-line"/>}</div>)}</div><label className="approval-check"><input type="checkbox" checked={approved} onChange={event => setApproved(event.target.checked)} />I reviewed the permission diff and approve local installation</label><div className="stage-footer"><span className="sf-muted">{status}</span><button className="sf-button primary" disabled={busy || stage >= 4 || (stage === 3 && !approved)} onClick={() => void advance()}>{busy ? 'Working…' : stage === 3 ? 'Install locally' : stages[Math.min(stage + 1, 4)]}<Icon name="chevron" size={14}/></button></div></div>
      <aside className="ai-side"><div className="sf-card permission-card"><div className="card-heading"><div><div className="sf-kicker">Permission diff</div><h2>Review before install</h2></div><span className="sf-badge">{permissionDiff.length} changes</span></div>{permissionDiff.length === 0 ? <div className="empty-state">Run TypeCheck then Permission Review to load the diff.</div> : permissionDiff.map((item) => <div className="permission-item" key={item.capability}><div className="permission-name"><Icon name="shield" size={15}/><strong>{item.capability}</strong></div><div className="permission-scope">{item.resources?.join(', ')}</div><div className="permission-meta"><span className="sf-badge accent">{item.effect}</span><span className="sf-muted">{item.requires_confirmation ? 'Confirmation required' : 'No confirmation'}</span></div></div>)}{simulation && <div className="simulation-result"><div className="sf-kicker">Simulation steps</div>{simulation.steps?.map((step: any) => <div className="list-row" key={step.node_id}><span>{step.node_id}</span><span className="sf-badge success">{step.status}</span></div>)}{simulation.warnings?.map((warning: string) => <div className="notice" key={warning}>{warning}</div>)}</div>}</div><div className="sf-card rewrite-card"><div className="card-heading"><div><div className="sf-kicker">Platform rewrite</div><h2>Portable command map</h2></div><Icon name="refresh" size={16}/></div><div className="platform-compare"><div><span className="platform-name">macOS</span><code>open -a TextEdit</code><code>~/Documents</code></div><span className="compare-arrow">→</span><div><span className="platform-name">Windows</span><code>start notepad.exe</code><code>%USERPROFILE%\Documents</code></div></div><div className="rewrite-actions"><button className={`sf-button ${platform === 'macOS' ? 'primary' : ''}`} onClick={() => void rewritePlatform('macOS')}>Use macOS</button><button className={`sf-button ${platform === 'Windows' ? 'primary' : ''}`} onClick={() => void rewritePlatform('Windows')}>Use Windows</button></div>{rewrite?.changes?.map((change: string) => <div className="notice" key={change}>{change}</div>)}</div></aside></div>
  </section>;
}
