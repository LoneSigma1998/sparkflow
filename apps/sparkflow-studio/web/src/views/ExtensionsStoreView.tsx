import {useEffect, useMemo, useState} from 'react';
import {createControlPlane, type SparkflowBridge, type StorePackage, type StorePreview} from '../bridge/controlPlane';
import {Icon} from '../components/icons';
import './views.css';

type RpcBridge = Pick<SparkflowBridge, 'call'>;
interface ExtensionsStoreViewProps { bridge?: RpcBridge }
const sourceKinds = ['all', 'official', 'git', 'static'] as const;

export function ExtensionsStoreView({bridge}: ExtensionsStoreViewProps) {
  const rpc = useMemo(() => bridge ?? createControlPlane(), [bridge]);
  const [packages, setPackages] = useState<StorePackage[]>([]);
  const [sources, setSources] = useState<Array<{id: string; name: string; kind: string; url: string; enabled: boolean}>>([]);
  const [query, setQuery] = useState('');
  const [sourceKind, setSourceKind] = useState<(typeof sourceKinds)[number]>('all');
  const [preview, setPreview] = useState<StorePreview | null>(null);
  const [approval, setApproval] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const load = async () => {
    setError('');
    try {
      const sourceResult = await rpc.call('store.list_sources', {});
      setSources(sourceResult.sources);
      const source = sourceResult.sources.find((item: {kind: string}) => item.kind === sourceKind);
      const result = await rpc.call('store.search', {query: query || undefined, source_id: source?.id});
      setPackages(result.packages);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Unable to load extension catalog');
    }
  };
  useEffect(() => { void load(); }, [rpc, query, sourceKind]);

  const startUpgrade = async (item: StorePackage) => {
    setBusy(true); setError(''); setMessage(''); setApproval(false);
    try {
      const result = await rpc.call('store.preview_upgrade', {package_id: item.id, target_version: item.version});
      setPreview(result);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Unable to preview upgrade');
    } finally { setBusy(false); }
  };
  const install = async () => {
    if (!preview) return;
    setBusy(true); setError('');
    try {
      await rpc.call('store.install', {package_id: preview.package_id, version: preview.to_version, expected_workflow_hash: preview.to_workflow_hash, expected_dependency_lock_hash: preview.to_dependency_lock_hash, ...(preview.requires_reapproval ? {reapproved_by_user: approval} : {})});
      setMessage(`Installed ${preview.package_id} ${preview.to_version}.`); setPreview(null); setApproval(false); await load();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Installation was rejected');
    } finally { setBusy(false); }
  };
  const rollback = async (item: StorePackage) => {
    setBusy(true); setError('');
    try { const result = await rpc.call('store.rollback', {package_id: item.id}); setMessage(`Rolled back ${item.name} to ${result.active_version}.`); await load(); }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Rollback was rejected'); }
    finally { setBusy(false); }
  };

  return <section className="view-stack">
    <div className="view-heading"><div><h1>Extensions Store</h1><p>Signed packages, independent entitlement checks, and explicit privilege review.</p></div><div className="heading-actions"><span className="badge"><Icon name="shield" size={13}/> Ed25519 trust boundary</span></div></div>
    <div className="panel store-toolbar"><div className="store-source-tabs" aria-label="Extension sources">{sourceKinds.map((kind) => <button className={`mode-button ${sourceKind === kind ? 'active' : ''}`} aria-pressed={sourceKind === kind} key={kind} onClick={() => setSourceKind(kind)}>{kind === 'all' ? 'All sources' : kind[0].toUpperCase() + kind.slice(1)}</button>)}</div><label className="store-search"><Icon name="search" size={16}/><input aria-label="Search extensions" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search extensions" /></label></div>
    <div className="store-source-note">{sources.map((source) => <span className={`badge ${source.enabled ? '' : 'faint'}`} key={source.id}>{source.name} · {source.kind}{source.enabled ? '' : ' · disabled'}</span>)}</div>
    {message && <div className="notice success" role="status">{message}</div>}
    {error && <div className="notice error" role="alert">{error}</div>}
    {preview && <div className={`panel privilege-card ${preview.escalated ? 'escalated' : ''}`} role="alert"><div className="card-heading"><div><span className="badge danger">Privilege Escalation Diff</span><h2>Review {preview.from_version ?? 'new'} → {preview.to_version}</h2></div><button className="button ghost" onClick={() => setPreview(null)}>Dismiss</button></div>{preview.escalated ? <><p className="muted">This upgrade changes the signed capability declaration. Re-approval is required before the bridge will install it.</p><div className="diff-columns"><div><strong>Added capabilities</strong>{preview.added_capabilities.map((value) => <code key={value}>{value}</code>)}</div><div><strong>Added resources</strong>{preview.added_resources.map((value) => <code key={value}>{value}</code>)}</div><div><strong>Effect level changes</strong>{preview.elevated_effects.map((value) => <code key={value.capability}>{value.capability}: {value.from} → {value.to}</code>)}</div></div><label className="approval-check"><input type="checkbox" checked={approval} onChange={(event) => setApproval(event.target.checked)} /> I reviewed this privilege escalation and approve the upgrade (<span className="mono">reapproved_by_user</span>).</label></> : <p className="muted">No new capabilities, resources, or effect changes were detected.</p>}<div className="confirm-actions"><button className="button primary" disabled={busy || (preview.requires_reapproval && !approval)} onClick={() => void install()}>{busy ? 'Installing…' : 'Confirm upgrade'}</button></div></div>}
    <div className="store-list">{packages.map((item) => <article className="panel store-card" key={`${item.id}@${item.version}`}><div className="store-card-main"><div className="store-card-title"><h2>{item.name}</h2><span className="mono">v{item.version}</span></div><p>{item.description}</p><div className="row-meta"><span className={`badge ${item.verified ? 'success' : 'danger'}`}>{item.verified ? 'Ed25519 verified' : 'Signature unverified'}</span><span className="badge accent">License: {item.entitlement_product ?? 'local'}</span><span className={`badge ${item.entitlement_active ? 'success' : 'danger'}`}>Entitlement {item.entitlement_active ? 'active' : 'inactive'}</span><span className="badge">Publisher {item.publisher_id}</span></div><div className="capability-summary">{item.capabilities.map((capability) => <span key={capability.name} className="badge">{capability.name} · {capability.effect}</span>)}</div></div><div className="store-card-actions">{item.installed_version ? <span className="installed-state"><Icon name="check" size={14}/> Installed v{item.installed_version}</span> : <span className="muted">Not installed</span>}<button className="button primary" disabled={busy || item.version === item.installed_version} onClick={() => void startUpgrade(item)}>{item.installed_version ? 'Upgrade' : 'Install'}</button>{item.rollback_version && <button className="button" disabled={busy} onClick={() => void rollback(item)}>Rollback</button>}</div></article>)}{!packages.length && <div className="empty">No extensions match this source and search.</div>}</div>
  </section>;
}
