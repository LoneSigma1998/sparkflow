import {useEffect, useMemo, useState} from 'react';
import {createControlPlane, type SparkflowBridge, type SyncConflict, type SyncStatus, type UpdateCandidate} from '../bridge/controlPlane';
import {Icon} from '../components/icons';
import './views.css';

type RpcBridge = Pick<SparkflowBridge, 'call'>;
interface SyncAndUpdatesViewProps { bridge?: RpcBridge }

export function SyncAndUpdatesView({bridge}: SyncAndUpdatesViewProps) {
  const rpc = useMemo(() => bridge ?? createControlPlane(), [bridge]);
  const [status, setStatus] = useState<SyncStatus | null>(null);
  const [conflicts, setConflicts] = useState<SyncConflict[]>([]);
  const [selectedId, setSelectedId] = useState('');
  const [manualJson, setManualJson] = useState('');
  const [channel, setChannel] = useState<'stable' | 'beta'>('stable');
  const [currentVersion, setCurrentVersion] = useState('—');
  const [candidate, setCandidate] = useState<UpdateCandidate | undefined>();
  const [previousVersion, setPreviousVersion] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const selected = conflicts.find((conflict) => conflict.id === selectedId);

  const loadConflicts = async () => {
    const result = await rpc.call('sync.list_conflicts', {});
    setConflicts(result.conflicts);
    setSelectedId((current) => result.conflicts.some((conflict: SyncConflict) => conflict.id === current) ? current : result.conflicts[0]?.id ?? '');
    if (!selectedId && result.conflicts[0]) setManualJson(result.conflicts[0].local_json);
  };
  const loadStatus = async () => setStatus(await rpc.call('sync.status', {}));
  const checkUpdate = async (selectedChannel = channel) => {
    const result = await rpc.call('updater.check', {channel: selectedChannel});
    setCurrentVersion(result.current_version); setCandidate(result.candidate ?? undefined); setPreviousVersion(result.previous_version ?? undefined);
  };
  const load = async () => {
    setError('');
    try { await Promise.all([loadStatus(), loadConflicts()]); await checkUpdate(); }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Unable to load sync and update state'); }
  };
  useEffect(() => { void load(); }, [rpc]);
  useEffect(() => { if (selected) setManualJson(selected.local_json); }, [selectedId]);

  const triggerSync = async () => {
    setBusy(true); setError('');
    try { const result = await rpc.call('sync.trigger_sync', {}); setMessage(`Sync complete. Pushed ${result.pushed}, pulled ${result.pulled}.`); await loadStatus(); }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Sync failed'); }
    finally { setBusy(false); }
  };
  const resolve = async (choice: 'keep_local' | 'keep_remote' | 'manual_merge') => {
    if (!selected) return;
    if (choice === 'manual_merge') {
      try { JSON.parse(manualJson); } catch { setError('Manual merge JSON must be valid JSON.'); return; }
    }
    setBusy(true); setError('');
    try { await rpc.call('sync.resolve_conflict', {conflict_id: selected.id, choice, ...(choice === 'manual_merge' ? {merged_json: manualJson} : {})}); setMessage(`Conflict resolved with ${choice.replace('_', ' ')}.`); await loadConflicts(); await loadStatus(); }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Conflict resolution failed'); }
    finally { setBusy(false); }
  };
  const applyUpdate = async () => {
    if (!candidate) return;
    setBusy(true); setError('');
    try { const result = await rpc.call('updater.stage_and_apply', {version: candidate.version}); if (result.applied) { setError(''); setMessage(result.message); } else { setMessage(''); setError(result.message); } await checkUpdate(channel); }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Update was rejected'); }
    finally { setBusy(false); }
  };
  const rollbackUpdate = async () => {
    setBusy(true); setError('');
    try { const result = await rpc.call('updater.rollback', {}); setMessage(`Rolled back from ${result.rolled_back_from} to ${result.active_version}.`); await checkUpdate(channel); }
    catch (cause) { setError(cause instanceof Error ? cause.message : 'Update rollback failed'); }
    finally { setBusy(false); }
  };

  return <section className="view-stack">
    <div className="view-heading"><div><h1>Sync &amp; Updates</h1><p>Object-level E2EE transport, explicit 3-way conflict resolution, and signed runtime updates.</p></div><div className="heading-actions"><span className="badge"><Icon name="shield" size={13}/> Signed control plane</span></div></div>
    {message && <div className="notice success" role="status">{message}</div>}
    {error && <div className="notice error" role="alert">{error}</div>}
    <div className="sync-grid"><section className="panel sync-status-card"><div className="panel-header"><div><h2>E2EE sync status</h2><p>Only encrypted objects leave this device.</p></div><button className="button primary" disabled={busy || !status?.enabled} onClick={() => void triggerSync()}><Icon name="refresh" size={14}/> Sync now</button></div><div className="panel-body">{status && <dl className="kv"><dt>Transport backend</dt><dd>{status.backend.toUpperCase()} · <span className="mono">{status.endpoint}</span></dd><dt>Pending queue</dt><dd>{status.pending_queue_count} object{status.pending_queue_count === 1 ? '' : 's'}</dd><dt>Conflicts</dt><dd>{conflicts.length}</dd><dt>Recovery key</dt><dd><span className={`badge ${status.recovery_key_configured ? 'success' : 'danger'}`}>{status.recovery_key_configured ? 'Configured' : 'Not configured'}</span></dd></dl>}<div className="notice">Clipboard sync is disabled by default and uses a separate encryption key when explicitly enabled.</div></div></section>
    <section className="panel updater-card"><div className="panel-header"><div><h2>Signature auto-update</h2><p>Ed25519 manifest verification with startup health probe.</p></div><span className="badge accent">Current v{currentVersion}</span></div><div className="panel-body"><div className="channel-switch" role="group" aria-label="Update channel">{(['stable', 'beta'] as const).map((value) => <button className={`mode-button ${channel === value ? 'active' : ''}`} key={value} aria-pressed={channel === value} onClick={() => { setChannel(value); void checkUpdate(value); }}>{value}</button>)}</div>{candidate ? <div className="update-candidate"><div><strong>v{candidate.version}</strong><span>{candidate.release_notes}</span></div><div className="update-meta"><span>Ed25519 key <code>{candidate.signer_key_id}</code></span><span>SHA-256 <code>{candidate.sha256}</code></span></div><div className="confirm-actions"><button className="button primary" disabled={busy} onClick={() => void applyUpdate()}><Icon name="download" size={14}/> Apply update</button></div></div> : <div className="notice success">You are up to date on the {channel} channel.</div>}{previousVersion && <button className="button" disabled={busy} onClick={() => void rollbackUpdate()}>Rollback previous</button>}<button className="button ghost" onClick={() => void checkUpdate(channel)}>Check for updates</button></div></section></div>
    <section className="panel conflict-panel"><div className="panel-header"><div><h2>3-way conflict resolver</h2><p>Compare the verified Base, Local, and Remote object snapshots before choosing a winner.</p></div><span className="badge">{conflicts.length} remaining</span></div><div className="panel-body conflict-layout"><div className="conflict-list">{conflicts.map((conflict) => <button className={`conflict-item ${selectedId === conflict.id ? 'active' : ''}`} key={conflict.id} onClick={() => { setSelectedId(conflict.id); setManualJson(conflict.local_json); }}><strong>{conflict.object_id}</strong><span>{conflict.kind} · {conflict.local_device} / {conflict.remote_device}</span></button>)}{!conflicts.length && <div className="empty">No unresolved conflicts.</div>}</div>{selected ? <div className="conflict-editor"><div className="three-way"><div><strong>Base</strong><pre>{selected.base_json}</pre></div><div><strong>Local</strong><pre>{selected.local_json}</pre></div><div><strong>Remote</strong><pre>{selected.remote_json}</pre></div></div><label className="label">Manual merge JSON<textarea aria-label="Manual merge JSON" className="textarea merge-editor" value={manualJson} onChange={(event) => setManualJson(event.target.value)} /></label><div className="confirm-actions"><button className="button" disabled={busy} onClick={() => void resolve('keep_local')}>Keep Local</button><button className="button" disabled={busy} onClick={() => void resolve('keep_remote')}>Keep Remote</button><button className="button primary" disabled={busy} onClick={() => void resolve('manual_merge')}>Save Manual Merge</button></div></div> : <div className="empty">Select a conflict to inspect its three-way diff.</div>}</div></section>
  </section>;
}
