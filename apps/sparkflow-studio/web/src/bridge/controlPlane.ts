/** Strict snake_case control-plane contract and stateful offline implementation. */
export type Platform = 'macos' | 'windows';
export type WorkflowEffect = 'pure' | 'reversible' | 'compensable' | 'irreversible';
export type AiStage = 'Draft' | 'TypeCheck' | 'PermissionReview' | 'Simulated' | 'LocalInstall';
export interface WorkflowSummary { id: string; name: string; description: string; content_hash: string; updated_at_ms: number }
export interface WorkflowGetResult { id: string; workflow_toml: string; layout_json: string; content_hash: string }
export interface WorkflowSaveResult { id: string; content_hash: string; valid: true }
export interface WorkflowValidateResult { valid: boolean; content_hash?: string; errors: string[] }
export interface WorkflowStep { node_id: string; kind: string; effect: WorkflowEffect; required_capabilities: string[]; status: string }
export interface WorkflowSimulateResult { content_hash: string; steps: WorkflowStep[]; required_permissions: string[]; warnings: string[] }
export interface WorkflowExecutionEvent { sequence: number; node_id?: string; status: string; duration_ms?: number; message?: string }
export interface WorkflowExecuteResult { execution_id: string; outcome: string; events: WorkflowExecutionEvent[]; audit_hash?: string }
export interface AiDraftResult { draft_id: string; stage: 'Draft'; workflow_toml: string; layout_json: string; ui_json?: string; summary: string }
export interface AiTypecheckResult { draft_id: string; stage: 'TypeCheck'; valid: true; canonical_hash: string; workflow_id: string }
export interface PermissionCapability { capability: string; resources: string[]; effect: WorkflowEffect; requires_confirmation: boolean }
export interface AiPermissionDiffResult { draft_id: string; stage: 'PermissionReview'; canonical_hash: string; capabilities: PermissionCapability[]; highest_effect: WorkflowEffect; requires_confirmation: boolean }
export interface AiSimulateResult { draft_id: string; stage: 'Simulated'; canonical_hash: string; steps: WorkflowStep[]; warnings: string[] }
export interface AiInstallResult { draft_id: string; stage: 'LocalInstall'; workflow_id: string; canonical_hash: string; installed_at_unix_ms: number }
export interface RewritePermissionDiff { canonical_hash: string; capabilities: string[]; capabilities_added: string[]; added_capabilities: string[]; resources: Array<{kind: string; resource: string; operation?: string}>; sensitive_resources: string[]; sensitive_resource_warnings: string[]; highest_risk: WorkflowEffect; requires_runtime_confirmation: boolean; approved_by_user: boolean }
export interface AiRewriteResult { workflow_toml: string; layout_json: string; changes: string[]; permission_diff: RewritePermissionDiff; warnings: string[] }
export interface Grant { id: string; capability: string; resources: string[]; kind: 'Scoped Trust' | 'Session TTL'; workflow_hash: string; signer: string; policy_version: string; expires_at?: number }
export interface GrantListResult { grants: Grant[]; kill_switch_active: boolean }
export interface AuditEntry { id: string; timestamp_ms: number; actor: string; action: string; resource: string; outcome: string; hash: string }
export interface AuditQueryResult { entries: AuditEntry[]; chain_valid: boolean }
export interface ColorToken { value: string }
export interface ThemeTokens {
  colors: { surface: ColorToken; surface_subtle: ColorToken; text: ColorToken; text_muted: ColorToken; accent: ColorToken; risk: ColorToken; success: ColorToken; border: ColorToken };
  typography: { family: string; body_size: number; caption_size: number; heading_size: number; body_weight: 'regular' | 'medium' | 'semibold' | 'bold'; heading_weight: 'regular' | 'medium' | 'semibold' | 'bold' };
  radii: { window: number; card: number; control: number };
  spacing: { x_small: number; small: number; medium: number; large: number; x_large: number };
  density: 'compact' | 'comfortable';
}
export interface ThemeGetResult { mode: 'light' | 'dark'; tokens: ThemeTokens }
export interface ThemeSetResult { saved: true; mode: 'light' | 'dark'; tokens: ThemeTokens }
export interface HotkeyLease { lease_id: string; scope: string; hotkey: string; owner: string }
export interface HotkeyListResult { leases: HotkeyLease[] }
export interface HotkeyConflictResult { has_conflicts: boolean; conflicts: HotkeyLease[] }
export interface StoreCapability { name: string; resources: string[]; effect: WorkflowEffect }
export interface StorePackage { id: string; name: string; version: string; installed_version?: string | null; publisher_id: string; signer_key_id: string; verified: boolean; description: string; capabilities: StoreCapability[]; entitlement_product?: string | null; entitlement_active: boolean; rollback_version?: string | null }
export interface StorePreview { package_id: string; from_version?: string | null; to_version: string; to_workflow_hash: string; to_dependency_lock_hash: string; escalated: boolean; added_capabilities: string[]; added_resources: string[]; elevated_effects: Array<{capability: string; from: WorkflowEffect; to: WorkflowEffect}>; requires_reapproval: boolean }
export interface SyncConflict { id: string; object_id: string; kind: string; base_json: string; local_json: string; remote_json: string; local_device: string; remote_device: string; created_at_ms: number }
export interface SyncStatus { enabled: boolean; backend: 'git' | 'webdav' | 's3'; endpoint: string; clipboard_sync_enabled: boolean; last_sync_ms?: number | null; pending_queue_count: number; conflict_count: number; recovery_key_configured: boolean }
export interface UpdateCandidate { version: string; published_at_ms: number; signer_key_id: string; sha256: string; release_notes: string }

export interface UiRpcMap {
  'workflow.list': { params: { query?: string }; result: { workflows: WorkflowSummary[] } };
  'workflow.get': { params: { id: string }; result: WorkflowGetResult };
  'workflow.save': { params: { id: string; workflow_toml: string; layout_json: string }; result: WorkflowSaveResult };
  'workflow.validate': { params: { workflow_toml: string; layout_json: string }; result: WorkflowValidateResult };
  'workflow.simulate': { params: { id?: string; workflow_toml?: string; layout_json?: string; inputs?: Record<string, unknown> }; result: WorkflowSimulateResult };
  'workflow.execute': { params: { id?: string; workflow_toml?: string; layout_json?: string; inputs?: Record<string, unknown>; dry_run?: boolean }; result: WorkflowExecuteResult };
  'workflow.cancel': { params: { execution_id: string; reason?: string }; result: { execution_id: string; cancelled: boolean } };
  'ai.draft': { params: { prompt: string; provider?: string; model?: string; target_platform?: Platform; context?: string }; result: AiDraftResult };
  'ai.typecheck': { params: { draft_id: string }; result: AiTypecheckResult };
  'ai.permission_diff': { params: { draft_id: string }; result: AiPermissionDiffResult };
  'ai.simulate': { params: { draft_id: string; inputs?: Record<string, unknown> }; result: AiSimulateResult };
  'ai.install': { params: { draft_id: string; approved_by_user: true }; result: AiInstallResult };
  'ai.rewrite_platform': { params: { draft_id?: string; workflow_toml?: string; layout_json?: string; target_platform: Platform }; result: AiRewriteResult };
  'capability.list_grants': { params: Record<string, never>; result: GrantListResult };
  'capability.revoke': { params: { grant_id: string }; result: { grant_id: string; revoked: true } };
  'capability.kill_switch': { params: { reason: string }; result: { kill_switch_active: true; revoked_count: number; audit_hash: string } };
  'audit.query': { params: { limit?: number; action_filter?: string }; result: AuditQueryResult };
  'audit.verify_chain': { params: Record<string, never>; result: { valid: boolean; count: number } };
  'audit.export_jsonl': { params: { limit?: number }; result: { jsonl: string } };
  'theme.get_tokens': { params: Record<string, never>; result: ThemeGetResult };
  'theme.set_tokens': { params: { mode?: 'light' | 'dark'; tokens: ThemeTokens }; result: ThemeSetResult };
  'hotkey.list_leases': { params: Record<string, never>; result: HotkeyListResult };
  'hotkey.check_conflicts': { params: { scope: string; hotkey: string }; result: HotkeyConflictResult };
  'store.list_sources': { params: Record<string, never>; result: { sources: Array<{id: string; name: string; kind: 'official' | 'git' | 'static'; url: string; enabled: boolean}> } };
  'store.search': { params: { query?: string; source_id?: string }; result: { packages: StorePackage[] } };
  'store.preview_upgrade': { params: { package_id: string; target_version: string }; result: StorePreview };
  'store.install': { params: { package_id: string; version: string; reapproved_by_user?: boolean; expected_workflow_hash?: string; expected_dependency_lock_hash?: string }; result: { package_id: string; version: string; installed: true; audit_hash: string } };
  'store.rollback': { params: { package_id: string }; result: { package_id: string; active_version: string; rolled_back_from: string; audit_hash: string } };
  'sync.status': { params: Record<string, never>; result: SyncStatus };
  'sync.list_conflicts': { params: Record<string, never>; result: { conflicts: SyncConflict[] } };
  'sync.resolve_conflict': { params: { conflict_id: string; choice: 'keep_local' | 'keep_remote' | 'manual_merge'; merged_json?: string }; result: { conflict_id: string; resolved: true; remaining_conflicts: number } };
  'sync.trigger_sync': { params: Record<string, never>; result: { synced: true; pushed: number; pulled: number; conflict_count: number } };
  'updater.check': { params: { channel?: 'stable' | 'beta' }; result: { current_version: string; channel: 'stable' | 'beta'; update_available: boolean; candidate?: UpdateCandidate | null; previous_version?: string | null } };
  'updater.stage_and_apply': { params: { version: string }; result: { applied: boolean; active_version: string; auto_rolled_back: boolean; message: string } };
  'updater.rollback': { params: Record<string, never>; result: { active_version: string; rolled_back_from: string } };
  'studio.close': { params: Record<string, never>; result: { closed: true } };
}
export type RpcMethod = keyof UiRpcMap;
export type RpcParams<M extends RpcMethod> = UiRpcMap[M]['params'];
export type RpcResult<M extends RpcMethod> = UiRpcMap[M]['result'];
export interface SparkflowBridge { call<M extends RpcMethod>(method: M, params: RpcParams<M>): Promise<RpcResult<M>> }
declare global { interface Window { __SPARKFLOW_BRIDGE__?: { call: (method: string, params: unknown) => Promise<unknown>; invoke?: (method: string, params: unknown) => Promise<unknown> } } }
const now = (): number => Date.now();
const makeId = (prefix: string): string => `${prefix}-${Math.random().toString(36).slice(2, 10)}`;
const clone = <T>(value: T): T => structuredClone(value);
const hash = (text: string): string => { let value = 2166136261; for (const char of text) value = Math.imul(value ^ char.charCodeAt(0), 16777619); return `fnv1a-${(value >>> 0).toString(16).padStart(8, '0')}` };
const packageWorkflowHash = (packageId: string, version: string): string => hash(`${packageId}@${version}:workflow`);
const packageDependencyLockHash = (packageId: string, version: string): string => hash(`${packageId}@${version}:dependencies`);
const color = (value: string): boolean => /^#[0-9A-Fa-f]{6}(?:[0-9A-Fa-f]{2})?$/.test(value);
const seedToml = `schema_version = 1
id = "clipboard-to-notes"
name = "Clipboard to Notes"
description = "Normalize the current selection and save it to local notes."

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
const seedLayout = JSON.stringify({schema_version: 1, workflow_id: 'clipboard-to-notes', nodes: [{id: 'start', x: 48, y: 110}, {id: 'transform', x: 280, y: 110}, {id: 'write', x: 512, y: 110}, {id: 'done', x: 744, y: 110}]});
const plainTokens: ThemeTokens = {colors: {surface: {value: '#FFFFFF'}, surface_subtle: {value: '#F9F9FB'}, text: {value: '#18181B'}, text_muted: {value: '#6B7280'}, accent: {value: '#2563EB'}, risk: {value: '#DC2626'}, success: {value: '#15803D'}, border: {value: '#E5E6EB'}}, typography: {family: 'Inter', body_size: 14, caption_size: 12, heading_size: 16, body_weight: 'medium', heading_weight: 'semibold'}, radii: {window: 12, card: 8, control: 6}, spacing: {x_small: 4, small: 8, medium: 12, large: 16, x_large: 24}, density: 'comfortable'};
interface Stored { id: string; name: string; description: string; workflow_toml: string; layout_json: string; content_hash: string; updated_at_ms: number; nodes: Array<{id: string; kind: string; effect: WorkflowEffect; capabilities: string[]}> }
interface Draft { draft_id: string; workflow_id: string; workflow_toml: string; layout_json: string; stage: AiStage; canonical_hash: string }
function field(source: string, name: string): string { return source.match(new RegExp(`^${name}\\s*=\\s*"([^"]*)"`, 'm'))?.[1] ?? ''; }
function parseStored(id: string, workflow_toml: string, layout_json: string): Stored {
  if (!/^schema_version\s*=\s*1/m.test(workflow_toml)) throw new Error('schema_version must be 1');
  const workflowId = field(workflow_toml, 'id');
  if (!workflowId || workflowId !== id) throw new Error('workflow id mismatch');
  const layout = JSON.parse(layout_json) as {schema_version?: number; workflow_id?: string; nodes?: Array<{id?: string}>};
  if (layout.schema_version !== 1 || layout.workflow_id !== workflowId || !Array.isArray(layout.nodes)) throw new Error('invalid layout.json');
  const nodes = workflow_toml.split('[[nodes]]').slice(1).map((block) => ({id: field(block, 'id'), kind: field(block, 'kind'), effect: (field(block, 'effect') || 'pure') as WorkflowEffect, capabilities: block.includes('filesystem.write') ? ['filesystem.write'] : []})).filter((node) => node.id);
  if (!nodes.length || new Set(nodes.map((node) => node.id)).size !== nodes.length) throw new Error('workflow nodes are invalid');
  if (nodes.some((node) => !new Set(layout.nodes!.map((item) => item.id)).has(node.id))) throw new Error('layout node mismatch');
  const content_hash = hash(`${workflow_toml}\n${layout_json}`);
  return {id: workflowId, name: field(workflow_toml, 'name'), description: field(workflow_toml, 'description'), workflow_toml, layout_json, content_hash, updated_at_ms: now(), nodes};
}
const seedStored = (): Stored => parseStored('clipboard-to-notes', seedToml, seedLayout);
const seedSources: Array<{id: string; name: string; kind: 'official' | 'git' | 'static'; url: string; enabled: boolean}> = [
  {id: 'official', name: 'Sparkflow Official', kind: 'official', url: 'https://store.sparkflow.local/index.json', enabled: true},
  {id: 'team-git', name: 'Team Git mirror', kind: 'git', url: 'https://git.example.local/sparkflow/index', enabled: true},
  {id: 'static-catalog', name: 'Static catalog', kind: 'static', url: 'https://catalog.example.local/index.json', enabled: false},
];
const seedPackages: StorePackage[] = [
  {id: 'clipboard-notes', name: 'Clipboard Notes', version: '1.2.0', installed_version: '1.1.0', publisher_id: 'sparkflow-labs', signer_key_id: 'ed25519:sf-official-01', verified: true, description: 'Normalize selected text and save it to local notes.', capabilities: [{name: 'clipboard.read', resources: ['active-selection'], effect: 'pure'}, {name: 'filesystem.write', resources: ['/tmp/notes.md'], effect: 'reversible'}, {name: 'network.write', resources: ['https://api.example.com/notes'], effect: 'irreversible'}], entitlement_product: 'sparkflow-pro', entitlement_active: true, rollback_version: '1.1.0'},
  {id: 'window-tools', name: 'Window Tools', version: '2.0.0', installed_version: '2.0.0', publisher_id: 'community-tools', signer_key_id: 'ed25519:community-04', verified: true, description: 'Arrange local windows with reversible commands.', capabilities: [{name: 'window.manage', resources: ['active-desktop'], effect: 'reversible'}], entitlement_active: false},
  {id: 'static-snippets', name: 'Static Snippets', version: '0.9.4', publisher_id: 'docs-team', signer_key_id: 'ed25519:docs-02', verified: true, description: 'Offline snippet templates for common workflows.', capabilities: [{name: 'filesystem.read', resources: ['/Users/Shared/Snippets'], effect: 'pure'}], entitlement_product: 'snippets-free', entitlement_active: true},
];
const seedConflicts: SyncConflict[] = [
  {id: 'conflict-clipboard', object_id: 'workflow/clipboard-to-notes', kind: 'workflow', base_json: JSON.stringify({name: 'Clipboard to Notes', enabled: true}, null, 2), local_json: JSON.stringify({name: 'Clipboard to Notes', enabled: true, shortcut: '⌘⇧N'}, null, 2), remote_json: JSON.stringify({name: 'Clipboard to Notes', enabled: false}, null, 2), local_device: 'MacBook Pro', remote_device: 'Windows Desktop', created_at_ms: now() - 86_400_000},
  {id: 'conflict-theme', object_id: 'theme/plain-surface', kind: 'theme', base_json: JSON.stringify({density: 'comfortable'}, null, 2), local_json: JSON.stringify({density: 'compact'}, null, 2), remote_json: JSON.stringify({density: 'comfortable', accent: '#2563EB'}, null, 2), local_device: 'MacBook Pro', remote_device: 'Windows Desktop', created_at_ms: now() - 43_200_000},
];

export class MemoryControlPlane implements SparkflowBridge {
  private workflows = new Map<string, Stored>([[seedStored().id, seedStored()]]);
  private drafts = new Map<string, Draft>();
  private executions = new Map<string, 'running' | 'cancelled' | 'completed'>();
  private grants: Grant[] = [{id: 'grant-notes', capability: 'filesystem.write', resources: ['/tmp/notes.md'], kind: 'Scoped Trust', workflow_hash: seedStored().content_hash, signer: 'sparkflow.local', policy_version: 'v1', expires_at: now() + 86_400_000}, {id: 'grant-clipboard', capability: 'clipboard.read', resources: ['active-selection'], kind: 'Session TTL', workflow_hash: seedStored().content_hash, signer: 'sparkflow.local', policy_version: 'v1', expires_at: now() + 3_600_000}];
  private killSwitch = false;
  private audit: AuditEntry[] = [];
  private tokens = clone(plainTokens);
  private themeMode: 'light' | 'dark' = 'light';
  private leases: HotkeyLease[] = [{lease_id: 'lease-studio', scope: 'global', hotkey: '⌘⇧S', owner: 'Sparkflow Studio'}, {lease_id: 'lease-search', scope: 'workspace', hotkey: '⌘K', owner: 'Kettu'}];
  private sources = clone(seedSources);
  private packages = clone(seedPackages);
  private conflicts = clone(seedConflicts);
  private syncState: SyncStatus = {enabled: true, backend: 'git', endpoint: 'file:///Users/shared/sparkflow-sync', clipboard_sync_enabled: false, last_sync_ms: now() - 120_000, pending_queue_count: 2, conflict_count: seedConflicts.length, recovery_key_configured: true};
  private updater = {active_version: '1.0.0', previous_version: undefined as string | undefined, channel: 'stable' as 'stable' | 'beta'};
  constructor() { this.appendAudit('studio.open', 'offline-memory'); }
  async call<M extends RpcMethod>(method: M, params: RpcParams<M>): Promise<RpcResult<M>> { return this.dispatch(method, params) as RpcResult<M> }
  private storedFromInput(input: {id?: string; workflow_toml?: string; layout_json?: string}): Stored { if (input.workflow_toml || input.layout_json) return parseStored(input.id ?? field(input.workflow_toml ?? '', 'id'), input.workflow_toml ?? '', input.layout_json ?? ''); const stored = this.workflows.get(input.id ?? ''); if (!stored) throw new Error('Workflow not found'); return clone(stored); }
  private steps(stored: Stored): WorkflowStep[] { return stored.nodes.map((node) => ({node_id: node.id, kind: node.kind, effect: node.effect, required_capabilities: node.capabilities, status: 'succeeded'})); }
  private dispatch(method: RpcMethod, params: unknown): unknown {
    switch (method) {
      case 'workflow.list': { const query = (params as {query?: string}).query?.toLowerCase() ?? ''; return {workflows: [...this.workflows.values()].filter((item) => !query || `${item.name} ${item.description}`.toLowerCase().includes(query)).map((item) => ({id: item.id, name: item.name, description: item.description, content_hash: item.content_hash, updated_at_ms: item.updated_at_ms}))}; }
      case 'workflow.get': { const item = this.storedFromInput(params as {id: string}); return {id: item.id, workflow_toml: item.workflow_toml, layout_json: item.layout_json, content_hash: item.content_hash}; }
      case 'workflow.save': { const input = params as UiRpcMap['workflow.save']['params']; const item = parseStored(input.id, input.workflow_toml, input.layout_json); this.workflows.set(item.id, item); this.appendAudit('workflow.save', item.id); return {id: item.id, content_hash: item.content_hash, valid: true}; }
      case 'workflow.validate': { const input = params as UiRpcMap['workflow.validate']['params']; try { const item = parseStored(field(input.workflow_toml, 'id'), input.workflow_toml, input.layout_json); return {valid: true, content_hash: item.content_hash, errors: []}; } catch (error) { return {valid: false, errors: [error instanceof Error ? error.message : 'invalid workflow']}; } }
      case 'workflow.simulate': { const item = this.storedFromInput(params as UiRpcMap['workflow.simulate']['params']); return {content_hash: item.content_hash, steps: this.steps(item), required_permissions: [...new Set(item.nodes.flatMap((node) => node.capabilities))], warnings: []}; }
      case 'workflow.execute': { const input = params as UiRpcMap['workflow.execute']['params']; const item = this.storedFromInput(input); const execution_id = makeId('execution'); this.executions.set(execution_id, 'running'); const events = this.steps(item).map((step, index) => ({sequence: index + 1, node_id: step.node_id, status: input.dry_run ? 'simulated' : 'completed', duration_ms: 12 + index * 8, message: `${input.dry_run ? 'Simulated' : 'Executed'} ${step.kind}`})); this.executions.set(execution_id, 'completed'); this.appendAudit('workflow.execute', execution_id); return {execution_id, outcome: input.dry_run ? 'dry_run' : 'completed', events, audit_hash: this.audit.at(-1)?.hash}; }
      case 'workflow.cancel': { const input = params as UiRpcMap['workflow.cancel']['params']; const known = this.executions.has(input.execution_id); if (known) this.executions.set(input.execution_id, 'cancelled'); this.appendAudit('workflow.cancel', input.execution_id); return {execution_id: input.execution_id, cancelled: known}; }
      case 'ai.draft': { const input = params as UiRpcMap['ai.draft']['params']; const workflow_id = makeId('ai-workflow'); const draft_id = makeId('draft'); const workflow_toml = seedToml.replaceAll('clipboard-to-notes', workflow_id).replace('Clipboard to Notes', input.prompt.trim().slice(0, 72) || 'AI workflow'); const layout_json = seedLayout.replaceAll('clipboard-to-notes', workflow_id); const draft: Draft = {draft_id, workflow_id, workflow_toml, layout_json, stage: 'Draft', canonical_hash: hash(`${workflow_toml}\n${layout_json}`)}; this.drafts.set(draft_id, draft); return {draft_id, stage: 'Draft', workflow_toml, layout_json, summary: `Drafted locally with ${input.provider ?? 'local'} for ${input.target_platform ?? 'macos'}`}; }
      case 'ai.typecheck': { const draft = this.requireDraft((params as {draft_id: string}).draft_id, 'Draft'); draft.stage = 'TypeCheck'; return {draft_id: draft.draft_id, stage: 'TypeCheck', valid: true, canonical_hash: draft.canonical_hash, workflow_id: draft.workflow_id}; }
      case 'ai.permission_diff': { const draft = this.requireDraft((params as {draft_id: string}).draft_id, 'TypeCheck'); draft.stage = 'PermissionReview'; const capabilities = [{capability: 'clipboard.read', resources: ['active-selection'], effect: 'pure' as const, requires_confirmation: false}, {capability: 'filesystem.write', resources: ['/tmp/notes.md'], effect: 'reversible' as const, requires_confirmation: false}]; return {draft_id: draft.draft_id, stage: 'PermissionReview', canonical_hash: draft.canonical_hash, capabilities, highest_effect: 'reversible', requires_confirmation: false}; }
      case 'ai.simulate': { const draft = this.requireDraft((params as {draft_id: string}).draft_id, 'PermissionReview'); draft.stage = 'Simulated'; const item = parseStored(draft.workflow_id, draft.workflow_toml, draft.layout_json); return {draft_id: draft.draft_id, stage: 'Simulated', canonical_hash: draft.canonical_hash, steps: this.steps(item), warnings: []}; }
      case 'ai.install': { const input = params as UiRpcMap['ai.install']['params']; const draft = this.requireDraft(input.draft_id, 'Simulated'); if (input.approved_by_user !== true) throw new Error('approved_by_user is required'); draft.stage = 'LocalInstall'; this.workflows.set(draft.workflow_id, parseStored(draft.workflow_id, draft.workflow_toml, draft.layout_json)); return {draft_id: draft.draft_id, stage: 'LocalInstall', workflow_id: draft.workflow_id, canonical_hash: draft.canonical_hash, installed_at_unix_ms: now()}; }
      case 'ai.rewrite_platform': { const input = params as UiRpcMap['ai.rewrite_platform']['params']; const draft = input.draft_id ? this.drafts.get(input.draft_id) : undefined; if (input.draft_id && !draft) throw new Error('Draft not found'); const workflow_toml = input.workflow_toml ?? draft?.workflow_toml ?? seedToml; const layout_json = input.layout_json ?? draft?.layout_json ?? seedLayout; if (draft) { draft.workflow_toml = workflow_toml; draft.layout_json = layout_json; draft.canonical_hash = hash(`${workflow_toml}\n${layout_json}`); draft.stage = 'Draft'; } const permission_diff: RewritePermissionDiff = {canonical_hash: hash(`${workflow_toml}\n${layout_json}`), capabilities: ['filesystem.write'], capabilities_added: [], added_capabilities: [], resources: [{kind: 'filesystem', resource: '/tmp/notes.md'}], sensitive_resources: [], sensitive_resource_warnings: [], highest_risk: 'reversible', requires_runtime_confirmation: false, approved_by_user: false}; return {workflow_toml, layout_json, changes: ['mapped platform-specific local file command'], permission_diff, warnings: []}; }
      case 'capability.list_grants': return {grants: clone(this.grants), kill_switch_active: this.killSwitch};
      case 'capability.revoke': { const input = params as {grant_id: string}; this.grants = this.grants.filter((grant) => grant.id !== input.grant_id); this.appendAudit('capability.revoke', input.grant_id); return {grant_id: input.grant_id, revoked: true}; }
      case 'capability.kill_switch': { const input = params as {reason: string}; if (!input.reason.trim()) throw new Error('reason is required'); const revoked_count = this.grants.length; this.grants = []; this.killSwitch = true; this.appendAudit('capability.kill_switch', input.reason); return {kill_switch_active: true, revoked_count, audit_hash: this.audit.at(-1)!.hash}; }
      case 'audit.query': { const input = params as {limit?: number; action_filter?: string}; const entries = this.audit.filter((entry) => !input.action_filter || entry.action === input.action_filter).slice(-(input.limit ?? 100)).reverse(); return {entries: clone(entries), chain_valid: this.verify().valid}; }
      case 'audit.verify_chain': return this.verify();
      case 'audit.export_jsonl': { const input = params as {limit?: number}; return {jsonl: this.audit.slice(-(input.limit ?? 100)).map((entry) => JSON.stringify(entry)).join('\n')}; }
      case 'theme.get_tokens': return {mode: this.themeMode, tokens: clone(this.tokens)};
      case 'theme.set_tokens': { const input = params as UiRpcMap['theme.set_tokens']['params']; this.assertTokens(input.tokens); this.tokens = clone(input.tokens); this.themeMode = input.mode ?? this.themeMode; this.appendAudit('theme.set_tokens', this.themeMode); return {saved: true, mode: this.themeMode, tokens: clone(this.tokens)}; }
      case 'hotkey.list_leases': return {leases: clone(this.leases)};
      case 'hotkey.check_conflicts': { const input = params as {scope: string; hotkey: string}; const conflicts = this.leases.filter((lease) => lease.scope === input.scope && lease.hotkey.toLowerCase() === input.hotkey.toLowerCase()); return {has_conflicts: conflicts.length > 0, conflicts: clone(conflicts)}; }
      case 'store.list_sources': return {sources: clone(this.sources)};
      case 'store.search': { const input = params as UiRpcMap['store.search']['params']; const query = input.query?.trim().toLowerCase() ?? ''; const sourceIds: Record<string, string> = {'official': 'clipboard-notes', 'team-git': 'window-tools', 'static-catalog': 'static-snippets'}; const packages = this.packages.filter((item) => (!input.source_id || sourceIds[input.source_id] === item.id) && (!query || `${item.name} ${item.description} ${item.publisher_id}`.toLowerCase().includes(query))); return {packages: clone(packages)}; }
      case 'store.preview_upgrade': { const input = params as UiRpcMap['store.preview_upgrade']['params']; const item = this.packages.find((candidate) => candidate.id === input.package_id); if (!item) throw new Error('Package not found'); const from_version = item.installed_version ?? null; const escalated = item.id === 'clipboard-notes' && input.target_version === '1.2.0'; return {package_id: item.id, from_version, to_version: input.target_version, to_workflow_hash: packageWorkflowHash(item.id, input.target_version), to_dependency_lock_hash: packageDependencyLockHash(item.id, input.target_version), escalated, added_capabilities: escalated ? ['network.write'] : [], added_resources: escalated ? ['https://api.example.com/notes'] : [], elevated_effects: escalated ? [{capability: 'network.write', from: 'reversible', to: 'irreversible'}] : [], requires_reapproval: escalated}; }
      case 'store.install': { const input = params as UiRpcMap['store.install']['params']; const item = this.packages.find((candidate) => candidate.id === input.package_id); if (!item) throw new Error('Package not found'); const preview = this.dispatch('store.preview_upgrade', {package_id: input.package_id, target_version: input.version}) as StorePreview; if (input.expected_workflow_hash !== undefined && input.expected_workflow_hash !== preview.to_workflow_hash) throw new Error('workflow_hash does not match upgrade preview'); if (input.expected_dependency_lock_hash !== undefined && input.expected_dependency_lock_hash !== preview.to_dependency_lock_hash) throw new Error('dependency_lock_hash does not match upgrade preview'); if (preview.requires_reapproval && input.reapproved_by_user !== true) throw new Error('reapproved_by_user is required for privilege escalation'); item.installed_version = input.version; item.rollback_version = preview.from_version; this.appendAudit('store.install', `${item.id}@${input.version}`); return {package_id: item.id, version: input.version, installed: true as const, audit_hash: this.audit.at(-1)!.hash}; }
      case 'store.rollback': { const input = params as UiRpcMap['store.rollback']['params']; const item = this.packages.find((candidate) => candidate.id === input.package_id); if (!item || !item.installed_version || !item.rollback_version) throw new Error('No rollback version available'); const rolled_back_from = item.installed_version; item.installed_version = item.rollback_version; item.rollback_version = undefined; this.appendAudit('store.rollback', `${item.id}@${item.installed_version}`); return {package_id: item.id, active_version: item.installed_version, rolled_back_from, audit_hash: this.audit.at(-1)!.hash}; }
      case 'sync.status': return {...clone(this.syncState), conflict_count: this.conflicts.length};
      case 'sync.list_conflicts': return {conflicts: clone(this.conflicts)};
      case 'sync.resolve_conflict': { const input = params as UiRpcMap['sync.resolve_conflict']['params']; const index = this.conflicts.findIndex((conflict) => conflict.id === input.conflict_id); if (index < 0) throw new Error('Conflict not found'); if (input.choice === 'manual_merge') { if (!input.merged_json) throw new Error('merged_json is required'); try { JSON.parse(input.merged_json); } catch { throw new Error('merged_json must be valid JSON'); } } this.conflicts.splice(index, 1); this.syncState.conflict_count = this.conflicts.length; this.appendAudit('sync.resolve_conflict', `${input.conflict_id}:${input.choice}`); return {conflict_id: input.conflict_id, resolved: true as const, remaining_conflicts: this.conflicts.length}; }
      case 'sync.trigger_sync': { const pulled = this.syncState.pending_queue_count; this.syncState.pending_queue_count = 0; this.syncState.last_sync_ms = now(); this.syncState.conflict_count = this.conflicts.length; this.appendAudit('sync.trigger_sync', this.syncState.backend); return {synced: true as const, pushed: pulled, pulled: 1, conflict_count: this.conflicts.length}; }
      case 'updater.check': { const input = params as UiRpcMap['updater.check']['params']; this.updater.channel = input.channel ?? this.updater.channel; const version = this.updater.channel === 'beta' ? '1.2.0-beta.1' : '1.1.0'; const candidate: UpdateCandidate = {version, published_at_ms: now() - 3_600_000, signer_key_id: 'ed25519:release-2027-01', sha256: '9c9c6d8bb7f675b2d6f4b1d1a0cf7a8d4d8f8dd4c4d73a4d9d6ef2b4f4e9c321', release_notes: 'Signed runtime improvements and security fixes.'}; return {current_version: this.updater.active_version, channel: this.updater.channel, update_available: this.updater.active_version !== candidate.version, candidate: this.updater.active_version === candidate.version ? null : candidate, previous_version: this.updater.previous_version ?? null}; }
      case 'updater.stage_and_apply': { const input = params as UiRpcMap['updater.stage_and_apply']['params']; const previous = this.updater.active_version; this.updater.previous_version = previous; this.updater.active_version = input.version; this.appendAudit('updater.stage_and_apply', input.version); return {applied: true, active_version: this.updater.active_version, auto_rolled_back: false, message: 'Signature verified. Startup health probe passed.'}; }
      case 'updater.rollback': { if (!this.updater.previous_version) throw new Error('No previous version available'); const rolled_back_from = this.updater.active_version; this.updater.active_version = this.updater.previous_version; this.updater.previous_version = rolled_back_from; this.appendAudit('updater.rollback', this.updater.active_version); return {active_version: this.updater.active_version, rolled_back_from}; }
      case 'studio.close': this.appendAudit('studio.close', 'closed'); return {closed: true};
    }
  }
  private requireDraft(id: string, stage: AiStage): Draft { const draft = this.drafts.get(id); if (!draft || draft.stage !== stage) throw new Error(`${stage} stage required`); return draft; }
  private assertTokens(tokens: ThemeTokens): void {
    const exact = (value: unknown, keys: string[]): value is Record<string, unknown> => !!value && typeof value === 'object' && Object.keys(value).sort().join('|') === [...keys].sort().join('|');
    const colorKeys = ['surface', 'surface_subtle', 'text', 'text_muted', 'accent', 'risk', 'success', 'border'] as const;
    if (!exact(tokens, ['colors', 'typography', 'radii', 'spacing', 'density']) || !exact(tokens.colors, [...colorKeys])) throw new Error('theme token fields are invalid');
    for (const key of colorKeys) { const token = tokens.colors[key]; if (!exact(token, ['value']) || typeof token.value !== 'string' || !color(token.value)) throw new Error(`invalid color token: ${key}`); }
    if (!exact(tokens.typography, ['family', 'body_size', 'caption_size', 'heading_size', 'body_weight', 'heading_weight']) || typeof tokens.typography.family !== 'string' || !['regular', 'medium', 'semibold', 'bold'].includes(tokens.typography.body_weight) || !['regular', 'medium', 'semibold', 'bold'].includes(tokens.typography.heading_weight) || [tokens.typography.body_size, tokens.typography.caption_size, tokens.typography.heading_size].some((size) => !Number.isInteger(size) || size < 8 || size > 64)) throw new Error('typography tokens are invalid');
    if (!exact(tokens.radii, ['window', 'card', 'control']) || Object.values(tokens.radii).some((value) => !Number.isInteger(value) || value < 0 || value > 32) || !exact(tokens.spacing, ['x_small', 'small', 'medium', 'large', 'x_large']) || Object.values(tokens.spacing).some((value) => !Number.isInteger(value) || value < 0 || value > 128) || !['compact', 'comfortable'].includes(tokens.density)) throw new Error('theme geometry or density is invalid');
  }
  private appendAudit(action: string, resource: string): void { const previous = this.audit.at(-1)?.hash ?? 'genesis'; const entry: AuditEntry = {id: makeId('audit'), timestamp_ms: now(), actor: 'studio', action, resource, outcome: 'success', hash: ''}; entry.hash = hash(`${previous}|${JSON.stringify(entry)}`); this.audit.push(entry); }
  private verify(): {valid: boolean; count: number} { let previous = 'genesis'; for (const [index, entry] of this.audit.entries()) { const expected = hash(`${previous}|${JSON.stringify({...entry, hash: ''})}`); if (expected !== entry.hash) return {valid: false, count: index}; previous = entry.hash; } return {valid: true, count: this.audit.length}; }
}
export function createMemoryControlPlane(): MemoryControlPlane { return new MemoryControlPlane(); }
export function createControlPlane(bridge?: SparkflowBridge): SparkflowBridge { if (bridge) return bridge; if (typeof window !== 'undefined' && window.__SPARKFLOW_BRIDGE__) { const injected = window.__SPARKFLOW_BRIDGE__; return {call: (method, params) => (injected.invoke ? injected.invoke(method, params) : injected.call(method, params)) as Promise<any>} as SparkflowBridge; } return createMemoryControlPlane(); }
export const controlPlane = createControlPlane();
