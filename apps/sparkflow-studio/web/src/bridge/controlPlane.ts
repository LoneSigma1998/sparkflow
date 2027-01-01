/** Typed, transport-free Studio control-plane bridge and offline mock. */
export type RiskLevel = "pure" | "reversible" | "compensable" | "irreversible";
export type ExecutionStatus = "pending" | "running" | "succeeded" | "failed" | "cancelled";
export type AiStage = "Draft" | "TypeCheck" | "PermissionReview" | "Simulated" | "LocalInstall" | "Rejected" | "Failed";
export interface WorkflowNode { id: string; label: string; type: string; risk: RiskLevel; position: { x: number; y: number }; durationMs?: number }
export interface WorkflowEdge { id: string; source: string; target: string }
export interface WorkflowRecord { id: string; name: string; description: string; enabled: boolean; risk: RiskLevel; updatedAt: string; workflowToml: string; layoutJson: string; nodes: WorkflowNode[]; edges: WorkflowEdge[] }
export interface ExecutionEvent { sequence: number; executionId: string; nodeId?: string; status: ExecutionStatus; message: string; durationMs?: number; permission?: "granted" | "required" | "denied"; timestamp: string }
export interface ValidationResult { valid: boolean; errors: string[]; warnings: string[] }
export interface SimulationResult { executionId: string; events: ExecutionEvent[]; sideEffects: string[]; durationMs: number; success: boolean }
export interface PermissionDiff { capability: string; resourceScope: string; sideEffect: RiskLevel; confirmationRequired: boolean; change: "added" | "removed" | "unchanged" }
export interface AiDraftResult { draftId: string; stage: AiStage; workflow: WorkflowRecord; summary: string }
export interface AiTypecheckResult { draftId: string; stage: AiStage; valid: boolean; errors: string[]; warnings: string[] }
export interface AiPermissionDiffResult { draftId: string; stage: AiStage; diff: PermissionDiff[] }
export interface AiSimulationResult { draftId: string; stage: AiStage; result: SimulationResult }
export interface AiInstallResult { draftId: string; stage: AiStage; workflowId: string; installedAt: string }
export interface PlatformRewriteResult { draftId: string; sourcePlatform: "macOS" | "Windows"; targetPlatform: "macOS" | "Windows"; source: string; target: string; changes: string[] }
export interface TrustGrant { id: string; workflowId: string; capability: string; resourceScope: string; trust: "Scoped Trust" | "Session TTL"; expiresAt: string; createdAt: string }
export interface HotkeyLease { id: string; scope: string; hotkey: string; owner: string; active: boolean }
export interface HotkeyConflict { conflict: boolean; leases: HotkeyLease[]; message: string }
export interface AuditEntry { id: string; at: string; action: string; actor: string; summary: string; hash: string; previousHash: string }
export interface AuditQueryResult { entries: AuditEntry[]; total: number }
export interface ChainVerificationResult { valid: boolean; checked: number; firstInvalidId?: string; message: string }
export interface ThemePalette { background: string; surface: string; border: string; text: string; mutedText: string; accent: string; danger: string; radius: number }
export interface ThemeTokens { light: ThemePalette; dark: ThemePalette }
export interface UiRpcMap {
  "workflow.list": { params?: { query?: string }; result: WorkflowRecord[] }; "workflow.get": { params: { workflowId: string }; result: WorkflowRecord }; "workflow.save": { params: { workflow: WorkflowRecord }; result: WorkflowRecord }; "workflow.validate": { params: { workflow: WorkflowRecord }; result: ValidationResult }; "workflow.simulate": { params: { workflowId: string }; result: SimulationResult }; "workflow.execute": { params: { workflowId: string }; result: SimulationResult }; "workflow.cancel": { params: { executionId: string; reason?: string }; result: { cancelled: boolean } };
  "ai.draft": { params: { prompt: string; provider: string; platform: "macOS" | "Windows" }; result: AiDraftResult }; "ai.typecheck": { params: { draftId: string }; result: AiTypecheckResult }; "ai.permission_diff": { params: { draftId: string }; result: AiPermissionDiffResult }; "ai.simulate": { params: { draftId: string }; result: AiSimulationResult }; "ai.install": { params: { draftId: string }; result: AiInstallResult }; "ai.rewrite_platform": { params: { draftId: string; sourcePlatform: "macOS" | "Windows"; targetPlatform: "macOS" | "Windows" }; result: PlatformRewriteResult };
  "capability.list_grants": { params?: undefined; result: TrustGrant[] }; "capability.revoke": { params: { grantId: string }; result: { revoked: boolean } }; "capability.kill_switch": { params: { confirmation: string }; result: { revoked: number; active: boolean } }; "audit.query": { params?: { action?: string; limit?: number }; result: AuditQueryResult }; "audit.verify_chain": { params?: undefined; result: ChainVerificationResult }; "audit.export_jsonl": { params?: undefined; result: string }; "theme.get_tokens": { params?: undefined; result: ThemeTokens }; "theme.set_tokens": { params: { tokens: ThemeTokens }; result: ThemeTokens }; "hotkey.list_leases": { params?: undefined; result: HotkeyLease[] }; "hotkey.check_conflicts": { params: { scope: string; hotkey: string }; result: HotkeyConflict }; "studio.close": { params?: undefined; result: { closed: boolean } };
}
export type RpcMethod = keyof UiRpcMap; export type RpcParams<M extends RpcMethod> = UiRpcMap[M]["params"]; export type RpcResult<M extends RpcMethod> = UiRpcMap[M]["result"];
export interface SparkflowBridge { call<M extends RpcMethod>(method: M, params?: RpcParams<M>): Promise<RpcResult<M>> }
declare global { interface Window { __SPARKFLOW_BRIDGE__?: SparkflowBridge | { call: (method: string, params?: unknown) => Promise<unknown>; invoke?: (method: string, params?: unknown) => Promise<unknown> } } }
const now = (): string => new Date().toISOString(); const makeId = (prefix: string): string => `${prefix}-${Math.random().toString(36).slice(2, 10)}`; const clone = <T>(value: T): T => structuredClone(value);
export const plainSurfaceTokens: ThemeTokens = { light: { background: "#F9F9FB", surface: "#FFFFFF", border: "#E5E6EB", text: "#18181B", mutedText: "#6B7280", accent: "#2563EB", danger: "#DC2626", radius: 8 }, dark: { background: "#18181B", surface: "#27272A", border: "#3F3F46", text: "#FAFAFA", mutedText: "#A1A1AA", accent: "#60A5FA", danger: "#F87171", radius: 8 } };
const hash = (text: string): string => { let value = 2166136261; for (const char of text) value = Math.imul(value ^ char.charCodeAt(0), 16777619); return `fnv1a-${(value >>> 0).toString(16).padStart(8, "0")}` };
const sampleWorkflow = (): WorkflowRecord => { const nodes: WorkflowNode[] = [{ id: "trigger", label: "Capture selection", type: "trigger", risk: "pure", position: { x: 48, y: 110 }, durationMs: 18 }, { id: "transform", label: "Normalize text", type: "transform", risk: "reversible", position: { x: 300, y: 110 }, durationMs: 42 }, { id: "save", label: "Save to notes", type: "write", risk: "compensable", position: { x: 552, y: 110 }, durationMs: 76 }]; return { id: "clipboard-to-notes", name: "Clipboard to Notes", description: "Normalize the current selection and save it to local notes.", enabled: true, risk: "compensable", updatedAt: now(), workflowToml: '[workflow]\nid = "clipboard-to-notes"\nname = "Clipboard to Notes"\n', layoutJson: JSON.stringify({ nodes: nodes.map(({ id, position }) => ({ id, position })) }, null, 2), nodes, edges: [{ id: "edge-1", source: "trigger", target: "transform" }, { id: "edge-2", source: "transform", target: "save" }] } };

export class MemoryControlPlane implements SparkflowBridge {
  private workflows = new Map<string, WorkflowRecord>();
  private executions = new Map<string, { status: ExecutionStatus; workflowId: string }>();
  private drafts = new Map<string, { prompt: string; provider: string; platform: "macOS" | "Windows"; workflow: WorkflowRecord; stage: AiStage }>();
  private grants: TrustGrant[] = [];
  private audit: AuditEntry[] = [];
  private tokens = clone(plainSurfaceTokens);
  private leases: HotkeyLease[] = [{ id: "lease-studio", scope: "global", hotkey: "⌘⇧S", owner: "Sparkflow Studio", active: true }, { id: "lease-search", scope: "workspace", hotkey: "⌘K", owner: "Kettu", active: true }];
  constructor(seed: WorkflowRecord[] = [sampleWorkflow()]) {
    seed.forEach((workflow) => this.workflows.set(workflow.id, clone(workflow)));
    this.grants = [{ id: "grant-notes", workflowId: "clipboard-to-notes", capability: "files.write", resourceScope: "~/Notes/**", trust: "Scoped Trust", expiresAt: new Date(Date.now() + 86400000).toISOString(), createdAt: now() }, { id: "grant-clipboard", workflowId: "clipboard-to-notes", capability: "clipboard.read", resourceScope: "active-selection", trust: "Session TTL", expiresAt: new Date(Date.now() + 3600000).toISOString(), createdAt: now() }];
    this.appendAudit("studio.open", "Studio opened in offline memory mode");
  }
  async call<M extends RpcMethod>(method: M, params?: RpcParams<M>): Promise<RpcResult<M>> { await Promise.resolve(); return this.dispatch(method, params) as RpcResult<M> }
  private dispatch(method: RpcMethod, params: unknown): unknown {
    switch (method) {
      case "workflow.list": { const query = (params as { query?: string } | undefined)?.query?.toLowerCase().trim() ?? ""; return [...this.workflows.values()].filter((w) => !query || `${w.name} ${w.description}`.toLowerCase().includes(query)).map(clone) }
      case "workflow.get": { const workflow = this.workflows.get((params as { workflowId: string }).workflowId); if (!workflow) throw new Error("Workflow not found"); return clone(workflow) }
      case "workflow.save": { const workflow = clone((params as { workflow: WorkflowRecord }).workflow); workflow.updatedAt = now(); this.workflows.set(workflow.id, workflow); this.appendAudit("workflow.save", `Saved ${workflow.name}`); return clone(workflow) }
      case "workflow.validate": return this.validate((params as { workflow: WorkflowRecord }).workflow);
      case "workflow.simulate": return this.run((params as { workflowId: string }).workflowId, true);
      case "workflow.execute": return this.run((params as { workflowId: string }).workflowId, false);
      case "workflow.cancel": { const { executionId, reason } = params as { executionId: string; reason?: string }; const execution = this.executions.get(executionId); if (!execution) return { cancelled: false }; execution.status = "cancelled"; this.appendAudit("workflow.cancel", `${executionId}: ${reason ?? "cancelled"}`); return { cancelled: true } }
      case "ai.draft": return this.draft(params as UiRpcMap["ai.draft"]["params"]);
      case "ai.typecheck": return this.aiTypecheck((params as { draftId: string }).draftId);
      case "ai.permission_diff": return this.permissionDiff((params as { draftId: string }).draftId);
      case "ai.simulate": return this.aiSimulate((params as { draftId: string }).draftId);
      case "ai.install": return this.aiInstall((params as { draftId: string }).draftId);
      case "ai.rewrite_platform": return this.rewrite(params as UiRpcMap["ai.rewrite_platform"]["params"]);
      case "capability.list_grants": return clone(this.grants);
      case "capability.revoke": { const grantId = (params as { grantId: string }).grantId; const before = this.grants.length; this.grants = this.grants.filter((grant) => grant.id !== grantId); const revoked = before !== this.grants.length; if (revoked) this.appendAudit("capability.revoke", `Revoked ${grantId}`); return { revoked } }
      case "capability.kill_switch": { if ((params as { confirmation: string }).confirmation !== "REVOKE ALL") throw new Error("Kill switch requires explicit confirmation"); const revoked = this.grants.length; this.grants = []; this.appendAudit("capability.kill_switch", `Revoked ${revoked} grants`); return { revoked, active: true } }
      case "audit.query": { const query = params as { action?: string; limit?: number } | undefined; const entries = this.audit.filter((entry) => !query?.action || entry.action === query.action).slice(-(query?.limit ?? 100)).reverse(); return { entries: clone(entries), total: entries.length } }
      case "audit.verify_chain": return this.verifyChain();
      case "audit.export_jsonl": return this.audit.map((entry) => JSON.stringify(entry)).join("\n");
      case "theme.get_tokens": return clone(this.tokens);
      case "theme.set_tokens": { const tokens = clone((params as { tokens: ThemeTokens }).tokens); this.assertTokens(tokens); this.tokens = tokens; this.appendAudit("theme.set_tokens", "Updated semantic theme tokens"); return clone(tokens) }
      case "hotkey.list_leases": return clone(this.leases);
      case "hotkey.check_conflicts": { const { scope, hotkey } = params as { scope: string; hotkey: string }; const leases = this.leases.filter((lease) => lease.active && lease.hotkey.toLowerCase() === hotkey.toLowerCase() && (lease.scope === scope || lease.scope === "global" || scope === "global")); return { conflict: leases.length > 0, leases: clone(leases), message: leases.length ? `Conflicts with ${leases.map((lease) => lease.owner).join(", ")}` : "No conflicts found" } }
      case "studio.close": this.appendAudit("studio.close", "Studio requested close"); return { closed: true };
      default: throw new Error(`Unsupported RPC method ${String(method)}`);
    }
  }
  private validate(workflow: WorkflowRecord): ValidationResult {
    const errors: string[] = []; const warnings: string[] = [];
    if (!workflow.id || !workflow.name) errors.push("Workflow id and name are required");
    if (!workflow.nodes.length) errors.push("At least one node is required");
    const ids = new Set<string>(); workflow.nodes.forEach((node) => { if (ids.has(node.id)) errors.push(`Duplicate node id: ${node.id}`); ids.add(node.id) });
    workflow.edges.forEach((edge) => { if (!ids.has(edge.source) || !ids.has(edge.target)) errors.push(`Edge references unknown node: ${edge.id}`) });
    if (workflow.nodes.some((node) => node.risk === "irreversible")) warnings.push("Irreversible side effects require confirmation");
    return { valid: errors.length === 0, errors, warnings };
  }
  private run(workflowId: string, dryRun: boolean): SimulationResult {
    const workflow = this.workflows.get(workflowId); if (!workflow) throw new Error("Workflow not found");
    const validation = this.validate(workflow); if (!validation.valid) throw new Error(validation.errors.join("; "));
    const executionId = makeId(dryRun ? "simulation" : "execution"); this.executions.set(executionId, { status: "running", workflowId }); const started = Date.now();
    const events = workflow.nodes.map((node, index): ExecutionEvent => ({ sequence: index + 1, executionId, nodeId: node.id, status: "succeeded", message: `${dryRun ? "Simulated" : "Executed"} ${node.label}`, durationMs: node.durationMs ?? 24, permission: node.risk === "irreversible" ? "required" : "granted", timestamp: now() }));
    const result: SimulationResult = { executionId, events, sideEffects: dryRun ? [] : workflow.nodes.filter((node) => node.risk !== "pure").map((node) => `${node.label} side effect`), durationMs: Date.now() - started + events.reduce((sum, event) => sum + (event.durationMs ?? 0), 0), success: true };
    this.executions.get(executionId)!.status = "succeeded"; this.appendAudit(dryRun ? "workflow.simulate" : "workflow.execute", `${workflow.name} ${dryRun ? "simulated" : "executed"}`); return result;
  }
  private getDraft(draftId: string) { const draft = this.drafts.get(draftId); if (!draft) throw new Error("AI draft not found"); return draft }
  private draft(input: UiRpcMap["ai.draft"]["params"]): AiDraftResult {
    const workflow = sampleWorkflow(); workflow.id = makeId("ai-draft"); workflow.name = input.prompt.trim().slice(0, 72) || "AI drafted workflow"; workflow.description = `Drafted with ${input.provider} for ${input.platform}`;
    const draftId = makeId("draft"); this.drafts.set(draftId, { ...input, workflow, stage: "Draft" }); this.appendAudit("ai.draft", `Created ${draftId}`); return { draftId, stage: "Draft", workflow: clone(workflow), summary: workflow.description };
  }
  private aiTypecheck(draftId: string): AiTypecheckResult { const draft = this.getDraft(draftId); if (draft.stage !== "Draft") throw new Error("TypeCheck requires Draft stage"); const result = this.validate(draft.workflow); draft.stage = result.valid ? "TypeCheck" : "Failed"; return { draftId, stage: draft.stage, valid: result.valid, errors: result.errors, warnings: result.warnings } }
  private permissionDiff(draftId: string): AiPermissionDiffResult { const draft = this.getDraft(draftId); if (draft.stage !== "TypeCheck") throw new Error("Permission review requires TypeCheck stage"); draft.stage = "PermissionReview"; return { draftId, stage: draft.stage, diff: [{ capability: "clipboard.read", resourceScope: "active-selection", sideEffect: "pure", confirmationRequired: false, change: "added" }, { capability: "files.write", resourceScope: "~/Notes/**", sideEffect: "compensable", confirmationRequired: true, change: "added" }] } }
  private aiSimulate(draftId: string): AiSimulationResult { const draft = this.getDraft(draftId); if (draft.stage !== "PermissionReview") throw new Error("Simulation requires Permission Review stage"); this.workflows.set(draft.workflow.id, clone(draft.workflow)); const result = this.run(draft.workflow.id, true); draft.stage = "Simulated"; return { draftId, stage: draft.stage, result } }
  private aiInstall(draftId: string): AiInstallResult { const draft = this.getDraft(draftId); if (draft.stage !== "Simulated") throw new Error("Install requires a successful simulation"); this.workflows.set(draft.workflow.id, clone(draft.workflow)); draft.stage = "LocalInstall"; this.appendAudit("ai.install", `Installed ${draft.workflow.id}`); return { draftId, stage: draft.stage, workflowId: draft.workflow.id, installedAt: now() } }
  private rewrite(input: UiRpcMap["ai.rewrite_platform"]["params"]): PlatformRewriteResult { const draft = this.getDraft(input.draftId); const source = draft.workflow.workflowToml; return { draftId: input.draftId, sourcePlatform: input.sourcePlatform, targetPlatform: input.targetPlatform, source, target: source.replace(/macOS|Windows/g, input.targetPlatform), changes: [`Mapped platform-specific commands to ${input.targetPlatform}`, "Preserved semantic capabilities and risk levels"] } }
  private assertTokens(tokens: ThemeTokens): void {
    for (const mode of ["light", "dark"] as const) { const palette = tokens[mode]; for (const key of ["background", "surface", "border", "text", "mutedText", "accent", "danger"] as const) if (!/^#[0-9A-Fa-f]{6}$/.test(palette[key])) throw new Error(`Invalid ${mode}.${key} color token`); if (!Number.isFinite(palette.radius) || palette.radius < 0 || palette.radius > 24) throw new Error(`Invalid ${mode}.radius token`) }
  }
  private appendAudit(action: string, summary: string): void { const previousHash = this.audit.at(-1)?.hash ?? "genesis"; const entry: AuditEntry = { id: makeId("audit"), at: now(), action, actor: "studio", summary, previousHash, hash: "" }; entry.hash = hash(JSON.stringify({ ...entry, hash: undefined })); this.audit.push(entry) }
  private verifyChain(): ChainVerificationResult { let previousHash = "genesis"; for (const [index, entry] of this.audit.entries()) { const expected = hash(JSON.stringify({ ...entry, hash: undefined })); if (entry.previousHash !== previousHash || entry.hash !== expected) return { valid: false, checked: index, firstInvalidId: entry.id, message: "Audit hash chain is invalid" }; previousHash = entry.hash } return { valid: true, checked: this.audit.length, message: "Audit hash chain verified" } }
}

export function createMemoryControlPlane(seed?: WorkflowRecord): MemoryControlPlane;
export function createMemoryControlPlane(seed?: WorkflowRecord[]): MemoryControlPlane;
export function createMemoryControlPlane(seed?: WorkflowRecord | WorkflowRecord[]): MemoryControlPlane { return new MemoryControlPlane(seed ? (Array.isArray(seed) ? seed : [seed]) : undefined) }
export function createControlPlane(bridge?: SparkflowBridge): SparkflowBridge {
  if (bridge) return bridge;
  if (typeof window !== "undefined" && window.__SPARKFLOW_BRIDGE__) { const injected = window.__SPARKFLOW_BRIDGE__; if ("invoke" in injected && typeof injected.invoke === "function") return { call: (method, params) => injected.invoke!(method, params) as Promise<never> }; return injected as SparkflowBridge }
  return new MemoryControlPlane();
}
export const controlPlane = createControlPlane();
