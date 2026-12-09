export type ApiError = { detail?: string }
let bearer = ''
export const API_DOCS_URL = import.meta.env.VITE_API_DOCS_URL || 'http://127.0.0.1:8001/docs'
export const setBearer = (value: string) => { bearer = value }
export const hasBearer = () => Boolean(bearer)

export class ApiRequestError extends Error {
  constructor(readonly status: number, readonly statusText: string, message: string, readonly path: string) {
    super(message)
    this.name = 'ApiRequestError'
  }
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  if (bearer) headers.set('Authorization', `Bearer ${bearer}`)
  if (init.body && !(init.body instanceof FormData)) headers.set('Content-Type', 'application/json')
  const response = await fetch(`/api${path}`, { ...init, headers })
  if (!response.ok) {
    let message = `${response.status} ${response.statusText}`
    try { message = (await response.json() as ApiError).detail || message } catch { /* empty */ }
    throw new ApiRequestError(response.status, response.statusText, message, path)
  }
  if (response.status === 204) return undefined as T
  return response.json() as Promise<T>
}

export async function downloadApiFile(path: string, fallbackName: string): Promise<void> {
  const headers = new Headers()
  if (bearer) headers.set('Authorization', `Bearer ${bearer}`)
  const response = await fetch(`/api${path}`, { headers })
  if (!response.ok) {
    let message = `${response.status} ${response.statusText}`
    try { message = (await response.json() as ApiError).detail || message } catch { /* response may be non-JSON */ }
    throw new ApiRequestError(response.status, response.statusText, message, path)
  }
  const blob = await response.blob()
  const disposition = response.headers.get('content-disposition') ?? ''
  const fileName = disposition.match(/filename\*?=(?:UTF-8''|\")?([^;\"]+)/i)?.[1]
  const anchor = document.createElement('a')
  const objectUrl = URL.createObjectURL(blob)
  anchor.href = objectUrl
  anchor.download = fileName ? decodeURIComponent(fileName.replaceAll('"', '').trim()) : fallbackName
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
  URL.revokeObjectURL(objectUrl)
}

export type Health = { estado: string; version: string; datos: string; base_datos: boolean; mlflow: boolean; llm: boolean; modelo_riesgo: string; motivos: string[] }
export type AuthenticatedSession = { role: 'analista' | 'administrador' | 'servicio_airflow' }
export type Metrics = { cortes_procesados: number; cortes_con_error: number; casos?: number; por_categoria?: Record<string, number>; filtrados_como_fp_pct?: number; escalados_al_analista?: number; latencia_s?: { media: number; p95: number; max: number } }
export type DatasetLineage = { display_name: string; source_id: string; source_version: string; namespace: string; key_version: string; pseudonymization_version: string; dataset_hash: string; cut_hash: string; original_filename: string; as_of: string; case_count: number; manifest_hash: string }
export type Run = { run_id: string; inicio: string; fin?: string; estado: string; archivo: string; origen: string; n_casos: number; latencia_s: number; dictamen_reporte: string; conteo_por_categoria: Record<string, number>; resumen_fuente: string; llm_habilitado: boolean; dataset?: DatasetLineage }
export type Case = { case_ref: string; cliente_id: string; categoria: string; confianza: number; fuente: string; motivo: string; escalado_humano: boolean; prioridad: string; score_reglas: number; score_modelo?: number; sin_historial: boolean; n_tx: number; monto_total: number; reglas_activadas: string[]; hallazgos: Array<{ regla_id: string; nombre: string; evidencia: string; transaction_ids: number[] }>; metricas: Record<string, unknown>; decision_analista?: string | null }
export type Detail = Run & { casos: Case[] }
export type InvestigationAvailability = {run_id:string;case_ref:string;investigator_status:'READY'|'DISABLED'|'PROVIDER_UNCONFIGURED';sources:Record<string,string>;source_reasons:Record<string,string|null>;suggested_questions:string[]}
export type InvestigationFinding = {evidence_ref:string;source:string;summary:string;facts:Record<string,string|number|boolean|null>}
export type InvestigationClaim = {kind:'FACT'|'INFERENCE'|'RECOMMENDATION';text:string;topics:string[];evidence_refs:string[]}
export type InvestigationResponse = {investigation_id:string;case_ref:string;mode?:'SINGLE_CASE'|'COMPARE_CASES'|'FULL_RUN';case_refs?:string[];status:'ANSWERED'|'PARTIAL'|'INSUFFICIENT'|'UNAVAILABLE'|'BLOCKED'|'ERROR'|'CONVERSATIONAL'|'OUT_OF_SCOPE'|'UNAUTHORIZED_ACTION'|'CLARIFICATION';intent:string;response_mode:'GENERATED_VERIFIED'|'DETERMINISTIC_VERIFIED'|'INSUFFICIENT'|'CONVERSATIONAL'|'OUT_OF_SCOPE'|'UNAUTHORIZED_ACTION'|'CLARIFICATION';response:string;claims:InvestigationClaim[];conversation_id?:string|null;continuity_token?:string|null;tools_used:string[];findings:InvestigationFinding[];data_gaps:string[];limitations:string[];budget:{logical_calls:number;http_requests:number;tool_calls:number;iterations:number;deadline_seconds:number;latency_ms?:number|null;input_tokens?:number|null;output_tokens?:number|null;reasoning_tokens?:number|null;cost_estimated_usd?:number|null;cost_actual_usd?:number|null;cost_reported_sum_usd?:number|null;cost_complete:boolean;session_budget_usd?:number|null;session_spent_usd?:number|null;session_reserved_usd?:number|null;session_remaining_usd?:number|null}}

export type ResolutionRun = {resolution_run_id:string;operational_run_id:string;status:'CREATED'|'RUNNING'|'COMPLETED'|'PARTIAL'|'FAILED';started_at:string;finished_at?:string|null;eligible_cases:number;processed_cases:number;recommendation_count:number;abstention_count:number;error_count:number;component_version:string;policy_version:string;config_version:string;trace_id:string;performance_metrics:Record<string,number|string>;shadow_mode:true}
export type ResolutionRunOption = Pick<ResolutionRun,'resolution_run_id'|'operational_run_id'|'status'|'started_at'|'finished_at'|'eligible_cases'|'processed_cases'|'recommendation_count'|'shadow_mode'>
export type ResolutionRuns = {items:ResolutionRunOption[];limit:number;offset:number;total:number}
export type ResolutionRecommendation = {recommendation_id:string;resolution_run_id:string;operational_run_id:string;case_ref:string;operational_category:string;action:string;deterministic_action?:string|null;deterministic_rationale?:{text:string;evidence_refs:string[]}|null;generative_proposed_action?:string|null;generative_rationale:Array<{text:string;evidence_refs:string[]}>;generative_evidence_refs:string[];proposal_validation_status:'NOT_PROPOSED'|'ACCEPTED'|'REJECTED'|'UNAVAILABLE';proposal_rejection_reasons:string[];recommendation_origin:string;human_review_still_required:true;rationale?:{text:string;evidence_refs:string[]}|null;facts:Array<{text:string;evidence_refs:string[]}>;inferences:Array<{text:string;evidence_refs:string[]}>;favorable_evidence:Array<{evidence_ref:string;source:string;summary:string;metrics:Record<string,unknown>;limitations:string[]}>;contradictory_evidence:Array<{evidence_ref:string;source:string;summary:string;metrics:Record<string,unknown>;limitations:string[]}>;residual_risk_signals:Array<{text:string;evidence_refs:string[]}>;information_limitations:string[];available_sources:string[];unavailable_sources:string[];abstention_reason?:string|null;created_at:string}
export type ResolutionHumanReviewStatus = 'PENDING_REVIEW'|'ACCEPTED'|'MODIFIED'|'REJECTED'
export type ResolutionHumanReviewRecord = {review_id:string;request_id:string;resolution_run_id:string;operational_run_id:string;recommendation_id:string;case_ref:string;original_action:string;decision:'ACCEPT'|'MODIFY'|'REJECT';modified_action?:string|null;reason?:string|null;actor:string;created_at:string;evidence_refs:string[];human_review_status:Exclude<ResolutionHumanReviewStatus,'PENDING_REVIEW'>}
export type ResolutionHumanReviewSummary = {resolution_run_id:string;total_recommendations:number;reviewed:number;pending:number;accepted:number;modified:number;rejected:number;coverage_percent:number}
export type ResolutionReviewPreviewItem = {case_ref:string;recommendation_id:string;action?:string;original_action:string;operational_category:string;rationale?:{text:string;evidence_refs:string[]}|null;favorable_evidence?:Array<{evidence_ref:string;source:string;summary:string;metrics:Record<string,unknown>;limitations:string[]}>;contradictory_evidence?:Array<{evidence_ref:string;source:string;summary:string;metrics:Record<string,unknown>;limitations:string[]}>;facts?:Array<{text:string;evidence_refs:string[]}>;inferences?:Array<{text:string;evidence_refs:string[]}>;human_review?:ResolutionHumanReviewRecord|null;human_review_status:ResolutionHumanReviewStatus;eligible:boolean;eligibility_reason:string;summary?:string;review_id?:string|null}
export type ResolutionReviewPreview = {resolution_run_id:string;operational_run_id:string;total:number;compact:boolean;items:ResolutionReviewPreviewItem[]}
export type ResolutionCandidateSummary = {case_ref:string;operational_category:string;priority?:string|null;model_score?:number|null;rule_score?:number|null;rule_ids:string[];deterministic_action?:string|null;generative_proposed_action?:string|null;action:string;recommendation_origin:string;proposal_validation_status:string;generative_status?:string;residual_risk_codes:string[];human_review_still_required:boolean;human_review_status:ResolutionHumanReviewStatus;human_review?:ResolutionHumanReviewRecord|null}
export type ResolutionRecommendationPage = {items:ResolutionCandidateSummary[];total:number;limit:number;offset:number;filters?:Record<string,unknown>}
export type ResolutionSummary = {resolution_run_id:string;operational_run_id:string;status:string;shadow_mode:true;total_cases:number;processed_cases:number;actions:Record<string,number>;deterministic_coverage:number;deterministic_only_cases:number;generative_coverage:number;proposal_validation:Record<string,number>;recommendation_origins:Record<string,number>;policy_version:string;policy_profile:string;errors:number;limitations:string[]}
export type ResolutionCapabilities = {enabled:boolean;shadow_mode_required:true;deterministic_start_available:boolean;generative_start_available:boolean;generative_requires_administrator:boolean;max_cases:number;max_cost_usd_per_run:number;max_output_tokens:number;deadline_seconds:number;profiles:string[]}
