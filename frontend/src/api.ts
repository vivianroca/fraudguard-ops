export type ApiError = { detail?: string }
let bearer = ''
export const setBearer = (value: string) => { bearer = value }
export const hasBearer = () => Boolean(bearer)

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  if (bearer) headers.set('Authorization', `Bearer ${bearer}`)
  if (init.body && !(init.body instanceof FormData)) headers.set('Content-Type', 'application/json')
  const response = await fetch(`/api${path}`, { ...init, headers })
  if (!response.ok) {
    let message = `${response.status} ${response.statusText}`
    try { message = (await response.json() as ApiError).detail || message } catch { /* empty */ }
    throw new Error(message)
  }
  if (response.status === 204) return undefined as T
  return response.json() as Promise<T>
}

export type Health = { estado: string; version: string; datos: string; base_datos: boolean; mlflow: boolean; llm: boolean; modelo_riesgo: string; motivos: string[] }
export type Metrics = { cortes_procesados: number; cortes_con_error: number; casos?: number; por_categoria?: Record<string, number>; filtrados_como_fp_pct?: number; escalados_al_analista?: number; latencia_s?: { media: number; p95: number; max: number } }
export type Run = { run_id: string; inicio: string; fin?: string; estado: string; archivo: string; origen: string; n_casos: number; latencia_s: number; dictamen_reporte: string; conteo_por_categoria: Record<string, number>; resumen_fuente: string; llm_habilitado: boolean }
export type Case = { case_ref: string; cliente_id: string; categoria: string; confianza: number; fuente: string; motivo: string; escalado_humano: boolean; prioridad: string; score_reglas: number; score_modelo?: number; sin_historial: boolean; n_tx: number; monto_total: number; reglas_activadas: string[]; hallazgos: Array<{ regla_id: string; nombre: string; evidencia: string; transaction_ids: number[] }>; metricas: Record<string, unknown>; decision_analista?: string | null }
export type Detail = Run & { casos: Case[] }
export type InvestigationAvailability = {run_id:string;case_ref:string;investigator_status:'READY'|'DISABLED'|'PROVIDER_UNCONFIGURED';sources:Record<string,string>;source_reasons:Record<string,string|null>;suggested_questions:string[]}
export type InvestigationFinding = {evidence_ref:string;source:string;summary:string;facts:Record<string,string|number|boolean|null>}
export type InvestigationResponse = {investigation_id:string;case_ref:string;mode?:'SINGLE_CASE'|'COMPARE_CASES'|'FULL_RUN';case_refs?:string[];status:'ANSWERED'|'PARTIAL'|'INSUFFICIENT'|'UNAVAILABLE'|'BLOCKED'|'ERROR';response_mode:'GENERATED_VERIFIED'|'DETERMINISTIC_VERIFIED'|'INSUFFICIENT';response:string;tools_used:string[];findings:InvestigationFinding[];data_gaps:string[];limitations:string[];budget:{logical_calls:number;http_requests:number;tool_calls:number;iterations:number;deadline_seconds:number;latency_ms?:number|null;input_tokens?:number|null;output_tokens?:number|null;reasoning_tokens?:number|null;cost_estimated_usd?:number|null;cost_actual_usd?:number|null;cost_reported_sum_usd?:number|null;cost_complete:boolean;session_budget_usd?:number|null;session_spent_usd?:number|null;session_reserved_usd?:number|null;session_remaining_usd?:number|null}}
