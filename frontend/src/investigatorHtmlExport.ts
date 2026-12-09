import type { InvestigationResponse } from './api'

export type ExportMessage = {
  id: string
  role: 'analyst' | 'investigator'
  question?: string
  answer?: InvestigationResponse
  error?: string
  pending?: boolean
  timestamp?: string
}

export type InvestigatorExportAudit = {
  records?: Array<Record<string, unknown>>
  tools?: Array<Record<string, unknown>>
  http_requests?: Array<Record<string, unknown>>
  findings?: Array<Record<string, unknown>>
  context_events?: Array<Record<string, unknown>>
  analytical_context?: { status: string; state?: Record<string, unknown>; reason?: string; version?: number; created_at?: string } | null
  transcript_persisted?: boolean
  export_audited?: boolean
}

export type InvestigatorExportScope = {
  conversationId?: string
  operationalRunId?: string
  resolutionRunId?: string
  authorizedCaseRefs: string[]
  scopeLabel: string
  filters: Record<string, string | number | boolean | string[] | null>
  groups?: { group_a: string[]; group_b: string[] }
}

const redactionRules: Array<[RegExp, string]> = [
  [/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/gi, '[PRIVATE KEY REDACTED]'],
  [/\bsk-or-v1-[A-Za-z0-9_-]{16,}\b/g, '[SECRET REDACTED]'],
  [/\bsk-[A-Za-z0-9_-]{24,}\b/g, '[SECRET REDACTED]'],
  [/\bBearer\s+[A-Za-z0-9._~+/-]{16,}={0,2}/gi, 'Bearer [TOKEN REDACTED]'],
  [/(\b(?:OPENROUTER_API_KEY|FRAUDGUARD_API_TOKEN(?:_ADMIN|_ANALISTA|_AIRFLOW)?|PASSWORD|SECRET|HASH_SALT)\s*[=:]\s*)[^\s,;]+/gi, '$1[REDACTED]'],
  [/(\b[a-z][a-z0-9+.-]*:\/\/[^:/\s]+:)[^@/\s]+(@)/gi, '$1[REDACTED]$2'],
]

export function redactSensitiveText(value: unknown): string {
  let text = String(value ?? '')
  for (const [pattern, replacement] of redactionRules) text = text.replace(pattern, replacement)
  return text.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '')
}

export function escapeHtml(value: unknown): string {
  return redactSensitiveText(value).replace(/[&<>"']/g, char => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[char]!)
}

function valueOrUnknown(value: unknown, suffix = ''): string {
  if (value === null || value === undefined || value === '') return 'Unavailable'
  if (typeof value === 'number' && !Number.isFinite(value)) return 'Unavailable'
  return `${value}${suffix}`
}

function formatCost(value: unknown): string {
  return typeof value === 'number' && Number.isFinite(value) ? `USD ${value.toFixed(6)}` : 'Unavailable'
}

function sumKnown(values: Array<number | null | undefined>): string {
  const present = values.filter((value): value is number => typeof value === 'number' && Number.isFinite(value))
  if (!present.length) return 'Unavailable'
  const total = present.reduce((sum, value) => sum + value, 0)
  return present.length === values.length ? String(total) : `${total} known · ${present.length}/${values.length} records`
}

function durationSum(values: Array<number | null | undefined>): string {
  const value = sumKnown(values)
  return value === 'Unavailable' ? value : `${value} s`
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {}
}

function jsonBlock(value: unknown): string {
  return `<pre>${escapeHtml(JSON.stringify(value, null, 2))}</pre>`
}

function table(headers: string[], rows: unknown[][]): string {
  return `<div class="table-wrap"><table><thead><tr>${headers.map(item => `<th>${escapeHtml(item)}</th>`).join('')}</tr></thead><tbody>${rows.length
    ? rows.map(row => `<tr>${row.map(item => `<td>${escapeHtml(item)}</td>`).join('')}</tr>`).join('')
    : `<tr><td colspan="${headers.length}" class="unknown">No persisted rows available</td></tr>`}</tbody></table></div>`
}

function uniqueAnswers(messages: ExportMessage[]): InvestigationResponse[] {
  const byId = new Map<string, InvestigationResponse>()
  for (const message of messages) if (message.answer?.investigation_id) byId.set(message.answer.investigation_id, message.answer)
  return [...byId.values()]
}

function currentStatusCounts(answers: InvestigationResponse[]): string {
  const counts = answers.reduce<Record<string, number>>((result, answer) => {
    result[answer.status] = (result[answer.status] ?? 0) + 1
    return result
  }, {})
  return Object.entries(counts).map(([key, count]) => `${key}: ${count}`).join(' · ') || 'No completed responses'
}

export function buildInvestigatorHtml(messages: ExportMessage[], scope: InvestigatorExportScope,
                                      audit: InvestigatorExportAudit, exportedAt = new Date().toISOString()): string {
  const answers = uniqueAnswers(messages)
  const records = new Map((audit.records ?? []).map(row => [String(row.investigation_id ?? ''), row]))
  const tools = audit.tools ?? []
  const httpRequests = audit.http_requests ?? []
  const findings = audit.findings ?? []
  const contextEvents = audit.context_events ?? []
  const aliasesWithEvidence = [...new Set([
    ...findings.flatMap(row => {
    const facts = asRecord(row.facts)
    const alias = facts.case_ref ?? facts.case_alias
    return typeof alias === 'string' && /^CASE-\d{4}$/.test(alias) ? [alias] : []
    }),
    ...answers.flatMap(answer => answer.findings.flatMap(finding => {
      const alias = finding.facts.case_ref ?? finding.facts.case_alias
      return typeof alias === 'string' && /^CASE-\d{4}$/.test(alias) ? [alias] : []
    })),
  ])].sort()
  const aliasesInResponseScope = [...new Set(answers.flatMap(answer =>
    [...(answer.case_refs ?? []), answer.case_ref].filter(alias => /^CASE-\d{4}$/.test(alias))))].sort()
  const confirmedCosts = answers.map(answer => {
    const record = records.get(answer.investigation_id) ?? {}
    const budget = answer.budget
    const complete = typeof budget.cost_complete === 'boolean' ? budget.cost_complete : record.cost_complete
    if (complete !== true) return null
    return budget.cost_actual_usd ?? budget.cost_reported_sum_usd ??
      (typeof record.cost_usd === 'number' ? record.cost_usd : null) ??
      (typeof record.cost_reported_sum_usd === 'number' ? record.cost_reported_sum_usd : null)
  })
  const unknownCostCount = answers.filter(answer => {
    const record = records.get(answer.investigation_id) ?? {}
    const complete = typeof answer.budget.cost_complete === 'boolean' ? answer.budget.cost_complete : record.cost_complete
    return complete !== true
  }).length
  const inputTokens = answers.map(answer => answer.budget.input_tokens ?? numberValue(records.get(answer.investigation_id)?.input_tokens))
  const outputTokens = answers.map(answer => answer.budget.output_tokens ?? numberValue(records.get(answer.investigation_id)?.output_tokens))
  const reasoningTokens = answers.map(answer => answer.budget.reasoning_tokens ?? numberValue(records.get(answer.investigation_id)?.reasoning_tokens))
  const logicalCalls = answers.map(answer => answer.budget.logical_calls ?? numberValue(records.get(answer.investigation_id)?.logical_calls))
  const httpCounts = answers.map(answer => answer.budget.http_requests ?? numberValue(records.get(answer.investigation_id)?.http_requests))
  const toolCounts = answers.map(answer => answer.budget.tool_calls ?? numberValue(records.get(answer.investigation_id)?.tool_calls))
  const latency = answers.map(answer => answer.budget.latency_ms ?? numberValue(records.get(answer.investigation_id)?.latency_ms))
  const earliest = messages.map(item => item.timestamp).filter((item): item is string => Boolean(item)).sort()[0]
  const investigationDate = earliest ?? 'Unavailable'
  const aliasesAuthorized = [...new Set(scope.authorizedCaseRefs)].sort()

  const turnHtml = messages.map((message, index) => {
    const answer = message.answer
    const record = answer ? records.get(answer.investigation_id) ?? {} : {}
    const localTools = tools.filter(row => row.investigation_id === answer?.investigation_id)
    const localRequests = httpRequests.filter(row => row.investigation_id === answer?.investigation_id)
    const localFindings = findings.filter(row => row.investigation_id === answer?.investigation_id)
    const localContext = contextEvents.filter(row => row.investigation_id === answer?.investigation_id)
    const renderEvidence = answer ? `
      <h4>Verified findings</h4>${answer.findings.length ? answer.findings.map(item => `<article class="evidence"><b>${escapeHtml(item.source)} · ${escapeHtml(item.evidence_ref)}</b><p>${escapeHtml(item.summary)}</p>${jsonBlock(item.facts)}</article>`).join('') : '<p class="unknown">No verified findings were returned.</p>'}
      <h4>Claims and evidence references</h4>${answer.claims.length ? answer.claims.map(item => `<article class="evidence"><b>${escapeHtml(item.kind)}</b><p>${escapeHtml(item.text)}</p><p class="refs">Evidence refs: ${escapeHtml(item.evidence_refs.join(', ') || 'Unavailable')}</p></article>`).join('') : '<p class="unknown">No structured claims were recorded.</p>'}
      <h4>Persisted findings</h4>${table(['Reference','Source','Summary','Facts'], localFindings.map(row => [row.evidence_ref, row.source, row.summary, JSON.stringify(row.facts ?? {})]))}
      <p class="muted">Rule identifiers and official names are preserved as recorded in the original claims/findings. Evidence values are not recomputed.</p>` : '<p class="unknown">No answer or evidence record is available for this turn.</p>'
    const renderTools = answer ? `
      <p><b>Tools actually used (response):</b> ${escapeHtml(answer.tools_used.join(', ') || 'None recorded')}.</p>
      <p><b>Persisted executions:</b> requested/executed MCP tool calls and their recorded status, order, latency, and evidence refs. Tool availability is not represented as execution.</p>
      ${table(['Order','Requested','Executed','Status','Reason','Latency ms','Evidence refs'], localTools.map((row, order) => [order + 1, row.requested_tool, row.executed_tool ?? 'Not executed', row.status, row.reason ?? 'Unavailable', row.latency_ms, row.evidence_refs ?? []]))}
      ${localTools.length ? '' : '<p class="unknown">Per-tool execution rows are not available for this historical turn; the response-level tools_used list is the only recorded tool summary.</p>'}
      ${localRequests.length ? `<h4>Provider HTTP requests</h4>${table(['Sequence','Model','Provider','Status','HTTP','Latency ms','Input','Output','Reasoning','Cost','Finish reason'], localRequests.map(row => [row.sequence, row.effective_model ?? row.model, row.provider ?? 'Unavailable', row.status, row.status_code ?? 'Unavailable', row.latency_ms ?? 'Unavailable', row.input_tokens ?? 'Unavailable', row.output_tokens ?? 'Unavailable', row.reasoning_tokens ?? 'Unavailable', formatCost(row.cost_usd), row.finish_reason ?? 'Unavailable']))}` : '<p class="unknown">No per-request HTTP rows are available.</p>'}` : '<p class="unknown">No investigation execution is linked to this turn.</p>'
    const renderContext = `<p><b>Workspace scope at export:</b> ${escapeHtml(scope.scopeLabel)}</p>
      <p><b>Operational Run:</b> ${escapeHtml(record.operational_run_id ?? scope.operationalRunId ?? 'Unavailable')} · <b>Resolution Run:</b> ${escapeHtml(record.resolution_run_id ?? scope.resolutionRunId ?? 'Not applicable')}</p>
      <p><b>Response mode:</b> ${escapeHtml(answer?.mode ?? 'Unavailable')} · <b>Aliases in this response scope:</b> ${escapeHtml(answer?.case_refs?.join(', ') || (/^CASE-\d{4}$/.test(answer?.case_ref ?? '') ? answer?.case_ref : 'Unavailable'))}</p>
      <p><b>Authorized aliases shown in workspace at export:</b> ${escapeHtml(aliasesAuthorized.join(', ') || 'Unavailable')}</p>
      <p><b>Aliases present in persisted findings:</b> ${escapeHtml(aliasesWithEvidence.join(', ') || 'No case aliases explicitly persisted')}</p>
      <p><b>Filters applied in workspace at export:</b></p>${jsonBlock(scope.filters)}
      ${scope.groups ? `<p><b>Resolution groups A/B:</b></p>${jsonBlock(scope.groups)}` : ''}
      <p><b>Persisted analytical context:</b> ${escapeHtml(audit.analytical_context?.status ?? 'Unavailable')}${audit.analytical_context?.version != null ? ` · version ${escapeHtml(audit.analytical_context.version)}` : ''}</p>
      ${audit.analytical_context?.state ? jsonBlock(audit.analytical_context.state) : '<p class="unknown">Structured analytical memory was not returned or is unavailable.</p>'}
      ${localContext.length ? table(['Referent','Group ID','Group case count','Source turn','Selected tool','Parse','Finish','Fallback','Recorded'], localContext.map(row => [row.referent_status, row.group_id ?? 'Unavailable', row.group_case_count ?? 'Unavailable', row.source_turn ?? 'Unavailable', row.selected_tool ?? 'Unavailable', row.parse_status ?? 'Unavailable', row.finish_reason ?? 'Unavailable', row.fallback_cause ?? 'Unavailable', row.recorded_at])) : '<p class="unknown">No analytical reference-resolution events were persisted for this turn.</p>'}
      <p class="muted">Filters above describe the workspace when Export HTML was pressed; filters are not persisted per turn unless represented in the structured analytical context.</p>`
    const renderLimitations = answer ? `<p><b>Data gaps:</b> ${escapeHtml(answer.data_gaps.join(' · ') || 'None recorded')}</p>
      <p><b>Limitations:</b> ${escapeHtml(answer.limitations.join(' · ') || 'None recorded')}</p>
      <p><b>Stop reason:</b> ${escapeHtml(record.stop_reason ?? 'Unavailable')} · <b>Fallback:</b> ${escapeHtml(localContext.map(row => row.fallback_cause).filter(Boolean).join(', ') || 'Unavailable')}</p>` : `<p>${escapeHtml(message.error ?? (message.pending ? 'Investigation was still running at export time.' : 'No result recorded.'))}</p>`
    const renderTelemetry = answer ? `<div class="grid telemetry">
      ${metric('Model', record.effective_model ?? record.llm_model ?? 'Unavailable')}${metric('Provider', record.provider ?? 'Unavailable')}${metric('Configuration version', record.configuration_version ?? 'Unavailable')}
      ${metric('Logical calls', valueOrUnknown(answer.budget.logical_calls))}${metric('HTTP requests', valueOrUnknown(answer.budget.http_requests))}${metric('MCP tools', valueOrUnknown(answer.budget.tool_calls))}${metric('Planner iterations', valueOrUnknown(answer.budget.iterations))}
      ${metric('Input tokens', valueOrUnknown(answer.budget.input_tokens ?? record.input_tokens))}${metric('Output tokens', valueOrUnknown(answer.budget.output_tokens ?? record.output_tokens))}${metric('Reasoning tokens', valueOrUnknown(answer.budget.reasoning_tokens ?? record.reasoning_tokens))}
      ${metric('Confirmed cost', answer.budget.cost_complete ? formatCost(answer.budget.cost_actual_usd ?? answer.budget.cost_reported_sum_usd) : 'Unavailable')}${metric('Unknown cost exposure', answer.budget.cost_complete ? 'None reported' : 'Unknown / unquantified')}${metric('Latency ms', valueOrUnknown(answer.budget.latency_ms ?? record.latency_ms))}
      ${metric('Finish reason', record.finish_reason ?? 'Unavailable')}${metric('Stop reason', record.stop_reason ?? 'Unavailable')}${metric('Configuration values', 'Not persisted in an exportable allowlist; version shown above')}</div>
      <p class="muted">Reasoning tokens are shown as a separate provider-reported metric; they are not added to output tokens. Values unavailable in source records remain unavailable.</p>` : '<p class="unknown">No telemetry record is available for this turn.</p>'
    const body = message.role === 'analyst'
      ? `<div class="bubble analyst"><span>ANALYST QUESTION</span><p>${escapeHtml(message.question ?? '')}</p></div>`
      : `<div class="bubble investigator"><div class="status"><b>${escapeHtml(answer?.status ?? (message.pending ? 'IN_PROGRESS' : 'NO_RESPONSE'))}</b><span>${escapeHtml(answer?.intent ?? '')} · ${escapeHtml(answer?.response_mode ?? '')}</span><time>${escapeHtml(message.timestamp ?? 'Timestamp unavailable')}</time></div>${answer ? `<p class="answer">${escapeHtml(answer.response)}</p>` : `<p class="answer">${escapeHtml(message.error ?? (message.pending ? 'Investigation was in progress when exported.' : 'No response was recorded.'))}</p>`}
      <details><summary>Evidence</summary>${renderEvidence}</details><details><summary>Tools</summary>${renderTools}</details><details><summary>Analytical Context</summary>${renderContext}</details><details><summary>Limitations</summary>${renderLimitations}</details><details><summary>Telemetry</summary>${renderTelemetry}</details></div>`
    return `<section class="turn"><div class="turn-head"><span>Turn ${index + 1}</span><time>${escapeHtml(message.timestamp ?? 'Timestamp unavailable')}</time>${answer ? `<code>Investigation ${escapeHtml(answer.investigation_id)}</code>` : ''}</div>${body}</section>`
  }).join('')

  const aggregateCost = confirmedCosts.some(value => value !== null)
    ? `USD ${confirmedCosts.reduce<number>((total, value) => total + (value ?? 0), 0).toFixed(6)}${confirmedCosts.some(value => value === null) ? ' · confirmed rows only' : ''}`
    : 'Unavailable'
  const unanswered = messages.filter(item => item.role === 'investigator' && !item.answer).length
  const integrityNotice = audit.transcript_persisted === false
    ? 'Transcript source: all turns currently available in this browser session. The backend does not persist raw questions or answers; turns lost before export cannot be recovered. This export is complete only relative to the currently loaded conversation.'
    : 'Transcript completeness follows the source records returned for this export.'
  const status = currentStatusCounts(answers)
  const sourceRun = scope.operationalRunId || 'Unavailable'
  const conversationId = scope.conversationId ?? messages.find(item => item.answer?.conversation_id)?.answer?.conversation_id
  const exportId = conversationId ?? 'Unavailable'
  const summary = `<div class="grid summary">
    ${metric('Conversation turns', messages.filter(item => item.role === 'analyst').length)}${metric('Investigations', answers.length)}${metric('Case aliases in response scope', aliasesInResponseScope.length || 'Unavailable')}${metric('Case aliases in workspace scope at export', aliasesAuthorized.length || 'Unavailable')}${metric('Case aliases explicit in findings', aliasesWithEvidence.length || 'Unavailable')}
    ${metric('Tools used', [...new Set(answers.flatMap(answer => answer.tools_used))].join(', ') || 'Unavailable')}${metric('MCP calls', sumKnown(toolCounts))}${metric('HTTP requests', sumKnown(httpCounts))}${metric('Logical calls', sumKnown(logicalCalls))}
    ${metric('Input tokens', sumKnown(inputTokens))}${metric('Output tokens', sumKnown(outputTokens))}${metric('Reasoning tokens', sumKnown(reasoningTokens))}${metric('Confirmed cost', aggregateCost)}
    ${metric('Unknown cost exposure', unknownCostCount ? `Unknown / unquantified · ${unknownCostCount} turn(s)` : answers.length ? 'None reported' : 'Unavailable')}${metric('Elapsed response time', durationSum(latency.map(value => value == null ? null : value / 1000)))}${metric('Answer states', status)}${metric('Turns without answer', unanswered)}
  </div><p class="muted">Aggregates use distinct investigation IDs. Response-scope aliases and workspace aliases are reported separately; FULL_RUN aggregate analysis does not imply individual tool execution for each alias. Reasoning tokens are separate and are not added to output tokens. Cost is summed only for complete, confirmed records; unknown exposure is never rendered as zero.</p>`

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'none'; connect-src 'none'; img-src data:; font-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>Historical Investigation Record · FraudGuard Ops</title>
<style>
:root{color-scheme:dark;--bg:#08111e;--panel:#111e30;--border:#293c55;--ink:#e8eef5;--muted:#91a2b7;--teal:#4bd8c6;--violet:#b8a6ff;--amber:#f3cc68}*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at top,#14243a 0,#08111e 58%);color:var(--ink);font:15px/1.55 Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}main{max-width:1180px;margin:auto;padding:34px 22px 70px}header{border:1px solid var(--border);border-radius:15px;background:#111e30dd;padding:25px;box-shadow:0 16px 44px #0005}header .eyebrow{color:var(--teal);font-size:11px;font-weight:800;letter-spacing:1.8px}h1{font-size:clamp(26px,4vw,42px);line-height:1.1;margin:9px 0}h2{font-size:22px;margin:32px 0 12px}h3{font-size:17px;margin:5px 0 12px}h4{font-size:14px;color:var(--teal);margin:20px 0 9px}.subtitle,.muted{color:var(--muted)}.record-meta{display:flex;flex-wrap:wrap;gap:7px 20px;color:var(--muted);font-size:12px;margin-top:14px}.notice{margin-top:16px;padding:12px 14px;border-left:3px solid var(--amber);background:#332b1c;color:#f4e4b6;border-radius:4px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:9px;margin:14px 0}.grid>div{min-width:0;padding:11px 12px;background:#101b2b;border:1px solid var(--border);border-radius:8px}.grid span{display:block;color:var(--muted);font-size:11px}.grid b{display:block;color:var(--ink);font-size:13px;margin-top:4px;overflow-wrap:anywhere}.turn{margin:18px 0;padding:16px;border:1px solid var(--border);border-radius:12px;background:#0d1929c9}.turn-head{display:flex;align-items:center;flex-wrap:wrap;gap:8px 15px;color:var(--muted);font-size:11px;margin-bottom:13px}.turn-head span{color:var(--teal);font-weight:800}.turn-head code{margin-left:auto}.bubble{max-width:100%;padding:14px 16px;border:1px solid var(--border);border-radius:9px;background:#111e30}.bubble.analyst{max-width:82%;margin-left:auto;background:#142b3b;border-color:#315369}.bubble>span,.status b{font-size:10px;letter-spacing:.7px;color:var(--teal)}.bubble p{white-space:pre-wrap;overflow-wrap:anywhere}.bubble .answer{font-size:16px;line-height:1.7}.status{display:flex;align-items:center;flex-wrap:wrap;gap:8px;color:var(--muted);font-size:11px}.status time{margin-left:auto}.status b{padding:4px 8px;border-radius:20px;background:#153a37}.refs,code{color:var(--violet);overflow-wrap:anywhere}details{margin-top:10px;border-top:1px solid var(--border);padding-top:9px}summary{cursor:pointer;color:#c9d5e3;font-weight:700;list-style:none}summary::-webkit-details-marker{display:none}summary:after{content:'+';float:right;color:var(--teal);font-size:18px}details[open]>summary:after{content:'−'}.evidence{margin:10px 0;padding:11px;border:1px solid #25364d;border-radius:7px;background:#0b1523}.evidence b{color:var(--teal)}pre{max-height:420px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;background:#080f1a;border:1px solid #1e2b3d;border-radius:6px;padding:11px;color:#c4d1df;font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}.table-wrap{overflow:auto;margin:8px 0}table{border-collapse:collapse;width:100%;min-width:650px;font-size:12px}th,td{text-align:left;vertical-align:top;padding:8px;border:1px solid var(--border);overflow-wrap:anywhere}th{background:#17263a;color:var(--teal)}td{color:#d0dae5}.unknown{color:var(--amber)}footer{border-top:1px solid var(--border);padding-top:18px;margin-top:36px;color:var(--muted);font-size:11px}@media(max-width:650px){main{padding:16px 10px 40px}.bubble.analyst{max-width:100%}.turn{padding:10px}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}}@media print{ :root{color-scheme:light;--bg:white;--panel:white;--border:#aab2bd;--ink:#111827;--muted:#475569;--teal:#0f766e;--violet:#5b21b6;--amber:#92400e}body{background:white;color:#111827;font-size:10pt}main{max-width:none;padding:0}header,.turn,.bubble,.evidence,.grid>div{background:white!important;box-shadow:none;break-inside:avoid}details{break-inside:avoid}details:not([open])>*:not(summary){display:none}pre{max-height:none;white-space:pre-wrap;color:#111827;background:#f8fafc}th,td{color:#111827}a{color:#111827}}
</style></head><body><main><header><span class="eyebrow">FRAUDGUARD OPS · EVIDENCE FIRST</span><h1>Historical Investigation Record</h1><p class="subtitle">Read-only experimental record · no new analysis was generated while exporting.</p><div class="record-meta"><span>Investigation date: ${escapeHtml(investigationDate)}</span><span>Export date: ${escapeHtml(exportedAt)}</span><span>Operational Run: ${escapeHtml(sourceRun)}</span><span>Resolution Run: ${escapeHtml(scope.resolutionRunId ?? 'Not applicable')}</span><span>Conversation reference: ${escapeHtml(exportId)}</span></div><div class="notice">${escapeHtml(integrityNotice)}</div></header>
<section><h2>Conversation summary</h2>${summary}</section><section><h2>Conversation transcript</h2>${turnHtml || '<p class="unknown">No turns are available in this conversation.</p>'}</section><footer><b>FraudGuard Ops · Historical Investigation Record</b><p>Read-only export. It does not approve cases, change recommendations, invoke tools, or contact a model provider. Sensitive-looking credential values are redacted during rendering.</p><p>Conversation ID: ${escapeHtml(conversationId ?? 'Unavailable')} · Export audit: ${audit.export_audited ? 'recorded by the authenticated API' : 'not confirmed'} · API audit metadata: ${answers.length ? 'included where persisted and authorized' : 'unavailable'}</p></footer></main></body></html>`
}

function numberValue(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

function metric(label: unknown, value: unknown): string {
  return `<div><span>${escapeHtml(label)}</span><b>${escapeHtml(value)}</b></div>`
}

export function investigatorExportFilename(scope: InvestigatorExportScope, now = new Date()): string {
  const date = now.toISOString().slice(0, 10)
  const conversation = `conversation-${scope.conversationId?.slice(0, 8) ?? 'session'}`
  const operational = scope.operationalRunId ? `-run-${scope.operationalRunId.slice(0, 8)}` : ''
  const run = scope.resolutionRunId ? `-resolution-${scope.resolutionRunId.slice(0, 8)}` : ''
  return `fraudguard-investigation-${date}-${conversation}${operational}${run}.html`.replace(/[^A-Za-z0-9._-]/g, '-')
}

export function downloadInvestigatorHtml(html: string, filename: string): void {
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.style.display = 'none'
  document.body.appendChild(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 0)
}
