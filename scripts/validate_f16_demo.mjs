#!/usr/bin/env node
/** Isolated local smoke check. Reads analyst credential into memory and never prints it. */
import { readFileSync } from 'node:fs'

const env = Object.fromEntries(readFileSync('.env.f16demo', 'utf8').split(/\r?\n/)
  .filter(line => line && !line.startsWith('#') && line.includes('='))
  .map(line => { const at = line.indexOf('='); return [line.slice(0, at), line.slice(at + 1)] }))
const token = env.FRAUDGUARD_API_TOKEN_ANALISTA
if (!token) throw new Error('demo_analyst_credential_missing')
const base = 'http://127.0.0.1:18001'
const auth = { Authorization: `Bearer ${token}` }
const results = {}
async function request(name, path, options = {}, useAuth = true) {
  const response = await fetch(base + path, { ...options, headers: {
    ...(options.body ? { 'Content-Type': 'application/json' } : {}),
    ...(useAuth ? auth : {}), ...options.headers,
  } })
  let payload = null
  try { payload = await response.json() } catch { /* status only */ }
  results[name] = { status: response.status }
  if (!response.ok && payload?.detail) {
    results[name].error = Array.isArray(payload.detail)
      ? payload.detail.map(({ loc, type, msg }) => ({ loc, type, msg }))
      : payload.detail
  }
  return { response, payload }
}

const anon = await request('anonymous_metrics', '/metricas', {}, false)
if (anon.response.status !== 401) throw new Error('anonymous_auth_check_failed')
const health = await request('health', '/health', {}, false)
const metrics = await request('metrics_before', '/metricas')
const inbox = await request('inbox', '/bandeja')
const priorRuns = await request('runs_before', '/alertas?limite=20')
if (metrics.response.status !== 200 || inbox.response.status !== 200) throw new Error('api_auth_smoke_failed')

let runId = ''
if (!priorRuns.payload?.length) {
  const selected = (inbox.payload?.reportes || []).find(item => !item.procesado)
  if (selected) {
    const processed = await request('process_synthetic_cut', `/cortes/bandeja/${encodeURIComponent(selected.archivo)}`, { method: 'POST' })
    if (processed.response.ok) runId = processed.payload.run_id
  }
}
const runs = priorRuns
results.runs = { status: runs.response.status, count: runs.payload?.length ?? 0 }
if (!runId) runId = runs.payload?.[0]?.run_id || ''
let detail
if (runId) {
  detail = await request('case_detail', `/alertas/${runId}`)
  if (detail.response.ok && detail.payload.casos?.length) {
    const first = detail.payload.casos[0]
    const review = await request('human_review', `/alertas/${runId}/revision`, {
      method: 'POST', body: JSON.stringify({ segundos: 1, decisiones: [{
        cliente_id: first.cliente_id, decision_analista: first.categoria,
        comentario: 'Synthetic F16 demonstration acceptance review',
      }] }), headers: { 'Content-Type': 'application/json' },
    })
    results.human_review = { status: review.response.status, cases: review.payload?.casos ?? null }
  }
}
await request('metrics_after', '/metricas')
const dna = await request('fraud_dna', '/fraud-dna/profiles?limite=10')
if (dna.response.ok && dna.payload.profiles?.length) {
  const snapshot = await request('fraud_dna_detail', `/fraud-dna/profiles/${dna.payload.profiles[0].snapshot_id}`)
  results.fraud_dna.status = dna.response.status
  results.fraud_dna.snapshots = dna.payload.profiles.length
}
const network = await request('fraud_network', '/fraud-network/snapshots')
if (network.response.ok && network.payload.snapshots?.length) {
  const graph = await request('fraud_network_graph', `/fraud-network/snapshots/${network.payload.snapshots[0].snapshot_id}`)
  results.fraud_network.nodes = graph.payload?.nodes?.length ?? 0
  results.fraud_network.edges = graph.payload?.edges?.length ?? 0
}
const memory = await request('fraud_memory', '/fraud-memory/search', {
  method: 'POST', body: JSON.stringify({ query: 'human review escalation policy', top_k: 5, sources: [] }),
})
results.fraud_memory.results = memory.payload?.results?.length ?? 0
const investigator = await request('investigator_safe_mode', '/investigations', {
  method: 'POST', body: JSON.stringify({ run_id: runId || '00000000000000000000000000000000', case_id: 1, question: 'Summarize verified case evidence' }),
})
results.summary = {
  demo_data: health.payload?.datos,
  llm_disabled: health.payload?.llm === false,
  processed_runs: runs.payload?.length ?? 0,
  synthetic_case_count: detail?.payload?.casos?.length ?? 0,
  dna_status: dna.payload?.status,
  network_status: network.payload?.status,
  rag_strategy: memory.payload?.strategy,
  investigator_contract_available: investigator.response.status === 200,
}
console.log(JSON.stringify(results, null, 2))
