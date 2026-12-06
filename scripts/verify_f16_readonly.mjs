#!/usr/bin/env node
/** Read-only demo verification. Loads credentials into memory and prints only aggregate status. */
import { readFileSync } from 'node:fs'

const env = Object.fromEntries(readFileSync('.env.f16demo', 'utf8').split(/\r?\n/)
  .filter(line => line && !line.startsWith('#') && line.includes('='))
  .map(line => { const at = line.indexOf('='); return [line.slice(0, at), line.slice(at + 1)] }))
const token = env.FRAUDGUARD_API_TOKEN_ANALISTA
if (!token) throw new Error('demo_analyst_credential_missing')
const root = 'http://127.0.0.1:18001'
const headers = { Authorization: `Bearer ${token}` }
async function get(path) {
  const response = await fetch(root + path, { headers })
  return { status: response.status, body: response.ok ? await response.json() : undefined }
}
const [health, metrics, runs, dna, network] = await Promise.all([
  get('/health'), get('/metricas'), get('/alertas?limite=100'),
  get('/fraud-dna/profiles?limite=10'), get('/fraud-network/snapshots?limite=10'),
])
let reviewedCases = 0
for (const run of runs.body || []) {
  const trace = await get(`/auditoria/${encodeURIComponent(run.run_id)}`)
  reviewedCases += trace.body?.human_decisions?.length ?? 0
}
process.stdout.write(JSON.stringify({
  health_status: health.status,
  database_available: health.body?.base_datos === true,
  mlflow_available: health.body?.mlflow === true,
  llm_enabled: health.body?.llm === true,
  metrics_status: metrics.status,
  runs_status: runs.status,
  run_count: runs.body?.length ?? 0,
  human_review_recorded: reviewedCases > 0,
  reviewed_case_count: reviewedCases,
  dna_status: dna.body?.status,
  dna_snapshots: dna.body?.profiles?.length ?? 0,
  network_status: network.body?.status,
  network_snapshots: network.body?.snapshots?.length ?? 0,
}, null, 2) + '\n')
