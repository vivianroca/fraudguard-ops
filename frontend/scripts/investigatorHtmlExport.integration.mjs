import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright'

const frontendDirectory = fileURLToPath(new URL('../', import.meta.url))
const server = spawn('./node_modules/.bin/vite', ['--host', '127.0.0.1', '--port', '4174', '--strictPort'], {
  cwd: frontendDirectory, stdio: 'ignore',
})
let browser
try {
  let ready = false
  for (let attempt = 0; attempt < 60; attempt++) {
    try { ready = (await fetch('http://127.0.0.1:4174/scripts/investigatorHtmlExport.harness.html')).ok } catch { /* server starting */ }
    if (ready) break
    await delay(250)
  }
  if (!ready) throw new Error('Local Vite harness did not become ready')
  browser = await chromium.launch({ headless: true })
  const context = await browser.newContext({ acceptDownloads: true })
  const page = await context.newPage()
  const investigationIds = []
  const exportBatchSizes = []
  let logicalTurn = 0
  await page.route('**/api/**', async route => {
    const request = route.request()
    const url = new URL(request.url())
    const path = url.pathname.replace(/^\/api/, '')
    if (path === '/alertas') return route.fulfill({ json: [{ run_id: 'b'.repeat(32), inicio: '2026-12-09T00:00:00Z', estado: 'completado', archivo: 'synthetic.csv', origen: 'fixture', n_casos: 1, latencia_s: 0, dictamen_reporte: '', conteo_por_categoria: {}, resumen_fuente: '', llm_habilitado: false }] })
    if (path === '/resolution/rule-catalog') return route.fulfill({ json: { rules: [{ rule_id: 'R04', name: 'Volumen de transacciones atípico vs. historial' }] } })
    if (path === '/investigations/budget') return route.fulfill({ json: { session_budget_usd: 1, session_spent_usd: 0, session_reserved_usd: 0, session_remaining_usd: 1 } })
    if (path === `/alertas/${'b'.repeat(32)}`) return route.fulfill({ json: { run_id: 'b'.repeat(32), inicio: '2026-12-09T00:00:00Z', estado: 'completado', archivo: 'synthetic.csv', origen: 'fixture', n_casos: 1, latencia_s: 0, dictamen_reporte: '', conteo_por_categoria: {}, resumen_fuente: '', llm_habilitado: false, casos: [{ case_ref: 'CASE-0001', cliente_id: 'SYNTHETIC-001', categoria: 'Review', confianza: .5, fuente: 'fixture', motivo: 'fixture', escalado_humano: false, prioridad: 'Media', score_reglas: .4, score_modelo: .4, sin_historial: false, n_tx: 2, monto_total: 100, reglas_activadas: ['R04'], hallazgos: [{ regla_id: 'R04', nombre: 'Volumen de transacciones atípico vs. historial', evidencia: 'Synthetic z=4.1', transaction_ids: [1] }], metricas: {} }] } })
    if (path === '/investigations/availability') return route.fulfill({ json: { run_id: 'b'.repeat(32), case_ref: 'CASE-0001', investigator_status: 'READY', sources: {}, source_reasons: {}, suggested_questions: [] } })
    if (path === '/investigations/unified' && request.method() === 'POST') {
      const id = (++logicalTurn).toString(16).padStart(32, '0')
      investigationIds.push(id)
      return route.fulfill({ json: { investigation_id: id, case_ref: 'CASE-0001', mode: 'SINGLE_CASE', case_refs: ['CASE-0001'], status: logicalTurn === 1 ? 'PARTIAL' : 'ANSWERED', response_mode: 'DETERMINISTIC_VERIFIED', intent: 'ANALYSIS', response: `Synthetic response ${logicalTurn}: R04 evidence recorded.`, claims: [{ kind: 'FACT', text: 'R04 — Volumen atípico', topics: ['RULE_FREQUENCY'], evidence_refs: ['CASE-EV-0001'] }], conversation_id: 'a'.repeat(32), continuity_token: 'synthetic-continuity-token-not-used-in-export-000000', tools_used: ['get_case_evidence'], findings: [{ evidence_ref: 'CASE-EV-0001', source: 'case', summary: 'Synthetic R04 finding', facts: { case_ref: 'CASE-0001', rule_id: 'R04', value: 4.1 } }], data_gaps: [], limitations: ['Synthetic limitation.'], budget: { logical_calls: 1, http_requests: 1, tool_calls: 1, iterations: 1, deadline_seconds: 180, latency_ms: 150, input_tokens: 100, output_tokens: 40, reasoning_tokens: 10, cost_actual_usd: .001, cost_reported_sum_usd: .001, cost_complete: true } } })
    }
    if (path === '/investigations/export-records' && request.method() === 'POST') {
      const body = request.postDataJSON()
      exportBatchSizes.push(body.investigation_ids.length)
      return route.fulfill({ json: { records: body.investigation_ids.map(id => ({ investigation_id: id, operational_run_id: 'b'.repeat(32), resolution_run_id: body.format === 'html' && request.headers()['x-test-resolution'] === 'yes' ? 'c'.repeat(32) : null, effective_model: 'synthetic-fixture/model', provider: 'synthetic-fixture', configuration_version: 'd'.repeat(32), cost_complete: true, cost_usd: .001 })), tools: [], http_requests: [], findings: [], context_events: [], analytical_context: null, transcript_persisted: false, export_audited: true } })
    }
    return route.fulfill({ status: 404, json: { detail: `Unmocked fixture request: ${path}` } })
  })
  await page.goto('http://127.0.0.1:4174/scripts/investigatorHtmlExport.harness.html')

  const analyst = page.locator('#analyst')
  await analyst.locator('.case-checklist input').first().check()
  await analyst.getByLabel('Investigation question').fill('Which rule signals were observed?')
  await analyst.getByRole('button', { name: 'Send' }).click()
  await analyst.locator('.chat-turn.investigator .answer-text').last().waitFor()
  await analyst.getByLabel('Investigation question').fill('What does the evidence not establish?')
  await analyst.getByRole('button', { name: 'Send' }).click()
  await analyst.locator('.chat-turn.investigator .answer-text').nth(1).waitFor()
  for (let turn = 3; turn <= 13; turn++) {
    await analyst.getByLabel('Investigation question').fill(`Historical question ${turn}`)
    await analyst.getByRole('button', { name: 'Send' }).click()
    await analyst.locator('.chat-turn.investigator .answer-text').nth(turn - 1).waitFor()
  }
  assert.equal(await analyst.locator('.chat-turn.investigator .answer-text').count(), 13)
  const analystDownloadPromise = page.waitForEvent('download')
  await analyst.getByRole('button', { name: 'Export HTML' }).click()
  const analystDownload = await analystDownloadPromise
  assert.match(analystDownload.suggestedFilename(), /conversation-aaaaaaaa-run-bbbbbbbb/)
  const analystStream = await analystDownload.createReadStream()
  let analystHtml = ''
  for await (const chunk of analystStream) analystHtml += chunk.toString()
  assert.match(analystHtml, /Which rule signals were observed\?/)
  assert.match(analystHtml, /What does the evidence not establish\?/)
  assert.match(analystHtml, /Historical question 13/)
  assert.match(analystHtml, /PARTIAL/)
  assert.match(analystHtml, /ANSWERED/)
  assert.deepEqual(exportBatchSizes.slice(0, 2), [12, 1], `IDs=${investigationIds.length}, batches=${JSON.stringify(exportBatchSizes)}`)

  const resolution = page.locator('#resolution')
  await resolution.getByLabel('Investigation question').fill('Review the selected Resolution case.')
  await resolution.getByRole('button', { name: 'Send' }).click()
  await resolution.locator('.chat-turn.investigator .answer-text').last().waitFor()
  const resolutionDownloadPromise = page.waitForEvent('download')
  await resolution.getByRole('button', { name: 'Export HTML' }).click()
  const resolutionDownload = await resolutionDownloadPromise
  assert.match(resolutionDownload.suggestedFilename(), /resolution-cccccccc/)
  const resolutionStream = await resolutionDownload.createReadStream()
  let resolutionHtml = ''
  for await (const chunk of resolutionStream) resolutionHtml += chunk.toString()
  assert.match(resolutionHtml, /Review the selected Resolution case\./)
  assert.match(resolutionHtml, /Resolution Run: c{32}/)
  console.log(JSON.stringify({ status: 'passed', standalone_download: analystDownload.suggestedFilename(),
    resolution_download: resolutionDownload.suggestedFilename(), investigations_logged: investigationIds.length,
    standalone_export_batches: exportBatchSizes.slice(0, 2) }))
} finally {
  await browser?.close()
  server.kill('SIGTERM')
}
