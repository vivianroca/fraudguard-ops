import assert from 'node:assert/strict'
import { mkdir, readFile } from 'node:fs/promises'
import { spawn } from 'node:child_process'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright'

const frontendDirectory = fileURLToPath(new URL('../', import.meta.url))
const repositoryDirectory = fileURLToPath(new URL('../../', import.meta.url))
const outputDirectory = `${repositoryDirectory}/informes`
await mkdir(outputDirectory, { recursive: true })
const activeUrl = process.env.F16_UI_URL
const baseUrl = activeUrl || 'http://127.0.0.1:4175'
const server = activeUrl ? null : spawn('./node_modules/.bin/vite', ['--host', '127.0.0.1', '--port', '4175', '--strictPort'], {
  cwd: frontendDirectory, stdio: 'ignore',
})
let browser
try {
  if (!activeUrl) {
    let ready = false
    for (let attempt = 0; attempt < 60; attempt++) {
      try { ready = (await fetch(baseUrl)).ok } catch { /* server starting */ }
      if (ready) break
      await delay(250)
    }
    if (!ready) throw new Error('Local Vite UI fixture did not become ready')
  }
  browser = await chromium.launch({ headless: true })
  const context = await browser.newContext({ viewport: { width: 1366, height: 768 }, acceptDownloads: true })
  const page = await context.newPage()
  const browserErrors = []
  const externalRequests = []
  page.on('pageerror', error => browserErrors.push(error.message))
  const appOrigin = new URL(baseUrl).origin
  page.on('request', request => { if (!request.url().startsWith(appOrigin)) externalRequests.push(request.url()) })

  const operationalRunId = 'a'.repeat(32)
  const resolutionRunId = 'b'.repeat(32)
  const run = { run_id: operationalRunId, inicio: '2026-12-08T10:00:00Z', fin: '2026-12-08T10:01:00Z',
    estado: 'completado', archivo: 'synthetic-cut.csv', origen: 'fixture', n_casos: 1, latencia_s: 1,
    dictamen_reporte: '', conteo_por_categoria: {}, resumen_fuente: 'synthetic fixture', llm_habilitado: false }
  const caseRow = { case_ref: 'CASE-0001', cliente_id: 'SYNTHETIC-CLIENT-001', categoria: 'seguimiento', confianza: .5,
    fuente: 'fixture', motivo: 'synthetic', escalado_humano: false, prioridad: 'Media', score_reglas: .31,
    score_modelo: .27, sin_historial: false, n_tx: 2, monto_total: 120,
    reglas_activadas: ['R04'], hallazgos: [{ regla_id: 'R04', nombre: 'Volumen de transacciones atípico vs. historial',
      evidencia: 'Synthetic z=4.1', transaction_ids: [1] }], metricas: {} }
  const operationalDetail = { ...run, casos: [caseRow] }
  const recommendation = { recommendation_id: 'e'.repeat(32), resolution_run_id: resolutionRunId,
    operational_run_id: operationalRunId, case_ref: 'CASE-0001', operational_category: 'seguimiento',
    action: 'CONTINUE_INVESTIGATION', deterministic_action: 'CONTINUE_INVESTIGATION',
    deterministic_rationale: { text: 'Synthetic active signal remains to be reviewed.', evidence_refs: ['RES-EV-CASE-0001-RULE-01'] },
    generative_proposed_action: null, generative_rationale: [], generative_evidence_refs: [],
    proposal_validation_status: 'NOT_PROPOSED', proposal_rejection_reasons: [], recommendation_origin: 'DETERMINISTIC_ONLY',
    human_review_still_required: true, rationale: { text: 'Synthetic verified evidence requires analyst context.', evidence_refs: ['RES-EV-CASE-0001-RULE-01'] },
    facts: [{ text: 'R04 — Volumen de transacciones atípico vs. historial: synthetic observation.', evidence_refs: ['RES-EV-CASE-0001-RULE-01'] }],
    inferences: [], favorable_evidence: [], contradictory_evidence: [], residual_risk_signals: [],
    information_limitations: ['association_not_causation', 'no_compatible_snapshot', 'no_compatible_fresh_snapshot', 'context_not_case_evidence'],
    available_sources: ['operational_case', 'operational_rules'], unavailable_sources: ['fraud_dna', 'fraud_network', 'fraud_memory'],
    abstention_reason: null, created_at: '2026-12-08T10:02:00Z' }
  const candidate = { case_ref: 'CASE-0001', operational_category: 'seguimiento', priority: 'Media', model_score: .27,
    rule_score: .31, rule_ids: ['R04'], deterministic_action: 'CONTINUE_INVESTIGATION',
    generative_proposed_action: null, action: 'CONTINUE_INVESTIGATION', recommendation_origin: 'DETERMINISTIC_ONLY',
    proposal_validation_status: 'NOT_PROPOSED', generative_status: 'NOT_ELIGIBLE', residual_risk_codes: [],
    human_review_still_required: true, human_review_status: 'PENDING_REVIEW' }
  const response = { investigation_id: 'c'.repeat(32), case_ref: 'CASE-0001', case_refs: ['CASE-0001'],
    mode: 'SINGLE_CASE', status: 'PARTIAL', intent: 'ANALYSIS', response_mode: 'DETERMINISTIC_VERIFIED',
    response: `Synthetic long response. ${'Verified fixture detail; no external inference. '.repeat(170)}`,
    claims: [{ kind: 'FACT', text: 'R04 — Volumen de transacciones atípico vs. historial.', topics: ['RULE_FREQUENCY'], evidence_refs: ['CASE-EV-0001'] }],
    conversation_id: 'd'.repeat(32), continuity_token: 'synthetic-continuity-token-unused', tools_used: ['get_case_evidence'],
    findings: [{ evidence_ref: 'CASE-EV-0001', source: 'case', summary: 'Synthetic R04 observation.', facts: { case_ref: 'CASE-0001', rule_id: 'R04', value: 4.1 } }],
    data_gaps: ['no_compatible_snapshot'], limitations: ['association_not_causation'],
    budget: { logical_calls: 1, http_requests: 0, tool_calls: 1, iterations: 1, deadline_seconds: 180,
      latency_ms: 22, input_tokens: 0, output_tokens: 0, reasoning_tokens: 0,
      cost_actual_usd: null, cost_reported_sum_usd: null, cost_complete: true } }
  const runOption = { resolution_run_id: resolutionRunId, operational_run_id: operationalRunId, status: 'COMPLETED',
    started_at: '2026-12-08T10:02:00Z', finished_at: '2026-12-08T10:03:00Z', eligible_cases: 1, processed_cases: 1,
    recommendation_count: 1, shadow_mode: true }
  const runDetail = { ...runOption, abstention_count: 0, error_count: 0, component_version: 'fixture', policy_version: 'fixture',
    config_version: 'f'.repeat(32), trace_id: '1'.repeat(32), performance_metrics: { confirmed_cost_usd: 0, unknown_cost_exposure_usd: 0 } }
  let fixtureLlmEnabled = true
  let investigationCounter = 0
  const resolutionRunByInvestigation = new Map()

  await page.route('**/api/**', async route => {
    const request = route.request()
    const url = new URL(request.url())
    const path = url.pathname.replace(/^\/api/, '')
    const role = request.headers().authorization === 'Bearer synthetic-admin' ? 'administrador' : 'analista'
    if (path === '/auth/session') return route.fulfill({ json: { role } })
    if (path === '/health') return route.fulfill({ json: { estado: 'ok', version: 'fixture', datos: 'demo sintética',
      base_datos: true, mlflow: true, llm: fixtureLlmEnabled, modelo_riesgo: 'fixture', motivos: [] } })
    if (path === '/metricas') return route.fulfill({ json: { cortes_procesados: 0, cortes_con_error: 0, casos: 1,
      por_categoria: {}, filtrados_como_fp_pct: 0, escalados_al_analista: 0, latencia_s: { media: 0, p95: 0, max: 0 } } })
    if (path === '/alertas' && url.searchParams.get('limite') === '8') return route.fulfill({ json: [run] })
    if (path === '/alertas' && url.searchParams.get('limite') === '100') return route.fulfill({ json: [run] })
    if (path === `/alertas/${operationalRunId}`) return route.fulfill({ json: operationalDetail })
    if (path === '/resolution/capabilities') return route.fulfill({ json: { enabled: true, shadow_mode_required: true,
      deterministic_start_available: true, generative_start_available: role === 'administrador', generative_requires_administrator: true,
      max_cases: 200, max_cost_usd_per_run: 1, max_output_tokens: 10000, deadline_seconds: 3600, profiles: ['STRICT', 'BALANCED'] } })
    if (path === '/resolution/rule-catalog') return route.fulfill({ json: { rules: [{ rule_id: 'R04', name: 'Volumen de transacciones atípico vs. historial', critical: false }] } })
    if (path === '/resolution/runs' && url.searchParams.has('operational_run_id')) return route.fulfill({ json: { items: [runOption], total: 1, limit: 20, offset: 0 } })
    if (path === `/resolution/runs/${resolutionRunId}`) return route.fulfill({ json: runDetail })
    if (path === `/resolution/runs/${resolutionRunId}/analytics/summary`) return route.fulfill({ json: {
      resolution_run_id: resolutionRunId, operational_run_id: operationalRunId, status: 'COMPLETED', shadow_mode: true,
      total_cases: 1, processed_cases: 1, actions: { CONTINUE_INVESTIGATION: 1 }, deterministic_coverage: 1,
      deterministic_only_cases: 1, generative_coverage: 0, proposal_validation: {}, recommendation_origins: {},
      policy_version: 'fixture', policy_profile: 'BALANCED', errors: 0, limitations: [] } })
    if (path === `/resolution/runs/${resolutionRunId}/analytics/candidates`) return route.fulfill({ json: { items: [candidate], total: 1, limit: 50, offset: 0 } })
    if (path === `/resolution/runs/${resolutionRunId}/analytics/distribution`) return route.fulfill({ json: {
      population_cases: 1, actions: { CONTINUE_INVESTIGATION: 1 }, deterministic_only_cases: 1, generative_coverage: 0,
      scores_by_action: {}, rule_counts: {}, origins: {}, evidence_availability: {} } })
    if (path === `/resolution/runs/${resolutionRunId}/analytics/blockers`) return route.fulfill({ json: {
      proposal_rejection_frequencies: {}, information_limitation_frequencies: {}, residual_risk_frequencies: {}, rule_evidence_frequency: {}, interpretation: 'Fixture only.' } })
    if (path === `/resolution/runs/${resolutionRunId}/analytics/generative-impact`) return route.fulfill({ json: {} })
    if (path === `/resolution/runs/${resolutionRunId}/analytics/performance`) return route.fulfill({ json: {} })
    if (path === `/resolution/runs/${resolutionRunId}/analytics/policy-comparison`) return route.fulfill({ json: { profiles: {} } })
    if (path === `/resolution/runs/${resolutionRunId}/analytics/recommendations/CASE-0001`) return route.fulfill({ json: recommendation })
    if (path === `/resolution/runs/${resolutionRunId}/reviews`) return route.fulfill({ json: { items: [], limit: 100, offset: 0, total: 0 } })
    if (path === `/resolution/runs/${resolutionRunId}/reviews/summary`) return route.fulfill({ json: { total_recommendations: 1, reviewed: 0, pending: 1, accepted: 0, modified: 0, rejected: 0, coverage_percent: 0 } })
    if (path === '/investigations/budget') return route.fulfill({ json: { session_budget_usd: 2, session_spent_usd: 0,
      session_reserved_usd: 0, session_remaining_usd: 2 } })
    if (path.startsWith('/investigations/availability')) return route.fulfill({ json: { run_id: operationalRunId,
      case_ref: 'CASE-0001', investigator_status: 'READY', sources: {}, source_reasons: {}, suggested_questions: [] } })
    if (path === '/investigations/unified' && request.method() === 'POST') {
      const body = request.postDataJSON()
      const investigationId = (++investigationCounter).toString(16).padStart(32, '0')
      resolutionRunByInvestigation.set(investigationId, body.resolution_run_id ?? null)
      return route.fulfill({ json: { ...response, investigation_id: investigationId,
        mode: body.all_cases ? 'FULL_RUN' : 'SINGLE_CASE' } })
    }
    if (path === '/investigations/export-records' && request.method() === 'POST') {
      const body = request.postDataJSON()
      return route.fulfill({ json: { records: body.investigation_ids.map(id => ({ investigation_id: id,
        operational_run_id: operationalRunId, resolution_run_id: resolutionRunByInvestigation.get(id) ?? null,
        effective_model: 'synthetic-fixture/model', provider: 'synthetic-fixture', configuration_version: 'f'.repeat(32),
        cost_complete: true, cost_usd: null })), tools: [], http_requests: [], findings: [], context_events: [],
        analytical_context: null, transcript_persisted: false, export_audited: true } })
    }
    return route.fulfill({ status: 200, json: {} })
  })

  await page.goto(baseUrl)
  await page.getByLabel('Analyst access token').fill('synthetic-admin')
  await page.getByRole('button', { name: 'Secure sign in' }).click()
  await page.getByText('Admin session', { exact: true }).waitFor()
  assert.match(await page.locator('.side-status').innerText(), /GENERATIVE ENABLED/)
  const openRouterAdmin = page.locator('.component-row').filter({ hasText: 'OpenRouter LLM' })
  await openRouterAdmin.getByText('Enabled', { exact: true }).waitFor()
  assert.match(await openRouterAdmin.innerText(), /provider availability is not checked/i)
  await page.screenshot({ path: `${outputDirectory}/f16_final_ui_admin_sidebar.png`, fullPage: false })

  await page.getByRole('button', { name: 'Sign out' }).click()
  fixtureLlmEnabled = false
  await page.getByLabel('Analyst access token').fill('synthetic-analyst')
  await page.getByRole('button', { name: 'Secure sign in' }).click()
  await page.getByText('Analyst session', { exact: true }).waitFor()
  assert.match(await page.locator('.side-status').innerText(), /DETERMINISTIC MODE/)
  const openRouterAnalyst = page.locator('.component-row').filter({ hasText: 'OpenRouter LLM' })
  await openRouterAnalyst.getByText('Disabled', { exact: true }).waitFor()
  assert.match(await openRouterAnalyst.innerText(), /Backend reports platform LLM disabled or unconfigured/i)

  await page.getByRole('button', { name: 'Fraud Resolution' }).click()
  await page.getByLabel('Operational run').selectOption(operationalRunId)
  await page.getByLabel('Resolution run').selectOption(resolutionRunId)
  await page.locator('.resolution-detail-backdrop').waitFor({ state: 'detached' })
    .catch(() => undefined)
  const detailAlias = page.locator('.alias-button').filter({ hasText: 'CASE-0001' }).first()
  if (await detailAlias.count()) {
    await detailAlias.click()
    const detailSection = page.locator('.resolution-detail-drawer .detail-section').filter({ hasText: 'Rules and source availability' })
    await detailSection.waitFor()
    const fontSizes = await detailSection.evaluate(node => ({
      title: parseFloat(getComputedStyle(node.querySelector('h3')).fontSize),
      body: parseFloat(getComputedStyle(node.querySelector('li')).fontSize),
    }))
    assert.ok(fontSizes.body <= fontSizes.title, `Detail text hierarchy: ${JSON.stringify(fontSizes)}`)
    const drawerBounds = await page.locator('.resolution-detail-drawer').boundingBox()
    const copilotBounds = await page.locator('.resolution-copilot').boundingBox()
    assert.ok(drawerBounds && copilotBounds && drawerBounds.x + drawerBounds.width <= copilotBounds.x,
      `Recommendation Detail overlaps Copilot: ${JSON.stringify({ drawerBounds, copilotBounds })}`)
    await page.screenshot({ path: `${outputDirectory}/f16_final_ui_recommendation_detail.png`, fullPage: false })
  }

  const contextDetails = page.locator('.resolution-copilot .copilot-context')
  await contextDetails.waitFor()
  assert.equal(await contextDetails.evaluate(node => node.open), false)
  await contextDetails.locator('summary').click()
  assert.equal(await contextDetails.evaluate(node => node.open), true)
  await contextDetails.locator('summary').click()

  const history = page.locator('.resolution-copilot .chat-history')
  await history.waitFor()
  const chatBefore = await history.evaluate(node => ({ height: node.clientHeight, width: node.clientWidth }))
  assert.ok(chatBefore.height >= 100, `Resolution chat area too small: ${JSON.stringify(chatBefore)}`)
  await page.getByLabel('Investigation question').last().fill('Summarize the verified fixture and its limitations.')
  await page.getByRole('button', { name: 'Send' }).last().click()
  await page.locator('.resolution-copilot .answer-text').waitFor()
  const chatScroll = await history.evaluate(node => ({ client: node.clientHeight, scroll: node.scrollHeight }))
  assert.ok(chatScroll.scroll > chatScroll.client, `Long response did not scroll inside chat: ${JSON.stringify(chatScroll)}`)
  const sendButton = page.locator('.resolution-copilot .chat-composer button')
  const exportButton = page.locator('.resolution-copilot .export-html-button')
  assert.equal(await sendButton.isVisible(), true)
  assert.equal(await exportButton.isVisible(), true)
  for (const button of [sendButton, exportButton]) {
    const bounds = await button.boundingBox()
    assert.ok(bounds && bounds.y + bounds.height <= 768, `Composer control is below viewport: ${JSON.stringify(bounds)}`)
  }
  await page.screenshot({ path: `${outputDirectory}/f16_final_ui_resolution_copilot.png`, fullPage: false })

  await page.locator('.copilot-top').getByRole('button', { name: 'Expand chat' }).click()
  await page.locator('.resolution-copilot.expanded').waitFor()
  const expanded = await page.locator('.resolution-copilot').boundingBox()
  assert.ok(expanded && expanded.width >= 800 && expanded.height >= 650, `Expanded Copilot did not use viewport: ${JSON.stringify(expanded)}`)
  await page.locator('.copilot-top').getByRole('button', { name: 'Restore Copilot size' }).click()
  await page.locator('.copilot-top').getByRole('button', { name: 'Collapse Copilot' }).click()
  await page.getByRole('button', { name: 'Open Copilot' }).click()
  await page.locator('.resolution-copilot.open').waitFor()

  const resolutionDownloadPromise = page.waitForEvent('download')
  await exportButton.click()
  const resolutionDownload = await resolutionDownloadPromise
  const resolutionHtmlPath = `${outputDirectory}/f16_final_ui_resolution_copilot_acceptance.html`
  await resolutionDownload.saveAs(resolutionHtmlPath)
  const resolutionHtml = await readFile(resolutionHtmlPath, 'utf8')
  assert.match(resolutionHtml, /Resolution Run/)
  assert.match(resolutionHtml, /Historical Investigation Record/)
  assert.match(resolutionHtml, /Transcript source: all turns currently available/)

  await page.getByRole('button', { name: 'Investigator', exact: true }).click()
  await page.getByLabel('Select execution').selectOption(operationalRunId)
  const standalone = page.locator('.unified-investigator:not(.embedded-investigator)')
  await page.locator('.case-checklist input').first().check()
  await standalone.getByLabel('Investigation question').fill('What evidence is available for the selected case?')
  await standalone.getByRole('button', { name: 'Send' }).click()
  await standalone.locator('.chat-turn.investigator .answer-text').waitFor()
  const standaloneHistory = standalone.locator('.chat-history')
  const standaloneChat = await standaloneHistory.evaluate(node => ({ client: node.clientHeight, scroll: node.scrollHeight }))
  assert.ok(standaloneChat.client >= 120 && standaloneChat.scroll > standaloneChat.client,
    `Standalone Investigator chat should remain visible and scroll long answers: ${JSON.stringify(standaloneChat)}`)
  const standaloneExpand = standalone.getByRole('button', { name: 'Expand chat to full screen' })
  await standaloneExpand.click()
  await page.waitForFunction(() => document.querySelector('.unified-investigator:not(.embedded-investigator)')?.classList.contains('investigator-fullscreen'))
  await standalone.getByRole('button', { name: 'Exit full screen chat' }).click()
  await standalone.getByRole('button', { name: 'Collapse chat' }).click()
  assert.equal(await standaloneHistory.isVisible(), false)
  await standalone.getByRole('button', { name: 'Expand chat', exact: true }).click()
  assert.equal(await standaloneHistory.isVisible(), true)
  await page.screenshot({ path: `${outputDirectory}/f16_final_ui_investigator_workspace.png`, fullPage: false })
  const standaloneDownloadPromise = page.waitForEvent('download')
  await standalone.getByRole('button', { name: 'Export HTML' }).click()
  const standaloneDownload = await standaloneDownloadPromise
  const standaloneHtmlPath = `${outputDirectory}/f16_final_ui_investigator_acceptance.html`
  await standaloneDownload.saveAs(standaloneHtmlPath)
  const standaloneHtml = await readFile(standaloneHtmlPath, 'utf8')
  assert.match(standaloneHtml, /Historical Investigation Record/)
  assert.match(standaloneHtml, /CASE-0001/)

  const offlinePage = await context.newPage()
  const offlineRequests = []
  offlinePage.on('request', request => offlineRequests.push(request.url()))
  await offlinePage.setContent(resolutionHtml, { waitUntil: 'load' })
  assert.equal(await offlinePage.title(), 'Historical Investigation Record · FraudGuard Ops')
  assert.ok(await offlinePage.locator('details').count() >= 5)
  assert.deepEqual(offlineRequests, [])
  assert.deepEqual(externalRequests, [])
  assert.deepEqual(browserErrors, [])
  console.log(JSON.stringify({ status: 'passed', role_states: ['Admin session', 'Analyst session'],
    platform_llm_states: ['GENERATIVE ENABLED', 'DETERMINISTIC MODE'], chat_height: chatBefore.height,
    long_response_scroll: chatScroll.scroll > chatScroll.client, expanded_bounds: expanded,
    exported_files: [standaloneDownload.suggestedFilename(), resolutionDownload.suggestedFilename()],
    offline_requests: offlineRequests.length, external_requests: externalRequests.length, browser_errors: browserErrors }))
} finally {
  await browser?.close()
  server?.kill('SIGTERM')
}
