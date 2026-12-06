import { readFileSync, mkdirSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { chromium } from '../frontend/node_modules/playwright/index.mjs'

const root = resolve(import.meta.dirname, '..')
const analystToken = readFileSync(resolve(root, '.env.f16demo'), 'utf8').split(/\r?\n/)
  .find(line => line.startsWith('FRAUDGUARD_API_TOKEN_ANALISTA='))?.slice('FRAUDGUARD_API_TOKEN_ANALISTA='.length)
if (!analystToken) throw new Error('demo_analyst_credential_unavailable')

const outputPath = resolve(root, 'informes/f16c4_live_run.json')
mkdirSync(resolve(root, 'informes'), { recursive: true })
const browser = await chromium.launch({ headless: true,
  executablePath: process.env.F16_CHROME_PATH || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  args: ['--no-sandbox'] })
const page = await browser.newPage({ viewport: { width: 1440, height: 900 } })
const investigations = []
let chosenRun = ''
let detailPayload
let detailResponse
let apiPosts = 0

page.on('request', request => {
  if (request.method() === 'POST' && new URL(request.url()).pathname === '/api/investigations/unified') apiPosts += 1
})

const rulesOf = row => {
  const findings = Array.isArray(row.hallazgos) ? row.hallazgos : []
  const active = Array.isArray(row.reglas_activadas) ? row.reglas_activadas : []
  const normalized = [...findings, ...active].map(rule => typeof rule === 'string'
    ? { rule_id: rule, name: rule, evidence: null }
    : { rule_id: String(rule.regla_id ?? rule.rule_id ?? ''),
        name: String(rule.nombre ?? rule.name ?? rule.regla_id ?? rule.rule_id ?? ''),
        evidence: rule.evidencia ?? rule.evidence ?? null })
    .filter(rule => rule.rule_id)
  return [...new Map(normalized.map(rule => [rule.rule_id, rule])).values()]
}

const submit = async ({ label, aliases, allCases, question, expected }) => {
  if (investigations.length >= 3) throw new Error('live_investigation_limit_reached')
  if (!aliases.length && !allCases) throw new Error('empty_case_scope')
  const boxes = page.locator('.case-checklist input[type="checkbox"]')
  if (allCases) {
    await page.getByLabel('Select entire execution').check()
  } else {
    const clearSelection = page.getByRole('button', { name: 'Clear selection' })
    if (await clearSelection.isEnabled()) await clearSelection.click()
    for (const alias of aliases) {
      await page.locator('.case-checklist label').filter({ hasText: alias }).locator('input').check()
    }
  }
  await page.waitForFunction(() => document.querySelector('.investigator-status')?.textContent?.includes('Investigator ready'))
  const before = await page.locator('.chat-turn.investigator').count()
  await page.getByLabel('Investigation question').fill(question)
  const responsePromise = page.waitForResponse(response =>
    response.request().method() === 'POST' && new URL(response.url()).pathname === '/api/investigations/unified',
    { timeout: 190_000 })
  await page.getByRole('button', { name: 'Send' }).click()
  const response = await responsePromise
  let payload
  if (response.ok()) payload = await response.json()
  else payload = { status: 'HTTP_ERROR', http_status: response.status() }
  await page.locator('.chat-turn.investigator').nth(before).locator('.answer-status').waitFor({ timeout: 190_000 })

  const findings = payload.findings ?? []
  const refs = findings.map(item => item.evidence_ref).filter(Boolean)
  const rendered = JSON.stringify({ text: payload.response ?? '', findings })
  const requiredIds = expected.required_rule_ids ?? []
  const evidenceMatches = requiredIds.every(id => rendered.includes(id))
  const record = { label, run_id: chosenRun, scope: allCases ? 'FULL_RUN' : aliases.length === 1 ? 'SINGLE_CASE' : 'COMPARE_CASES',
    case_refs: allCases ? [] : aliases, question, expected,
    result: payload, checks: { required_rule_ids_present: evidenceMatches,
      evidence_refs_present: refs.length > 0, evidence_refs_unique: refs.length === new Set(refs).size,
      response_has_no_customer_identifier: !rendered.includes('cliente_id') && !rendered.includes('customer_id') },
    http_status: response.status() }
  investigations.push(record)
  writeFileSync(outputPath, JSON.stringify({ created_at: new Date().toISOString(), run_id: chosenRun,
    max_authorized_investigations: 3, http_posts_seen: apiPosts, investigations }, null, 2) + '\n')
  return record
}

try {
  await page.goto('http://127.0.0.1:5173', { waitUntil: 'domcontentloaded' })
  if (await page.locator('#token').count()) {
    await page.locator('#token').fill(analystToken)
    await page.getByRole('button', { name: 'Secure sign in' }).click()
  }
  await page.getByRole('heading', { name: 'Overview' }).waitFor()
  await page.locator('.nav-item').filter({ hasText: 'Investigator' }).click()
  await page.getByRole('heading', { name: 'Investigator', exact: true }).waitFor()
  const runSelect = page.getByLabel('Select execution')
  await runSelect.locator('option').nth(1).waitFor({ state: 'attached' })
  const options = await runSelect.locator('option').evaluateAll(nodes => nodes.map(node => ({
    value: node.value, text: node.textContent ?? '' })))
  const chosen = options.find(item => item.text.trim().startsWith('5584a7720b46')) ?? options[1]
  if (!chosen?.value) throw new Error('no_completed_synthetic_execution')
  chosenRun = chosen.value
  const detailPromise = page.waitForResponse(response =>
    response.status() === 200 && new URL(response.url()).pathname === `/api/alertas/${chosenRun}`)
  await runSelect.selectOption(chosenRun)
  detailResponse = await detailPromise
  detailPayload = await detailResponse.json()
  const records = detailPayload.casos ?? []
  if (records.length < 5) throw new Error('execution_has_fewer_than_five_cases')
  const available = records.map(row => ({ case_ref: row.case_ref, rules: rulesOf(row), category: row.categoria,
    priority: row.prioridad, score: row.score_modelo ?? row.confianza ?? null,
    human_review: Boolean(row.escalado_humano) }))
  const first = available.find(row => row.rules.length) ?? available[0]
  const firstExpected = { case_ref: first.case_ref, rule_ids: first.rules.map(item => item.rule_id),
    required_rule_ids: first.rules.map(item => item.rule_id), evidence: first.rules.map(item => item.evidence).filter(Boolean) }
  const firstResult = await submit({ label: 'single_case_rules', aliases: [first.case_ref], allCases: false,
    question: '¿Qué reglas de negocio activó este caso y qué significan?', expected: firstExpected })

  const five = available.slice(0, 5)
  const frequencies = new Map()
  for (const row of five) for (const rule of row.rules) frequencies.set(rule.rule_id, (frequencies.get(rule.rule_id) ?? 0) + 1)
  const topRules = [...frequencies.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
  const fiveExpected = { case_refs: five.map(row => row.case_ref),
    category_distribution: Object.fromEntries([...new Set(five.map(row => row.category ?? 'UNAVAILABLE'))].sort()
      .map(value => [value, five.filter(row => (row.category ?? 'UNAVAILABLE') === value).length])),
    priority_distribution: Object.fromEntries([...new Set(five.map(row => row.priority ?? 'UNAVAILABLE'))].sort()
      .map(value => [value, five.filter(row => (row.priority ?? 'UNAVAILABLE') === value).length])),
    top_rule_frequencies: topRules.slice(0, 5).map(([rule_id, count]) => ({ rule_id, count })), required_rule_ids: topRules.slice(0, 3).map(([id]) => id) }
  const fiveResult = await submit({ label: 'five_case_patterns', aliases: five.map(row => row.case_ref), allCases: false,
    question: '¿Qué patrones tienen en común estos cinco casos y qué diferencias relevantes hay entre ellos?', expected: fiveExpected })

  const ruleFrequencies = new Map()
  for (const row of available) for (const rule of row.rules) ruleFrequencies.set(rule.rule_id, (ruleFrequencies.get(rule.rule_id) ?? 0) + 1)
  const runTopRules = [...ruleFrequencies.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
  const hitlCount = available.filter(row => row.human_review).length
  const runExpected = { case_count: available.length, top_rule_frequencies: runTopRules.slice(0, 5)
      .map(([rule_id, count]) => ({ rule_id, count })), hitl_required: hitlCount,
    hitl_percentage: hitlCount * 100 / available.length,
    required_rule_ids: runTopRules.slice(0, 3).map(([id]) => id) }
  const runResult = await submit({ label: 'full_execution_aggregates', aliases: [], allCases: true,
    question: 'Analiza la ejecución completa: ¿qué reglas aparecen con más frecuencia, cómo se distribuyen las prioridades y qué porcentaje requiere revisión humana?',
    expected: runExpected })

  const output = { created_at: new Date().toISOString(), fixture_type: 'synthetic persisted demo run',
    run_id: chosenRun, selected_execution_cases: available.length, credentials_exposed: false,
    openrouter_key_value_logged: false, max_authorized_investigations: 3, http_posts_seen: apiPosts,
    operational_llm_flag_expected_off: true, investigations: [firstResult, fiveResult, runResult] }
  writeFileSync(outputPath, JSON.stringify(output, null, 2) + '\n')
  process.stdout.write(JSON.stringify({ run_id: chosenRun, post_count: apiPosts,
    outcomes: investigations.map(item => ({ label: item.label, status: item.result.status,
      response_mode: item.result.response_mode, tools_used: item.result.tools_used,
      http_requests: item.result.budget?.http_requests, logical_calls: item.result.budget?.logical_calls,
      tool_calls: item.result.budget?.tool_calls, cost_actual_usd: item.result.budget?.cost_actual_usd,
      cost_complete: item.result.budget?.cost_complete, answer_check: item.checks.required_rule_ids_present })) }) + '\n')
} finally {
  await browser.close()
}
