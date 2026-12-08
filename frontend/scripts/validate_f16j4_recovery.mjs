import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const envText = fs.readFileSync(path.join(root, '.env.f16demo'), 'utf8')
const token = envText.split(/\r?\n/).find(line => line.startsWith('FRAUDGUARD_API_TOKEN_ANALISTA='))?.split('=').slice(1).join('=').trim().replace(/^(["'])(.*)\1$/, '$2')
assert.ok(token, 'local demo analyst credential must be present')
const output = path.join(root, 'docs/screenshots/resolution/f16j4_recovery')
fs.mkdirSync(output, { recursive: true })
const browser = await chromium.launch({ headless: true })
const page = await browser.newPage({ viewport: { width: 1440, height: 900 } })
const errors = []
const apiResponses = []
const investigatorRequests = []
let investigatorIntercepts = 0
let turn = 0
page.on('pageerror', error => errors.push(error.name))
page.on('console', message => { if (message.type() === 'error') errors.push('console_error') })
page.on('response', async response => {
  if (!response.url().includes('/api/resolution/')) return
  apiResponses.push({ path: response.url().split('/api')[1].split('?')[0], status: response.status(), query: response.url().split('?')[1] ?? '' })
})
page.addInitScript(() => localStorage.setItem('fraudguard-resolution-panels-v1', JSON.stringify({
  recommendations: false, scores: false, rules: false, coverage: false, blockers: false,
  groups: false, policies: false, generative: false,
})))
await page.route('**/api/investigations/unified', async route => {
  investigatorIntercepts += 1
  const payload = route.request().postDataJSON()
  investigatorRequests.push(payload)
  turn += 1
  const longText = `Synthetic offline response ${turn}. This controlled answer is used only to verify delivery and scrolling, not as a product or model result. `.repeat(80) + 'END_OF_LONG_FIXTURE'
  const body = {
    investigation_id: String(turn).padStart(32, '0'), case_ref: payload.case_refs?.[0] ?? null,
    mode: payload.all_cases ? 'FULL_RUN' : payload.case_refs?.length > 1 ? 'COMPARE_CASES' : 'SINGLE_CASE',
    case_refs: payload.case_refs ?? [], status: 'ANSWERED', response_mode: 'DETERMINISTIC_VERIFIED',
    intent: 'ANALYTICAL_QUERY', response: longText, claims: [], conversation_id: 'a'.repeat(32),
    continuity_token: 'c'.repeat(40), tools_used: [], findings: [], data_gaps: [], limitations: [],
    budget: { logical_calls: 0, http_requests: 0, tool_calls: 0, iterations: 0, deadline_seconds: 180,
      latency_ms: 1, input_tokens: 0, output_tokens: 0, reasoning_tokens: 0,
      cost_complete: false, session_budget_usd: null, session_spent_usd: null,
      session_reserved_usd: null, session_remaining_usd: null },
  }
  await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) })
})

const screenshot = name => page.screenshot({ path: path.join(output, name), fullPage: true })
const getTab = name => page.getByRole('tab', { name })
const filterSelect = index => page.locator('.resolution-filter-grid select').nth(index)
const waitNoSpinner = async () => page.locator('.resolution-panel-loading').first().waitFor({ state: 'hidden', timeout: 15000 }).catch(() => {})
const waitAnalytics = async (fragment, scope) => page.waitForResponse(response => response.url().includes(fragment) && (!scope || response.url().includes(`scope=${scope}`)) && response.status() === 200, { timeout: 15000 })
const save = async name => { await page.waitForTimeout(150); await screenshot(name) }

try {
  await page.goto('http://127.0.0.1:5173', { waitUntil: 'networkidle' })
  await page.getByLabel('Analyst access token').fill(token)
  await page.getByRole('button', { name: /Secure sign in/ }).click()
  await page.getByRole('button', { name: 'Fraud Resolution' }).waitFor()
  await page.getByRole('button', { name: 'Fraud Resolution' }).click()
  await page.getByRole('heading', { name: 'Resolution Workspace' }).waitFor()
  const op = page.getByLabel('Operational run')
  await page.waitForFunction(() => [...document.querySelectorAll('select[aria-label="Operational run"] option')].some(option => option.textContent?.includes('5584a7720b46')))
  const opOptions = await op.locator('option').evaluateAll(options => options.map(option => ({ text: option.textContent ?? '', value: (option).value })))
  const opRun = opOptions.find(option => option.text.includes('5584a7720b46'))
  assert.ok(opRun, 'expected synthetic operational run 5584a7720b46')
  await op.selectOption(opRun.value)
  await page.waitForFunction(() => [...document.querySelectorAll('select[aria-label="Resolution run"] option')].some(option => /COMPLETED/.test(option.textContent ?? '')))
  const resSelect = page.getByLabel('Resolution run')
  const resOptions = await resSelect.locator('option').evaluateAll(options => options.map(option => ({ text: option.textContent ?? '', value: (option).value })))
  const resolution = resOptions.find(option => /COMPLETED/.test(option.text))
  assert.ok(resolution, 'expected an existing completed Resolution Run')
  await resSelect.selectOption(resolution.value)
  await page.getByText('Total cases', { exact: true }).waitFor()
  await page.getByText('27', { exact: true }).first().waitFor()
  await page.locator('.resolution-panel[data-panel-id="recommendations"] .action-summary-list button').first().waitFor()
  const actionCounts = await page.locator('.resolution-panel[data-panel-id="recommendations"] .action-summary-list button').evaluateAll(items => items.map(item => ({ text:item.textContent ?? '', value:item.querySelector('b')?.textContent ?? '0' })))
  const abstainCount = Number(actionCounts.find(item => item.text.includes('Abstain'))?.value ?? '0')
  const escalationCount = Number(actionCounts.find(item => item.text.includes('Priority escalation'))?.value ?? '0')
  assert.ok(abstainCount > 0 && abstainCount < 27, 'demo run has an action subgroup smaller than the full population')
  assert.ok(await page.locator('.resolution-panel[data-panel-id="coverage"] .recharts-surface').count(), 'Overview coverage chart visible despite persisted all-false panel preference')
  await save('01_overview_data.png')

  await getTab('EDA').click()
  await page.locator('.resolution-panel[data-panel-id="scores"] svg[role="application"]').waitFor()
  await page.locator('.resolution-panel[data-panel-id="rules"] svg[role="application"]').waitFor()
  assert.ok(await page.locator('.resolution-panel[data-panel-id="blockers"]').isVisible())
  const prioritySelect = filterSelect(2)
  const priorityOption = await prioritySelect.locator('option').evaluateAll(options => options.find(option => option.value)?.value ?? '')
  assert.ok(priorityOption, 'priority filter has authorized values')
  await prioritySelect.selectOption(priorityOption)
  const filteredDistributionPromise = waitAnalytics('/analytics/distribution', 'FILTERED_POPULATION')
  await page.getByLabel('EDA population').selectOption('FILTERED_POPULATION')
  const filteredDistResponse = await filteredDistributionPromise
  const priorityDistribution = await filteredDistResponse.json()
  assert.equal(priorityDistribution.population_scope, 'FILTERED_POPULATION')
  assert.ok(priorityDistribution.population_cases > 0 && priorityDistribution.population_cases <= 27)
  const clearedPriorityPromise = waitAnalytics('/analytics/distribution', 'FILTERED_POPULATION')
  await filterSelect(2).selectOption('')
  await clearedPriorityPromise
  const actionDistributionPromise = waitAnalytics('/analytics/distribution', 'FILTERED_POPULATION')
  await filterSelect(0).selectOption('ABSTAIN')
  const actionResponse = await actionDistributionPromise
  const actionDist = await actionResponse.json()
  assert.equal(actionDist.population_cases, abstainCount, 'filtered EDA denominator follows all matching persisted cases')
  assert.ok((await page.locator('.resolution-panel[data-panel-id="scores"] .quantile-grid').innerText()).includes('n='))
  await save('02_eda_filtered.png')
  await page.getByRole('button', { name: 'Reset filters' }).click()
  await page.getByLabel('EDA population').selectOption('FULL_POPULATION')
  await page.locator('.analysis-population-control').getByText('27 cases').waitFor()
  assert.ok(apiResponses.some(item => item.path.endsWith('/analytics/distribution') && item.query.includes('scope=FULL_POPULATION') && item.status === 200),
    'full population distribution was loaded from the API')
  await save('03_eda_full.png')

  await getTab('Recommendations').click()
  await page.locator('.resolution-recommendations table tbody tr').first().waitFor()
  const firstCase = page.locator('.resolution-recommendations table tbody tr').first().locator('input[type="checkbox"]')
  await firstCase.check()
  assert.match(await page.locator('.resolution-filter-title').innerText(), /1 selected/)
  await getTab('EDA').click()
  assert.match(await page.locator('.resolution-filter-title').innerText(), /1 selected/)
  await save('04_recommendations_selected.png')
  await filterSelect(0).selectOption('ABSTAIN')
  await getTab('Recommendations').click()
  await page.getByRole('button', { name: 'Select all filtered' }).click()
  await page.getByText(`${abstainCount} selected`, { exact: true }).waitFor()
  await getTab('Recommendations').click()
  assert.match(await page.locator('.resolution-filter-title').innerText(), new RegExp(`${abstainCount} selected`))
  await page.locator('.resolution-recommendations').getByRole('button', { name: 'Clear selection' }).click()
  await page.getByRole('button', { name: 'Reset filters' }).click()

  await getTab('Group Comparison').click()
  const groupRows = page.locator('.group-case-explorer .group-case-row')
  await groupRows.nth(0).locator('input').check()
  await page.locator('.group-case-explorer').getByRole('button', { name: 'Add selected → A' }).click()
  await page.getByRole('button', { name: 'Clear selection' }).last().click()
  const comparisonPromise = waitAnalytics('/analytics/compare')
  await groupRows.nth(1).locator('input').check()
  await page.locator('.group-case-explorer').getByRole('button', { name: 'Add selected → B' }).click()
  await page.getByText(/Group A · n=1/).waitFor()
  await page.getByText(/Group B · n=1/).waitFor()
  const comparison = await comparisonPromise
  const compareJson = await comparison.json()
  assert.equal(compareJson.group_a.count, 1)
  assert.equal(compareJson.group_b.count, 1)
  await save('05_group_comparison.png')
  await page.locator('.group-case-explorer').getByRole('button', { name: 'Evidence' }).first().click()
  await page.locator('.resolution-detail-drawer').waitFor()
  assert.ok((await page.locator('.resolution-detail-drawer h2').innerText()).startsWith('CASE-'))
  await save('05b_recommendation_detail.png')
  await page.getByLabel('Close recommendation detail').click()
  await getTab('Recommendations').click()
  await getTab('Group Comparison').click()
  assert.equal(await page.locator('.group-editor').first().locator('.group-members > span').count(), 1)
  await page.getByRole('button', { name: 'B = population minus A' }).click()
  await page.getByText(/Group B · n=26/).waitFor()
  await page.getByRole('button', { name: 'Clear B' }).click()
  await page.getByRole('button', { name: 'Clear A' }).click()
  await filterSelect(0).selectOption('ABSTAIN')
  await page.getByRole('button', { name: 'Build from filters' }).first().click()
  await page.locator('.group-editor').first().locator('strong').getByText(`${abstainCount} cases`, { exact: true }).waitFor()
  await filterSelect(0).selectOption('PRIORITY_ESCALATION')
  await page.getByRole('button', { name: 'Build from filters' }).nth(1).click()
  await page.locator('.group-editor').nth(1).locator('strong').getByText(`${escalationCount} cases`, { exact: true }).waitFor()
  const filteredCompareB = page.locator('.compare-results .compare-group').nth(1)
  await filteredCompareB.waitFor()
  assert.ok((await filteredCompareB.innerText()).includes(`n=${escalationCount}`))
  await getTab('Recommendations').click()
  await getTab('Group Comparison').click()
  assert.equal(await page.locator('.group-editor').first().locator('.group-members > span').count(), abstainCount)

  await getTab('Policy Simulation').click()
  await page.locator('.policy-cards > div').nth(2).waitFor()
  await page.locator('.resolution-customize summary').click()
  await page.getByLabel('Policy profile').selectOption('CUSTOM')
  const customSwitch = page.locator('.custom-switches input[type="checkbox"]:not(:disabled)').first()
  const customResponse = page.waitForResponse(response => response.url().includes('/analytics/policy-comparison') && response.status() === 200)
  await customSwitch.check()
  await customResponse
  await page.locator('.policy-cards > div').nth(2).waitFor()
  await save('06_policy_simulation.png')

  await getTab('AI Impact').click()
  await page.locator('.generative-grid > div').first().waitFor()
  assert.ok((await page.locator('.generative-grid').innerText()).includes('0'))
  await save('07_ai_impact.png')

  const scope = page.getByLabel('Investigation scope')
  await scope.selectOption('FULL_POPULATION')
  const question = page.getByLabel('Investigation question')
  await question.fill('Offline functional recovery — full population')
  await page.getByRole('button', { name: 'Send' }).click()
  await page.getByText(/END_OF_LONG_FIXTURE/).waitFor()
  assert.equal(investigatorRequests[0].all_cases, true)
  await page.getByRole('button', { name: 'Collapse Copilot' }).click()
  await page.getByRole('button', { name: 'Open Copilot' }).click()
  await getTab('EDA').click(); await getTab('AI Impact').click()
  await page.getByLabel('Collapse sidebar').click(); await page.getByLabel('Expand sidebar').click()
  await question.fill('Offline functional recovery — follow up')
  await page.getByRole('button', { name: 'Send' }).click()
  await page.getByText(/Synthetic offline response 2/).waitFor()
  assert.equal(investigatorRequests[1].continuity_token, 'c'.repeat(40))
  assert.equal(investigatorRequests[1].conversation_id, 'a'.repeat(32))
  assert.equal(investigatorRequests[1].resolution_run_id, resolution.value)
  const history = page.locator('.resolution-copilot .chat-history')
  const scrollMetrics = await history.evaluate(element => ({ clientHeight: element.clientHeight, scrollHeight: element.scrollHeight }))
  assert.ok(scrollMetrics.scrollHeight > scrollMetrics.clientHeight, 'long history has independent scroll area')
  await history.evaluate(element => { element.scrollTop = 0 })
  await history.evaluate(element => { element.scrollTop = element.scrollHeight })
  assert.ok(await page.locator('.resolution-copilot .answer-text').last().innerText().then(text => text.endsWith('END_OF_LONG_FIXTURE')))
  await save('08_copilot_long_scroll.png')

  await filterSelect(2).selectOption('')
  await filterSelect(0).selectOption('ABSTAIN')
  await scope.selectOption('FILTERED_POPULATION')
  await question.fill('Offline filtered scope')
  await page.getByRole('button', { name: 'Send' }).click()
  await page.getByText(/Synthetic offline response 3/).waitFor()
  assert.equal(investigatorRequests.at(-1).all_cases, false)
  assert.equal(investigatorRequests.at(-1).case_refs.length, abstainCount)
  await scope.selectOption('SELECTED_CASES')
  await question.fill('Offline selected scope')
  await page.getByRole('button', { name: 'Send' }).click()
  await page.getByText(/Synthetic offline response 4/).waitFor()
  assert.equal(investigatorRequests.at(-1).all_cases, false)
  assert.ok(investigatorRequests.at(-1).case_refs.length > 0)
  await scope.selectOption('INDIVIDUAL_CASE')
  await question.fill('Offline individual scope')
  await page.getByRole('button', { name: 'Send' }).click()
  await page.getByText(/Synthetic offline response 5/).waitFor()
  assert.equal(investigatorRequests.at(-1).case_refs.length, 1)
  await scope.selectOption('COMPARE_GROUPS')
  await question.fill('Offline compare groups scope')
  await page.getByRole('button', { name: 'Send' }).click()
  await page.getByText(/Synthetic offline response 6/).waitFor()
  assert.ok(investigatorRequests.at(-1).resolution_groups?.group_a.length > 0)
  assert.ok(investigatorRequests.at(-1).resolution_groups?.group_b.length > 0)

  await getTab('Overview').click(); await getTab('Recommendations').click(); await getTab('EDA').click()
  for (const name of ['Overview', 'Alert Management', 'Investigator', 'Fraud DNA', 'Fraud Network', 'Fraud Memory', 'Audit & Monitoring']) {
    await page.getByRole('button', { name, exact: true }).click()
    await page.waitForTimeout(120)
    assert.equal(await page.locator('.shell').count(), 1, `navigation available for ${name}`)
  }
  await page.getByRole('button', { name: 'Fraud Resolution' }).click()
  await page.getByRole('tab', { name: 'EDA' }).waitFor()

  const responsive = []
  for (const viewport of [{ width: 1280, height: 800 }, { width: 1440, height: 900 }, { width: 1920, height: 1080 }]) {
    await page.setViewportSize(viewport)
    await page.waitForTimeout(100)
    const geometry = await page.evaluate(() => {
      const header = document.querySelector('.resolution-context-controls')
      const buttons = document.querySelector('.resolution-header-actions')
      const app = document.querySelector('.shell')
      const appRect = app?.getBoundingClientRect()
      const mainRect = document.querySelector('.main')?.getBoundingClientRect()
      return { scrollWidth: document.documentElement.scrollWidth, viewportWidth: innerWidth,
        headerBottom: header?.getBoundingClientRect().bottom, actionsTop: buttons?.getBoundingClientRect().top,
        mainLeft: mainRect?.left, mainRight: mainRect?.right, appRight: appRect?.right }
    })
    assert.ok(geometry.scrollWidth <= viewport.width, `no horizontal page overflow at ${viewport.width}`)
    assert.ok(geometry.actionsTop > 0 && geometry.headerBottom > 0, 'header and action row are laid out')
    responsive.push({ viewport: `${viewport.width}x${viewport.height}`, noHorizontalOverflow: true })
    await save(`09_laptop_${viewport.width}x${viewport.height}.png`)
  }
  assert.deepEqual(errors, [])
  assert.equal(investigatorIntercepts, 6, 'all Investigator turns used the controlled offline response')
  const result = {
    operational_run_selected: true, resolution_run_selected: true,
    overview_kpis_and_charts: true, eda_full_population_cases: 27,
    filtered_population_cases: priorityDistribution.population_cases,
    filtered_action_abstain_cases: actionDist.population_cases,
    recommendation_selection_persisted_across_tabs: true,
    group_comparison: { group_a: compareJson.group_a.count, group_b: compareJson.group_b.count,
      filtered_group_a: abstainCount, filtered_group_b: escalationCount, complement_built: 26 },
    policy_profiles_and_custom_recalculation: true,
    ai_impact_persisted_zero_coverage_visible: true,
    copilot_scopes: investigatorRequests.map(request => ({ all_cases: request.all_cases,
      case_count: request.case_refs?.length ?? 0, has_resolution_id: Boolean(request.resolution_run_id),
      has_groups: Boolean(request.resolution_groups) })),
    conversation_continuity: true, long_response_scroll: scrollMetrics,
    page_errors: errors, provider_calls: 0, investigator_requests_intercepted: investigatorIntercepts, responsive,
    api_analytics_responses: apiResponses,
  }
  fs.writeFileSync(path.join(output, 'validation.json'), JSON.stringify(result, null, 2) + '\n', { mode: 0o600 })
  console.log(JSON.stringify({ status: 'PASS', screenshots: fs.readdirSync(output).filter(file => file.endsWith('.png')).length,
    providerCalls: 0, interceptedInvestigatorRequests: investigatorIntercepts, pageErrors: errors.length, edaFilteredCases: priorityDistribution.population_cases,
    groupCounts: [compareJson.group_a.count, compareJson.group_b.count], copilotTurns: investigatorRequests.length }))
} finally {
  await browser.close()
}
