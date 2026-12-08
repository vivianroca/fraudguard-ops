import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright'

const here = path.dirname(fileURLToPath(import.meta.url))
const repo = path.resolve(here, '../..')
const envText = fs.readFileSync(path.join(repo, '.env.f16demo'), 'utf8')
const line = envText.split(/\r?\n/).find(item => item.startsWith('FRAUDGUARD_API_TOKEN_ANALISTA='))
const token = line?.slice(line.indexOf('=') + 1).trim().replace(/^("|')(.*)\1$/, '$2')
if (!token) throw new Error('demo_analyst_credential_unavailable')
const out = path.join(repo, 'docs/screenshots/resolution/f16j4_fix')
fs.mkdirSync(out, { recursive: true })
const browser = await chromium.launch({ headless: true })
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 })
const pageErrors = []
page.on('pageerror', error => pageErrors.push(error.name))
page.on('console', message => { if (message.type() === 'error') pageErrors.push('console_error') })
let continuityBodies = []
let activeTestTurn = 0
let reportAuthPresent = false
await page.route('**/api/alertas/*/informe', async route => {
  reportAuthPresent = Boolean(route.request().headers().authorization)
  await route.fulfill({ status: 200, contentType: 'application/pdf', headers: { 'content-disposition': 'attachment; filename="synthetic-report.pdf"' }, body: '%PDF-synthetic-fixture' })
})
await page.route('**/api/investigations/unified', async route => {
  const payload = route.request().postDataJSON()
  continuityBodies.push(payload)
  activeTestTurn += 1
  const id = 'a'.repeat(32)
  const response = {
    investigation_id: `${activeTestTurn}`.padStart(32, '0'), case_ref: 'CASE-0001', mode: 'FULL_RUN', case_refs: [],
    status: 'CONVERSATIONAL', response_mode: 'CONVERSATIONAL', intent: activeTestTurn === 1 ? 'CONVERSATIONAL' : 'FOLLOW_UP',
    response: `Offline UI continuity fixture — synthetic turn ${activeTestTurn}. No provider or MCP request was made.`,
    claims: [], conversation_id: id, continuity_token: 'c'.repeat(40), tools_used: [], findings: [], data_gaps: [], limitations: [],
    budget: { logical_calls: 0, http_requests: 0, tool_calls: 0, iterations: 0, deadline_seconds: 180,
      latency_ms: 1, input_tokens: 0, output_tokens: 0, reasoning_tokens: 0, cost_complete: false,
      session_budget_usd: null, session_spent_usd: null, session_reserved_usd: null, session_remaining_usd: null },
  }
  await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(response) })
})

try {
  await page.goto('http://127.0.0.1:5173', { waitUntil: 'networkidle' })
  await page.getByLabel('Analyst access token').fill(token)
  await page.getByRole('button', { name: /Secure sign in/ }).click()
  await page.getByRole('button', { name: 'Fraud Resolution' }).waitFor()
  await page.screenshot({ path: path.join(out, '01_navigation_expanded.png'), fullPage: true })
  const collapseControl = page.locator('.sidebar .brand > button.icon-btn.collapse')
  const collapseInfo = await collapseControl.evaluateAll(elements => elements.map(element => ({ label:element.getAttribute('aria-label'), display:getComputedStyle(element).display, visibility:getComputedStyle(element).visibility, rect:(()=>{const r=element.getBoundingClientRect();return {x:r.x,y:r.y,w:r.width,h:r.height}})() })))
  if (!collapseInfo.length) throw new Error('sidebar_toggle_not_rendered')
  console.log(`sidebar_toggle=${JSON.stringify(collapseInfo)}`)
  await collapseControl.click({ timeout: 2000 })
  await page.screenshot({ path: path.join(out, '02_sidebar_collapsed.png'), fullPage: true })
  await page.getByRole('button', { name: 'Expand sidebar' }).click()
  await page.getByRole('button', { name: 'Fraud Resolution' }).click()
  await page.getByRole('heading', { name: 'Resolution Workspace' }).waitFor()

  const runSelect = page.getByLabel('Operational run')
  await page.waitForFunction(() => document.querySelectorAll('select[aria-label="Operational run"] option').length > 1)
  const runOptions = await runSelect.locator('option').evaluateAll(items => items.map(option => ({ value: option.value, text: option.textContent || '' })))
  const selectedRun = runOptions.find(option => /27 cases/.test(option.text)) ?? runOptions.find(option => /\d+ cases/.test(option.text))
  if (selectedRun) await runSelect.selectOption(selectedRun.value)
  const resolutionSelect = page.getByLabel('Resolution run')
  await page.waitForTimeout(800)
  const resolutionOptions = await resolutionSelect.locator('option').evaluateAll(items => items.map(option => ({ value: option.value, text: option.textContent || '' })))
  const persisted = resolutionOptions.find(option => option.value && /COMPLETED|PARTIAL|FAILED/.test(option.text))
  if (persisted) await resolutionSelect.selectOption(persisted.value)
  await page.waitForTimeout(1200)
  await page.screenshot({ path: path.join(out, '03_overview.png'), fullPage: true })

  if (selectedRun) {
    await page.getByRole('button', { name: 'Alert Management' }).click()
    await page.getByRole('button', { name: 'Executive report' }).click()
    await page.waitForTimeout(200)
    if (!reportAuthPresent || !await page.getByRole('button', { name: 'Sign out' }).count()) throw new Error('authenticated_report_or_session_persistence_failed')
    await page.getByRole('button', { name: 'Fraud Resolution' }).click()
    await page.waitForTimeout(400)
  }

  await page.getByRole('tab', { name: 'Recommendations' }).click()
  await page.waitForTimeout(500)
  await page.screenshot({ path: path.join(out, '04_recommendations.png'), fullPage: true })
  if (persisted && await page.getByLabel(/Select CASE-/).count() >= 2) {
    await page.getByLabel(/Select CASE-/).nth(0).check()
    await page.getByRole('button', { name: /Add selected → A/ }).click()
    await page.getByRole('button', { name: 'Clear selection' }).click()
    await page.getByLabel(/Select CASE-/).nth(1).check()
    await page.getByRole('button', { name: /Add selected → B/ }).click()
  }
  await page.getByRole('tab', { name: 'EDA' }).click()
  await page.waitForTimeout(500)
  await page.screenshot({ path: path.join(out, '05_eda.png'), fullPage: true })
  await page.getByRole('tab', { name: 'Group Comparison' }).click()
  await page.waitForTimeout(500)
  await page.screenshot({ path: path.join(out, '06_group_comparison.png'), fullPage: true })
  await page.getByRole('tab', { name: 'Policy Simulation' }).click()
  await page.locator('.resolution-customize details summary').click()
  await page.waitForTimeout(300)
  await page.screenshot({ path: path.join(out, '07_policy_simulation.png'), fullPage: true })
  await page.getByRole('tab', { name: 'AI Impact' }).click()
  await page.waitForTimeout(500)
  await page.screenshot({ path: path.join(out, '08_ai_impact.png'), fullPage: true })

  if (persisted) {
    const question = page.getByLabel('Investigation question')
    await question.fill('Offline UI continuity fixture — first turn')
    await page.getByRole('button', { name: 'Send' }).click()
    await page.getByText(/synthetic turn 1/).waitFor()
    await page.getByRole('button', { name: 'Collapse Copilot' }).click()
    await page.getByRole('button', { name: 'Open Copilot' }).click()
    await page.getByRole('tab', { name: 'Overview' }).click()
    await page.getByRole('tab', { name: 'EDA' }).click()
    await page.getByLabel('Collapse sidebar').click()
    await page.getByLabel('Expand sidebar').click()
    await page.getByLabel('Investigation question').fill('Offline UI continuity fixture — follow-up')
    await page.getByRole('button', { name: 'Send' }).click()
    await page.getByText(/synthetic turn 2/).waitFor()
    if (continuityBodies.length !== 2 || continuityBodies[1].continuity_token !== 'c'.repeat(40)
      || continuityBodies[1].conversation_id !== 'a'.repeat(32)
      || continuityBodies[1].resolution_run_id !== persisted.value) throw new Error('copilot_continuity_context_not_preserved')
    await page.screenshot({ path: path.join(out, '09_copilot_continuity.png'), fullPage: false })
  }

  await page.setViewportSize({ width: 1280, height: 800 })
  if (!await page.getByLabel('Collapse sidebar').count()) await page.getByLabel('Expand sidebar').click()
  await page.getByLabel('Collapse sidebar').click()
  await page.waitForTimeout(300)
  await page.screenshot({ path: path.join(out, '10_laptop_collapsed_sidebar.png'), fullPage: false })
  const responsiveChecks = []
  for (const viewport of [{ width: 1280, height: 800 }, { width: 1440, height: 900 }, { width: 1920, height: 1080 }]) {
    await page.setViewportSize(viewport)
    await page.waitForTimeout(150)
    const geometry = await page.evaluate(() => {
      const rect = selector => { const el = document.querySelector(selector); if (!el) return null; const r = el.getBoundingClientRect(); return { left:r.left,right:r.right,top:r.top,bottom:r.bottom } }
      return { documentWidth:document.documentElement.scrollWidth, analysis:rect('.resolution-analysis-column'), copilot:rect('.resolution-copilot') }
    })
    responsiveChecks.push({ viewport:`${viewport.width}x${viewport.height}`, noHorizontalOverflow:geometry.documentWidth<=viewport.width,
      columnsDoNotOverlap:!geometry.analysis||!geometry.copilot||geometry.copilot.left>=geometry.analysis.right-1||geometry.copilot.right<=geometry.analysis.left+1 })
  }
  fs.writeFileSync(path.join(out, 'capture_status.json'), JSON.stringify({
    capturedScreenshots: fs.readdirSync(out).filter(name => name.endsWith('.png')).length,
    selectedOperationalRun: Boolean(selectedRun), persistedResolutionRun: Boolean(persisted),
    authenticatedReportRequest: reportAuthPresent, sessionRetainedAfterReport: await page.getByRole('button', { name: 'Sign out' }).count() > 0,
    simulatedContinuityTurns: continuityBodies.length, providerCalls:0, pageErrors, responsiveChecks,
  }, null, 2) + '\n', { mode:0o600 })
} finally { await browser.close() }
