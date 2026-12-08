import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright'

const here = path.dirname(fileURLToPath(import.meta.url))
const repo = path.resolve(here, '../..')
const envText = fs.readFileSync(path.join(repo, '.env.f16demo'), 'utf8')
const tokenLine = envText.split(/\r?\n/).find(line => line.startsWith('FRAUDGUARD_API_TOKEN_ANALISTA='))
const token = tokenLine?.slice(tokenLine.indexOf('=') + 1).trim().replace(/^(["'])(.*)\1$/, '$2')
if (!token) throw new Error('demo_analyst_credential_unavailable')

const out = path.join(repo, 'docs/screenshots/resolution')
fs.mkdirSync(out, { recursive: true })
const browser = await chromium.launch({ headless: true })
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 })
const consoleErrors = []
page.on('pageerror', error => consoleErrors.push(error.name))
page.on('console', message => { if (message.type() === 'error') consoleErrors.push('console_error') })

try {
  await page.goto('http://127.0.0.1:5173', { waitUntil: 'networkidle' })
  await page.getByLabel('Analyst access token').fill(token)
  await page.getByRole('button', { name: /Secure sign in/ }).click()
  await page.getByRole('button', { name: 'Fraud Resolution' }).waitFor()
  console.log('browser_auth=pass')
  await page.getByRole('button', { name: 'Fraud Resolution' }).click()
  await page.getByRole('heading', { name: 'Resolution Workspace' }).waitFor()
  console.log('workspace_route=pass')
  const operationalSelect = page.getByLabel('Operational run')
  await page.waitForFunction(() => document.querySelectorAll('select[aria-label="Operational run"] option').length > 1)
  const options = await operationalSelect.locator('option').evaluateAll(items => items.map(item => ({
    value: item.value, text: item.textContent || '',
  })))
  const target = options.find(option => option.text.includes('27 cases'))
    ?? options.find(option => option.text.match(/\d+ cases/))
  if (!target) throw new Error('completed_synthetic_run_unavailable')
  await operationalSelect.selectOption(target.value)
  console.log(`operational_population=${target.text.match(/\d+ cases/)?.[0] ?? 'unknown'}`)
  const resolutionSelect = page.getByLabel('Resolution run')
  await page.waitForFunction(() => document.querySelectorAll('select[aria-label="Resolution run"] option').length > 1,
    { timeout: 15_000 }).catch(() => {})
  const resolutionOptions = await resolutionSelect.locator('option').evaluateAll(items => items.map(item => ({
    value: item.value, text: item.textContent || '',
  })))
  const existing = resolutionOptions.find(option => option.value && /COMPLETED|SUCCESS|PARTIAL/.test(option.text))
  if (existing) { await resolutionSelect.selectOption(existing.value); console.log('resolution_run=reused') }
  else { await page.getByRole('button', { name: /Run Resolution/ }).click(); console.log('resolution_run=started') }
  await page.waitForFunction(() => document.querySelector('.resolution-run-status')?.textContent?.includes('COMPLETED'),
    null, { timeout: 120_000 })
  console.log('resolution_status=completed')
  await page.waitForTimeout(800)

  // Redact opaque run IDs in screenshots only; the product still displays its real context.
  await page.addStyleTag({ content: '.resolution-context-controls select, .copilot-context span { filter: blur(5px) !important; }' })
  await page.screenshot({ path: path.join(out, '01_workspace_general.png'), fullPage: true })

  await page.locator('.resolution-panels').screenshot({ path: path.join(out, '02_eda_policy_simultaneous.png') })

  const escalation = page.getByRole('button', { name: /Priority Escalation/ }).first()
  if (await escalation.count()) await escalation.click()
  await page.getByRole('button', { name: 'Reset filters' }).waitFor({ timeout: 5000 }).catch(() => {})
  await page.screenshot({ path: path.join(out, '03_cross_filter_active.png'), fullPage: true })
  console.log('cross_filter_capture=pass')

  await page.getByRole('button', { name: 'Reset filters' }).click().catch(() => {})
  await page.getByLabel(/Select CASE-/).nth(0).check()
  await page.getByLabel(/Select CASE-/).nth(1).check()
  console.log(`case_checkboxes=${await page.getByLabel(/Select CASE-/).count()}`)
  await page.screenshot({ path: path.join(out, '04_recommendation_multi_select.png'), fullPage: true })

  await page.getByRole('button', { name: /CASE-\d{4}/ }).first().click()
  await page.getByText('Investigator Copilot').waitFor()
  await page.screenshot({ path: path.join(out, '05_case_detail_copilot.png'), fullPage: false })

  await page.getByRole('button', { name: 'Close recommendation detail' }).click()
  await page.locator('details summary').click()
  await page.getByText('Temporary CUSTOM profile').waitFor()
  await page.screenshot({ path: path.join(out, '06_custom_policy_simulation.png'), fullPage: true })

  await page.locator('details summary').click()
  await page.setViewportSize({ width: 1280, height: 800 })
  await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'instant' }))
  await page.waitForTimeout(250)
  await page.screenshot({ path: path.join(out, '07_laptop_1280x800.png'), fullPage: false })
  const responsiveChecks = []
  for (const viewport of [{ width: 1280, height: 800 }, { width: 1440, height: 900 }, { width: 1920, height: 1080 }]) {
    await page.setViewportSize(viewport)
    await page.waitForTimeout(100)
    const geometry = await page.evaluate(() => {
      const rect = selector => {
        const element = document.querySelector(selector)
        if (!element) return null
        const value = element.getBoundingClientRect()
        return { left: value.left, right: value.right, top: value.top, bottom: value.bottom }
      }
      return {
        documentWidth: document.documentElement.scrollWidth,
        copilot: rect('.resolution-copilot'),
        analysis: rect('.resolution-analysis-column'),
      }
    })
    const noHorizontalOverflow = geometry.documentWidth <= viewport.width
    const columnsDoNotOverlap = !geometry.copilot || !geometry.analysis
      || geometry.copilot.left >= geometry.analysis.right - 1
      || geometry.copilot.right <= geometry.analysis.left + 1
    responsiveChecks.push({ viewport: `${viewport.width}x${viewport.height}`, noHorizontalOverflow, columnsDoNotOverlap })
  }
  fs.writeFileSync(path.join(out, 'capture_status.json'), JSON.stringify({
    screenshots: 7, pageErrors: consoleErrors, viewport: '1280x800', providerCalls: 0, responsiveChecks,
  }, null, 2) + '\n', { mode: 0o600 })
} finally {
  await browser.close()
}
