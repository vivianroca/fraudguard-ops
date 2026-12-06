import { readFileSync, mkdirSync, writeFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { chromium } from 'playwright'

const root = resolve(import.meta.dirname, '../..')
const env = Object.fromEntries(readFileSync(resolve(root, '.env.f16demo'), 'utf8').split(/\r?\n/)
  .filter(line => line && !line.startsWith('#') && line.includes('='))
  .map(line => { const at = line.indexOf('='); return [line.slice(0, at), line.slice(at + 1)] }))
const token = env.FRAUDGUARD_API_TOKEN_ANALISTA
if (!token) throw new Error('demo_analyst_credential_missing')
const output = resolve(root, 'docs/screenshots')
mkdirSync(output, { recursive: true })
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.F16_CHROME_PATH || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  args: ['--no-sandbox'],
})
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 })
const errors = []
page.on('pageerror', error => errors.push(error.name))
page.on('console', message => { if (message.type() === 'error') errors.push('console_error') })

try {
  await page.goto('http://127.0.0.1:5173', { waitUntil: 'domcontentloaded' })
  await page.locator('#token').fill(token)
  await page.getByRole('button', { name: 'Secure sign in' }).click()
  await page.getByRole('heading', { name: 'Overview' }).waitFor()
  await page.waitForTimeout(700)
  await page.screenshot({ path: resolve(output, 'f16-overview.png') })
  process.stdout.write('captured overview\n')

  const views = [
    ['Alert Management', 'f16-alert-management.png'],
    ['Fraud DNA', 'f16-fraud-dna.png'],
    ['Fraud Network', 'f16-fraud-network.png'],
    ['Investigator', 'f16-investigator.png'],
    ['Fraud Memory', 'f16-fraud-memory.png'],
    ['Audit & Monitoring', 'f16-audit-monitoring.png'],
  ]
  for (const [name, filename] of views) {
    process.stdout.write(`opening ${name}\n`)
    await page.locator('.nav-item').filter({ hasText: name }).click()
    await page.evaluate(() => window.scrollTo(0, 0))
    await page.getByRole('heading', { name, exact: true }).waitFor()
    await page.waitForTimeout(800)
    if (name === 'Alert Management') {
      if (process.env.F16_UPLOAD_SYNTHETIC === '1') {
        const picker = page.locator('input[type=file]')
        await picker.setInputFiles(resolve(root, 'demo/data/reports/alerta_20261123_0900.csv'))
        await page.getByRole('button', { name: 'Process cut' }).click()
        await page.getByText(/Cut completed · run/).waitFor({ timeout: 60000 })
        await page.waitForTimeout(500)
      }
      const runSelect = page.locator('select').first()
      const options = await runSelect.locator('option').evaluateAll(items => items.map(item => item.value).filter(Boolean))
      if (options.length) { await runSelect.selectOption(options[0]); await page.waitForTimeout(500) }
      const reviewButton = page.getByRole('button', { name: 'Review', exact: true }).first()
      if (await reviewButton.count()) { await reviewButton.click(); await page.waitForTimeout(250) }
    }
    if (name === 'Fraud Network') {
      const select = page.locator('select').first()
      const options = await select.locator('option').evaluateAll(items => items.map(item => item.value).filter(Boolean))
      if (options.length) { await select.selectOption(options[0]); await page.waitForTimeout(700) }
      const typeFilter = page.locator('.filter-row select').first()
      await typeFilter.selectOption('DEVICE')
      await page.waitForTimeout(200)
      await typeFilter.selectOption('ALL')
      await page.evaluate(() => window.scrollTo(0, 0))
      await page.screenshot({ path: resolve(output, filename) })
      const metricRow = page.locator('.grid-2 tbody tr').first()
      if (await metricRow.count()) { await metricRow.click(); await page.waitForTimeout(200) }
      await page.locator('.grid-2').first().scrollIntoViewIfNeeded()
      await page.screenshot({ path: resolve(output, 'f16-network-details.png') })
    }
    if (name === 'Fraud DNA') {
      const profile = page.locator('.profile-row').first()
      if (await profile.count()) { await profile.click(); await page.waitForTimeout(400) }
    }
    if (name === 'Fraud Memory') {
      const input = page.getByPlaceholder(/Search rules/)
      await input.fill('human review escalation policy')
      await page.getByRole('button', { name: 'Search memory' }).click()
      await page.waitForTimeout(900)
    }
    if (name !== 'Fraud Network') await page.screenshot({ path: resolve(output, filename) })
    if (name === 'Alert Management') await page.getByRole('button', { name: 'Cancel' }).click()
    process.stdout.write(`captured ${name}\n`)
  }
  writeFileSync(resolve(output, 'f16_browser_validation.json'), JSON.stringify({
    browser: 'Google Chrome via Playwright', viewport: '1440x900',
    authenticated: true, screenshots: views.length + 2, pageErrors: errors,
  }, null, 2) + '\n')
  process.stdout.write(JSON.stringify({ screenshots: views.length + 2, page_errors: errors.length }) + '\n')
} finally {
  await browser.close()
}
