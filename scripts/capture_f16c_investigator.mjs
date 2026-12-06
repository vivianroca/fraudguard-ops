import { readFileSync, mkdirSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { chromium } from '../frontend/node_modules/playwright/index.mjs'

const root = resolve(import.meta.dirname, '..')
const demoEnv = Object.fromEntries(readFileSync(resolve(root, '.env.f16demo'), 'utf8').split(/\r?\n/)
  .filter(line => line && !line.startsWith('#') && line.includes('='))
  .map(line => { const at = line.indexOf('='); return [line.slice(0, at), line.slice(at + 1)] }))
const analystToken = demoEnv.FRAUDGUARD_API_TOKEN_ANALISTA
if (!analystToken) throw new Error('demo_analyst_credential_missing')

const outDir = resolve(root, 'docs/screenshots/investigator')
mkdirSync(outDir, { recursive: true })
const browser = await chromium.launch({
  headless: true,
  executablePath: process.env.F16_CHROME_PATH || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  args: ['--no-sandbox'],
})
const page = await browser.newPage({ viewport: { width: 1440, height: 1100 }, deviceScaleFactor: 1 })
const errors = []
let inferencePosts = 0
page.on('pageerror', error => errors.push(error.name))
page.on('console', message => { if (message.type() === 'error') errors.push('console_error') })
page.on('request', request => {
  if (request.method() === 'POST' && new URL(request.url()).pathname.endsWith('/investigations')) inferencePosts++
})

try {
  await page.goto('http://127.0.0.1:5173', { waitUntil: 'domcontentloaded' })
  await page.locator('#token').fill(analystToken)
  await page.getByRole('button', { name: 'Secure sign in' }).click()
  await page.getByRole('heading', { name: 'Overview' }).waitFor()
  await page.locator('.nav-item').filter({ hasText: 'Investigator' }).click()
  await page.getByRole('heading', { name: 'Investigator', exact: true }).waitFor()
  const runSelect = page.locator('.investigator-scope select').nth(0)
  await runSelect.locator('option').nth(1).waitFor({ state: 'attached' })
  const runValue = await runSelect.locator('option').nth(1).getAttribute('value')
  if (!runValue) throw new Error('completed_demo_run_unavailable')
  await runSelect.selectOption(runValue)
  await page.locator('.investigator-scope select').nth(1).locator('option').nth(1).waitFor({ state: 'attached' })
  await page.waitForSelector('.availability-banner')
  const status = await page.locator('.availability-banner b').innerText()
  const sourceStates = await page.locator('.source-chips span').allInnerTexts()
  const sourceReasons = await page.locator('.source-reason').allInnerTexts()
  const caseRef = await page.locator('.investigator-scope select').nth(1).inputValue()
  const composerDisabled = await page.getByRole('textbox', { name: 'Investigation question' }).isDisabled()
  const submitDisabled = await page.getByRole('button', { name: /Investigate/ }).isDisabled()
  if (status !== 'OpenRouter credential not configured' && status !== 'Investigator ready') {
    throw new Error('unexpected_investigator_availability_state')
  }
  if (status !== 'Investigator ready' && (!composerDisabled || !submitDisabled)) {
    throw new Error('composer_not_disabled_without_provider_credential')
  }
  if (inferencePosts !== 0) throw new Error('unexpected_inference_request')
  await page.screenshot({ path: resolve(outDir, 'f16c-investigator.png'), fullPage: true })
  const evidence = {
    browser: 'Google Chrome via Playwright', viewport: '1440x1100',
    authenticated_ui: true, run_and_case_loaded: Boolean(runValue && caseRef),
    case_alias: caseRef, investigator_status: status, sources: sourceStates,
    source_reasons: sourceReasons,
    composer_disabled_without_credential: status !== 'Investigator ready' ? composerDisabled && submitDisabled : false,
    inference_requests: inferencePosts, page_errors: errors,
  }
  writeFileSync(resolve(outDir, 'f16c-browser-validation.json'), JSON.stringify(evidence, null, 2) + '\n')
  process.stdout.write(JSON.stringify({
    authenticated_ui: evidence.authenticated_ui, run_and_case_loaded: evidence.run_and_case_loaded,
    investigator_status: evidence.investigator_status, inference_requests: inferencePosts,
    page_errors: errors.length, screenshot: 'docs/screenshots/investigator/f16c-investigator.png',
  }) + '\n')
} finally {
  await browser.close()
}
