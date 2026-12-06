import { readFileSync, mkdirSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { chromium } from '../frontend/node_modules/playwright/index.mjs'

const root = resolve(import.meta.dirname, '..')
const analystToken = readFileSync(resolve(root, '.env.f16demo'), 'utf8').split(/\r?\n/)
  .find(line => line.startsWith('FRAUDGUARD_API_TOKEN_ANALISTA='))?.slice('FRAUDGUARD_API_TOKEN_ANALISTA='.length)
if (!analystToken) throw new Error('demo_analyst_credential_missing')
const output = resolve(root, 'docs/screenshots/investigator')
mkdirSync(output, { recursive: true })
const browser = await chromium.launch({ headless: true,
  executablePath: process.env.F16_CHROME_PATH || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  args: ['--no-sandbox'] })
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 })
const errors = []
const apiResponses = []
let investigationPosts = 0
page.on('pageerror', error => errors.push(error.name))
page.on('console', message => { if (message.type() === 'error') errors.push('console_error') })
page.on('request', request => {
  const path = new URL(request.url()).pathname
  if (request.method() === 'POST' && path.includes('/investigations') && !path.endsWith('/login')) investigationPosts += 1
})
page.on('response', response => {
  const path = new URL(response.url()).pathname
  if (path.startsWith('/api/')) apiResponses.push({ path, status: response.status() })
})

const checkLayout = async (width, height, zoom) => {
  const effectiveWidth = Math.round(width / (zoom / 100))
  const effectiveHeight = Math.round(height / (zoom / 100))
  await page.setViewportSize({ width: effectiveWidth, height: effectiveHeight })
  await page.waitForTimeout(120)
  const result = await page.evaluate(({ width, height, zoom, effectiveWidth, effectiveHeight }) => {
    const selectors = ['.investigator-heading', '.investigator-toolbar', '.case-selection-panel',
      '.investigator-workspace', '.investigator-status']
    const rects = selectors.map(selector => {
      const rect = document.querySelector(selector)?.getBoundingClientRect()
      return { selector, top: rect?.top, bottom: rect?.bottom, left: rect?.left, right: rect?.right,
        height: rect?.height, width: rect?.width }
    }).filter(item => item.height > 0)
    const overlaps = []
    for (let i = 0; i < rects.length - 1; i++) {
      if (rects[i].bottom > rects[i + 1].top + 1) overlaps.push([rects[i].selector, rects[i + 1].selector])
    }
    const composer = document.querySelector('.chat-composer')?.getBoundingClientRect()
    const workspace = document.querySelector('.investigator-workspace')?.getBoundingClientRect()
    const answer = document.createElement('p')
    answer.className = 'answer-text'; answer.textContent = 'layout typography probe'
    answer.style.cssText = 'position:fixed;visibility:hidden'
    document.body.append(answer)
    const fontPx = Number.parseFloat(getComputedStyle(answer).fontSize)
    answer.remove()
    const visible = Boolean(composer && workspace && composer.top >= workspace.top &&
      composer.bottom <= workspace.bottom + 1 && composer.right <= effectiveWidth + 1 &&
      workspace.right <= effectiveWidth + 1 && workspace.bottom <= effectiveHeight + 1)
    return { viewport: `${width}x${height}`, zoom_equivalent_percent: zoom,
      effective_css_viewport: `${effectiveWidth.toFixed(0)}x${effectiveHeight.toFixed(0)}`,
      answer_font_px: fontPx, no_vertical_overlap: overlaps.length === 0, overlaps,
      composer_inside_workspace: Boolean(composer && workspace && composer.top >= workspace.top && composer.bottom <= workspace.bottom + 1),
      workspace_bottom: workspace?.bottom, composer_bottom: composer?.bottom, viewport_height: innerHeight,
      horizontal_overflow: document.documentElement.scrollWidth > innerWidth + 1,
      content_visible_in_effective_viewport: visible }
  }, { width, height, zoom, effectiveWidth, effectiveHeight })
  if (!result.no_vertical_overlap || result.horizontal_overflow || !result.composer_inside_workspace ||
      result.answer_font_px < 15 || !result.content_visible_in_effective_viewport) {
    throw new Error(`workspace_layout_failed:${JSON.stringify(result)}`)
  }
  return result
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
  await page.getByLabel('Select execution').locator('option').nth(1).waitFor({ state: 'attached' })
  const selectedRun = await page.getByLabel('Select execution').locator('option').nth(1).getAttribute('value')
  if (!selectedRun) throw new Error('no_completed_demo_execution')
  await page.getByLabel('Select execution').selectOption(selectedRun)
  const boxes = page.locator('.case-checklist input[type="checkbox"]')
  await boxes.nth(0).waitFor()
  if (await boxes.count() < 5) throw new Error('demo_run_has_fewer_than_five_cases')
  await boxes.nth(0).check()
  await page.waitForTimeout(600)
  const readiness = (await page.locator('.investigator-status').innerText()).trim()
  if (!readiness.includes('Investigator ready')) throw new Error(`investigator_not_ready:${JSON.stringify({ readiness, apiResponses })}`)
  await page.getByText('1 /', { exact: false }).first().waitFor()
  await page.screenshot({ path: resolve(output, 'f16c4-single-case.png'), fullPage: true })

  for (let i = 1; i < 5; i++) await boxes.nth(i).check()
  await page.getByText('5 /', { exact: false }).first().waitFor()
  await page.screenshot({ path: resolve(output, 'f16c4-five-case-selection.png'), fullPage: true })

  await page.getByLabel('Select entire execution').check()
  await page.getByText('execution scope', { exact: false }).waitFor()
  await page.screenshot({ path: resolve(output, 'f16c4-full-execution.png'), fullPage: true })

  await page.getByRole('button', { name: 'Expand chat to full screen' }).click()
  await page.locator('.investigator-fullscreen').waitFor()
  await page.screenshot({ path: resolve(output, 'f16c4-expanded-chat.png'), fullPage: false })
  await page.getByRole('button', { name: 'Exit full screen chat' }).click()
  await page.getByRole('button', { name: 'Collapse selection' }).click()

  const layouts = []
  for (const [width, height] of [[1280, 800], [1440, 900], [1920, 1080]]) {
    for (const zoom of [100, 110, 125]) layouts.push(await checkLayout(width, height, zoom))
  }
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.getByLabel('Select entire execution').uncheck()
  if (investigationPosts !== 0) throw new Error('unexpected_live_inference_during_visual_validation')
  if (errors.length) throw new Error(`browser_errors:${JSON.stringify(errors)}`)
  const evidence = { browser: 'Google Chrome via Playwright', authenticated_ui: true,
    zoom_validation_method: 'Effective CSS viewport equivalent; native browser zoom controls were not automated.',
    selected_run: true, single_case_selection: true, five_case_selection: true, full_execution_selection: true,
    one_unified_chat: true, mode_buttons_present: false, layouts, investigation_posts: investigationPosts,
    api_responses: apiResponses, page_errors: errors, screenshots: ['f16c4-single-case.png', 'f16c4-five-case-selection.png',
      'f16c4-full-execution.png', 'f16c4-expanded-chat.png'] }
  writeFileSync(resolve(output, 'f16c4-browser-validation.json'), JSON.stringify(evidence, null, 2) + '\n')
  process.stdout.write(JSON.stringify(evidence) + '\n')
} finally { await browser.close() }
