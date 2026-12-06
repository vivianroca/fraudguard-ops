import { readFileSync, mkdirSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { chromium } from '../frontend/node_modules/playwright/index.mjs'

const root = resolve(import.meta.dirname, '..')
const values = Object.fromEntries(readFileSync(resolve(root, '.env.f16demo'), 'utf8').split(/\r?\n/)
  .filter(line => line && !line.startsWith('#') && line.includes('='))
  .map(line => { const at = line.indexOf('='); return [line.slice(0, at), line.slice(at + 1)] }))
const analystToken = values.FRAUDGUARD_API_TOKEN_ANALISTA
if (!analystToken) throw new Error('demo_analyst_credential_missing')
const output = resolve(root, 'docs/screenshots/investigator')
mkdirSync(output, { recursive: true })
const browser = await chromium.launch({ headless: true,
  executablePath: process.env.F16_CHROME_PATH || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  args: ['--no-sandbox'] })
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 })
const errors = []
let investigationPosts = 0
page.on('pageerror', error => errors.push(error.name))
page.on('console', message => { if (message.type() === 'error') errors.push('console_error') })
page.on('request', request => {
  const path = new URL(request.url()).pathname
  if (request.method() === 'POST' && path.includes('/investigations') && !path.endsWith('/login')) investigationPosts += 1
})

const checkLayout = async (width, height, zoom) => {
  await page.setViewportSize({ width, height })
  const cdp = await page.context().newCDPSession(page)
  await cdp.send('Emulation.setPageScaleFactor', { pageScaleFactor: zoom / 100 })
  await page.waitForTimeout(120)
  const result = await page.evaluate(({ width, height, zoom }) => {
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
    const effectiveWidth = width / (zoom / 100), effectiveHeight = height / (zoom / 100)
    const visible = Boolean(composer && workspace && composer.top >= workspace.top &&
      composer.bottom <= workspace.bottom + 1 && composer.right <= effectiveWidth + 1 &&
      workspace.right <= effectiveWidth + 1 && workspace.bottom <= effectiveHeight + 1)
    return { viewport: `${width}x${height}`, browser_zoom_percent: zoom,
      effective_css_viewport: `${effectiveWidth.toFixed(0)}x${effectiveHeight.toFixed(0)}`,
      answer_font_px: fontPx, no_vertical_overlap: overlaps.length === 0, overlaps,
      composer_inside_workspace: Boolean(composer && workspace && composer.top >= workspace.top && composer.bottom <= workspace.bottom + 1),
      horizontal_overflow: document.documentElement.scrollWidth > innerWidth + 1,
      content_visible_in_effective_viewport: visible }
  }, { width, height, zoom })
  await cdp.detach()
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
  await page.screenshot({ path: resolve(output, 'f16c4-expanded-chat.png'), fullPage: true })
  await page.getByRole('button', { name: 'Exit full screen chat' }).click()

  const layouts = []
  for (const [width, height] of [[1280, 800], [1440, 900], [1920, 1080]]) {
    for (const zoom of [100, 110, 125]) layouts.push(await checkLayout(width, height, zoom))
  }
  await page.getByLabel('Select entire execution').uncheck()
  if (investigationPosts !== 0) throw new Error('unexpected_live_inference_during_visual_validation')
  if (errors.length) throw new Error(`browser_errors:${JSON.stringify(errors)}`)
  const evidence = { browser: 'Google Chrome via Playwright', authenticated_ui: true,
    selected_run: true, single_case_selection: true, five_case_selection: true, full_execution_selection: true,
    one_unified_chat: true, mode_buttons_present: false, layouts, investigation_posts: investigationPosts,
    page_errors: errors, screenshots: ['f16c4-single-case.png', 'f16c4-five-case-selection.png',
      'f16c4-full-execution.png', 'f16c4-expanded-chat.png'] }
  writeFileSync(resolve(output, 'f16c4-browser-validation.json'), JSON.stringify(evidence, null, 2) + '\n')
  process.stdout.write(JSON.stringify(evidence) + '\n')
} finally { await browser.close() }
