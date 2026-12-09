import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { chromium } from 'playwright'
import { downloadInvestigatorHtml } from '../src/investigatorHtmlExport.ts'

const samplePath = process.argv[2]
if (!samplePath) throw new Error('usage: node frontend/scripts/investigatorHtmlExport.browser.mjs <sample.html>')
const html = await readFile(samplePath, 'utf8')
const browser = await chromium.launch({ headless: true })
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 800 } })
  const requests = []
  page.on('request', request => requests.push(request.url()))
  await page.setContent(html, { waitUntil: 'load' })
  assert.equal(await page.title(), 'Historical Investigation Record · FraudGuard Ops')
  const detailCount = await page.locator('details').count()
  assert.ok(detailCount >= 5)
  await page.locator('details summary').first().click()
  assert.equal(await page.locator('details').first().evaluate(node => node.open), true)
  await page.setViewportSize({ width: 375, height: 812 })
  assert.ok(await page.locator('body').evaluate(node => node.scrollWidth <= window.innerWidth + 1))
  await page.emulateMedia({ media: 'print' })
  const printBackground = await page.locator('body').evaluate(node => getComputedStyle(node).backgroundColor)
  assert.equal(printBackground, 'rgb(255, 255, 255)')
  assert.deepEqual(requests, [])

  const downloadPage = await browser.newPage({ acceptDownloads: true })
  const downloaded = downloadPage.waitForEvent('download')
  await downloadPage.evaluate(({ implementation, contents, filename }) => {
    const downloadHtml = new Function(`return (${implementation})`)()
    downloadHtml(contents, filename)
  }, { implementation: downloadInvestigatorHtml.toString(), contents: html, filename: 'historical-record-test.html' })
  const file = await downloaded
  assert.equal(file.suggestedFilename(), 'historical-record-test.html')
  console.log(JSON.stringify({ status: 'passed', title: await page.title(), details: detailCount,
    offline_requests: requests.length, responsive_width: 375, print_background: printBackground,
    browser_download: file.suggestedFilename() }))
} finally {
  await browser.close()
}
