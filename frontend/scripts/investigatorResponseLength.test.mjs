import test from 'node:test'
import assert from 'node:assert/strict'
import { buildInvestigatorHtml } from '../src/investigatorHtmlExport.ts'

test('HTML export preserves the full 6000-character final response', () => {
  const response = 'x'.repeat(6000)
  const answer = {
    investigation_id: 'a'.repeat(32),
    case_ref: 'CASE-0001',
    case_refs: ['CASE-0001'],
    mode: 'SINGLE_CASE',
    status: 'PARTIAL',
    response_mode: 'DETERMINISTIC_VERIFIED',
    intent: 'ANALYSIS',
    response,
    claims: [],
    findings: [],
    tools_used: [],
    data_gaps: [],
    limitations: [],
    budget: { logical_calls: 0, http_requests: 0, tool_calls: 0, iterations: 0,
      deadline_seconds: 180, cost_complete: false },
  }
  const html = buildInvestigatorHtml([{ id: 'turn-1', role: 'investigator', answer }], {
    authorizedCaseRefs: ['CASE-0001'],
    scopeLabel: 'Selected case',
    filters: {},
  }, { transcript_persisted: false }, '2026-12-09T00:00:00.000Z')

  assert.ok(html.includes(`<p class="answer">${response}</p>`))
})
