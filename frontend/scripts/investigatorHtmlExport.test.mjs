import assert from 'node:assert/strict'
import test from 'node:test'
import { buildInvestigatorHtml, escapeHtml, investigatorExportFilename } from '../src/investigatorHtmlExport.ts'

const makeAnswer = (id, status, overrides = {}) => ({
  investigation_id: id.repeat(32).slice(0, 32), case_ref: 'CASE-0001', mode: 'SINGLE_CASE', case_refs: ['CASE-0001'],
  status, response_mode: status === 'ANSWERED' ? 'GENERATED_VERIFIED' : 'INSUFFICIENT', intent: 'ANALYSIS',
  response: 'Evidence-backed response', claims: [{ kind: 'FACT', text: 'R04 — Volumen atípico', topics: ['RULE_FREQUENCY'], evidence_refs: ['CASE-EV-0001'] }],
  conversation_id: 'f'.repeat(32), tools_used: ['get_case_evidence'],
  findings: [{ evidence_ref: 'CASE-EV-0001', source: 'case', summary: 'R04 — Volume anomaly', facts: { rule_id: 'R04', value: 4.7, case_ref: 'CASE-0001' } }],
  data_gaps: [], limitations: ['Network evidence unavailable for this lineage.'],
  budget: { logical_calls: 2, http_requests: 1, tool_calls: 1, iterations: 1, deadline_seconds: 180,
    latency_ms: 1250, input_tokens: 120, output_tokens: 80, reasoning_tokens: 30,
    cost_actual_usd: 0.003, cost_reported_sum_usd: 0.003, cost_complete: true },
  ...overrides,
})

const scope = { conversationId: 'f'.repeat(32), operationalRunId: 'a'.repeat(32), resolutionRunId: 'b'.repeat(32),
  authorizedCaseRefs: ['CASE-0001', 'CASE-0002'], scopeLabel: 'Selected cases', filters: { priority: 'High' },
  groups: { group_a: ['CASE-0001'], group_b: ['CASE-0002'] } }

test('renders a standalone historical record with multiple statuses and evidence details', () => {
  const answers = [
    makeAnswer('1', 'ANSWERED'),
    makeAnswer('2', 'PARTIAL', { budget: { logical_calls: 1, http_requests: 1, tool_calls: 0, iterations: 1,
      deadline_seconds: 180, latency_ms: 800, input_tokens: 70, output_tokens: 40, reasoning_tokens: 15,
      cost_actual_usd: null, cost_reported_sum_usd: 0.0005, cost_complete: false } }),
    makeAnswer('3', 'INSUFFICIENT'), makeAnswer('4', 'CLARIFICATION'),
  ]
  const messages = answers.flatMap((answer, index) => [
    { id: `q${index}`, role: 'analyst', question: `Question ${index + 1}`, timestamp: '2026-12-09T10:00:00Z' },
    { id: `a${index}`, role: 'investigator', answer, timestamp: '2026-12-09T10:00:03Z' },
  ])
  const audit = { records: answers.map(answer => ({ investigation_id: answer.investigation_id,
    effective_model: 'provider/model', provider: 'provider', configuration_version: 'c'.repeat(32),
    cost_complete: answer.budget.cost_complete, cost_usd: answer.budget.cost_actual_usd })),
    tools: [{ investigation_id: answers[0].investigation_id, requested_tool: 'get_case_evidence',
      executed_tool: 'get_case_evidence', status: 'OK', latency_ms: 12, evidence_refs: ['CASE-EV-0001'] }],
    http_requests: [], findings: [], context_events: [], analytical_context: { status: 'AVAILABLE', version: 4,
      state: { turn_count: 4, groups: [] } }, transcript_persisted: false, export_audited: true }
  const html = buildInvestigatorHtml(messages, scope, audit, '2026-12-09T12:00:00Z')
  assert.match(html, /Historical Investigation Record/)
  for (const status of ['ANSWERED', 'PARTIAL', 'INSUFFICIENT', 'CLARIFICATION']) assert.match(html, new RegExp(status))
  assert.match(html, /get_case_evidence/)
  assert.match(html, /CASE-EV-0001/)
  assert.match(html, /Analytical Context/)
  assert.match(html, /Network evidence unavailable/)
  assert.match(html, /USD 0\.009000 · confirmed rows only/)
  assert.match(html, /Unknown \/ unquantified · 1 turn\(s\)/)
  assert.match(html, /Reasoning tokens are separate/)
  assert.match(html, /<details>/)
  assert.match(html, /script-src 'none'/)
  assert.doesNotMatch(html, /<script(?:\s|>)/i)
  assert.doesNotMatch(html, /https?:\/\//i)
})

test('escapes active HTML and redacts credential-like text', () => {
  const answer = makeAnswer('5', 'ANSWERED', { response: '<img src=x onerror=alert(1)> Bearer ' + 'x'.repeat(24) })
  const html = buildInvestigatorHtml([{ id: 'q', role: 'analyst', question: 'OPENROUTER_API_KEY=TEST', timestamp: '2026-12-09' },
    { id: 'a', role: 'investigator', answer }], scope, { records: [], tools: [], http_requests: [], findings: [], context_events: [], transcript_persisted: false })
  assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/)
  assert.match(html, /OPENROUTER_API_KEY=\[REDACTED\]/)
  assert.match(html, /Bearer \[TOKEN REDACTED\]/)
  assert.doesNotMatch(html, /<img src=x/)
  assert.doesNotMatch(html, /sk-or-v1-abcdefghijklmnop123456/)
  assert.equal(escapeHtml('<b>&"'), '&lt;b&gt;&amp;&quot;')
})

test('deduplicates investigation ids in aggregates and uses descriptive filenames', () => {
  const answer = makeAnswer('6', 'ANSWERED')
  const messages = [{ id: 'q1', role: 'analyst', question: 'Q1' }, { id: 'a1', role: 'investigator', answer },
    { id: 'q2', role: 'analyst', question: 'Q2' }, { id: 'a2', role: 'investigator', answer }]
  const html = buildInvestigatorHtml(messages, scope, { records: [], tools: [], http_requests: [], findings: [], context_events: [] })
  assert.match(html, /Conversation turns<\/span><b>2<\/b>/)
  assert.match(html, /Investigations<\/span><b>1<\/b>/)
  assert.match(html, /Input tokens<\/span><b>120<\/b>/)
  assert.equal(investigatorExportFilename(scope, new Date('2026-12-09T00:00:00Z')),
    'fraudguard-investigation-2026-12-09-conversation-ffffffff-run-aaaaaaaa-resolution-bbbbbbbb.html')
})
