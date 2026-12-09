import test from 'node:test'
import assert from 'node:assert/strict'
import { explainLimitation, limitationSource, officialRuleLabel } from '../src/explanations.ts'

test('official rule label keeps the catalog code and exact descriptive name', () => {
  assert.equal(officialRuleLabel('R05', 'Monto atípico vs. historial'),
    'R05 — Monto atípico vs. historial')
})

test('known evidence limitations preserve their reason code and explain their effect', () => {
  const text = explainLimitation('incompatible_lineage')
  assert.match(text, /^incompatible_lineage — /)
  assert.match(text, /does not match this execution/)
})

test('unknown limitation codes are preserved without an invented explanation', () => {
  assert.equal(explainLimitation('tool_error_new_code'),
    'tool_error_new_code — no verified explanation is available in the current catalog.')
  assert.equal(officialRuleLabel('R99'), 'R99 — official name unavailable in this session.')
})

test('resolution source and interpretation codes explain their evidence effect', () => {
  const association = explainLimitation('association_not_causation')
  assert.match(association, /^association_not_causation — /)
  assert.match(association, /not a blocker/)
  assert.match(association, /does not establish/)
  const dna = explainLimitation('no_compatible_snapshot', { source: limitationSource('no_compatible_snapshot', ['fraud_dna']) })
  assert.match(dna, /Source: Fraud DNA/)
  assert.match(dna, /does not establish that no data exists/)
  assert.match(explainLimitation('no_compatible_fresh_snapshot'), /Network Intelligence/)
  assert.match(explainLimitation('context_not_case_evidence'), /not evidence specific to this case/)
  assert.match(explainLimitation('context_not_case_evidence'), /case-level claim cannot be supported/)
})
