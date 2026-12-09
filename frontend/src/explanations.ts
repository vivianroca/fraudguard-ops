type LimitationExplanation = { text: string; source?: string; kind?: 'warning' | 'availability' | 'evidence' | 'validation' | 'budget' }
type LimitationContext = { source?: string }

const limitationMeanings: Record<string, LimitationExplanation> = {
  rule_hit_does_not_confirm_fraud: { text: 'A triggered rule is a risk signal; it does not confirm fraud.', source: 'Operational rules', kind: 'warning' },
  absence_of_rule_hit_is_not_legitimacy_evidence: { text: 'No triggered rule is not evidence that the case is legitimate.', source: 'Operational rules', kind: 'warning' },
  finding_detail_unavailable: { text: 'The rule activation is recorded, but its detailed finding was not available; the rule code alone cannot support a claim about its observed transaction values.', source: 'Operational rules', kind: 'evidence' },
  stored_scores_not_calibrated_fraud_probabilities: { text: 'The stored score is not a calibrated probability of fraud.', source: 'Risk model', kind: 'warning' },
  behavioral_anomaly_is_not_fraud_probability: { text: 'Behavioral deviation is descriptive and is not a fraud probability.', source: 'Fraud DNA', kind: 'warning' },
  shared_relationship_does_not_verify_identity_or_fraud: { text: 'A shared network relationship is an investigative signal; it does not verify identity or fraud.', source: 'Network Intelligence', kind: 'warning' },
  network_association_is_not_independent_identity_verification: { text: 'Network links are not independent identity verification and cannot establish that two entities are the same person.', source: 'Network Intelligence', kind: 'warning' },
  association_not_causation: { text: 'Interpretive warning, not a blocker: an observed association or co-occurrence does not establish that one event caused another. Causal claims are unsupported by this signal alone.', source: 'Observed rule or network association', kind: 'warning' },
  incompatible_lineage: { text: 'The available snapshot does not match this execution’s dataset lineage, so it cannot support this run’s case-level assessment.', source: 'Snapshot lineage', kind: 'availability' },
  no_compatible_snapshot: { text: 'No snapshot compatible with the case identity, dataset lineage, and evaluation time was selected. This does not establish that no data exists; this source cannot support the current case assessment.', kind: 'availability' },
  no_compatible_fresh_snapshot: { text: 'No compatible, sufficiently fresh snapshot was selected for the evaluation time. Older or differently scoped data may exist, but cannot support this assessment under the current temporal rules.', source: 'Network Intelligence', kind: 'availability' },
  snapshot_stale_for_mitigation: { text: 'The snapshot is older than the permitted evidence window for this use and cannot support current mitigation.', kind: 'availability' },
  snapshot_age_exceeds_resolution_maximum: { text: 'A matching snapshot was found, but it exceeds Resolution’s maximum age and was not used as current evidence.', kind: 'availability' },
  profile_snapshot_stale_for_resolution_mitigation: { text: 'The behavioral profile is stale for this Resolution assessment and cannot establish current behavioral stability.', source: 'Fraud DNA', kind: 'availability' },
  entity_or_as_of_missing: { text: 'Entity identity or evaluation date is missing, so temporal compatibility cannot be verified and this source cannot be safely attached to the case.', kind: 'availability' },
  context_not_case_evidence: { text: 'Fraud Memory provides general context, not evidence specific to this case. A case-level claim cannot be supported by this source alone.', source: 'Fraud Memory', kind: 'warning' },
  no_authorized_documents_before_as_of_date: { text: 'No authorized Fraud Memory documents were available before the evaluation date. This describes retrieval scope; it is not evidence that the case had no relevant activity.', source: 'Fraud Memory', kind: 'availability' },
  no_compatible_historical_profile: { text: 'No historical profile matching this case’s source lineage and evaluation time was selected. This does not prove that no profile exists outside the compatible scope.', source: 'Fraud DNA', kind: 'availability' },
  no_compatible_temporal_snapshot: { text: 'No network snapshot matching this case’s lineage and evaluation time was selected. This is a compatibility limitation, not a finding that no network data exists.', source: 'Network Intelligence', kind: 'availability' },
  feature_disabled: { text: 'This source is disabled in the effective demo configuration, so its evidence was not queried.', kind: 'availability' },
  relevant_snapshot_selection_limit_exceeded: { text: 'The relevant snapshot search reached its configured limit; additional snapshots were not checked, so coverage may be incomplete.', kind: 'availability' },
  dna_relevant_snapshot_limit_exceeded: { text: 'The Fraud DNA snapshot search reached its configured limit; additional profiles were not checked, so coverage may be incomplete.', source: 'Fraud DNA', kind: 'availability' },
  insufficient_verified_evidence: { text: 'The available evidence did not pass the system’s verification requirements for the conclusion; the claim remains unsupported.', kind: 'validation' },
  positive_case_specific_evidence_unavailable: { text: 'No verified, case-specific positive evidence was available to support the requested conclusion.', kind: 'evidence' },
  sufficient_compatible_history_unavailable: { text: 'Sufficient history compatible with this case and evaluation time was unavailable; a longitudinal conclusion cannot be supported.', source: 'Fraud DNA', kind: 'availability' },
  independent_mitigation_unavailable: { text: 'No independently verified mitigating evidence met the active policy conditions; mitigation cannot support closure.', kind: 'evidence' },
  irrelevant_or_unsupported_claims_omitted: { text: 'Generated claims were omitted because scope or evidence references failed validation. The omitted claim text was not retained, so its exact assertion is unavailable.', kind: 'validation' },
  finding_contract_invalid: { text: 'A finding did not meet the response contract and was excluded from the verified answer.', kind: 'validation' },
  planning_budget_exhausted: { text: 'The investigation stopped when its configured resource budget was reached; remaining questions may be unresolved.', kind: 'budget' },
  conversation_turn_limit_exceeded: { text: 'The conversation reached its configured turn limit; further investigation was not performed.', kind: 'budget' },
  retriever_unavailable: { text: 'The retrieval service reported an error or was unavailable; this is not an empty evidence result.', kind: 'availability' },
  fraud_dna_unavailable: { text: 'Fraud DNA was not available in the returned scope; the specific availability reason is not recorded here.', source: 'Fraud DNA', kind: 'availability' },
  fraud_network_unavailable: { text: 'Network Intelligence was not available in the returned scope; the specific availability reason is not recorded here.', source: 'Network Intelligence', kind: 'availability' },
  fraud_memory_unavailable: { text: 'Fraud Memory was not available in the returned scope; the specific availability reason is not recorded here.', source: 'Fraud Memory', kind: 'availability' },
  source_unavailable: { text: 'The source is not available in this record; no more specific cause was persisted, so absence of a source result cannot be interpreted as absence of evidence.', kind: 'availability' },
}

export function limitationSource(code: string, unavailableSources: string[] = []): string | undefined {
  const known = limitationMeanings[code]?.source
  if (known) return known
  if (code === 'no_compatible_snapshot') {
    const sources = unavailableSources.filter(source => source === 'fraud_dna' || source === 'fraud_network')
    return sources.length ? sources.map(source => source === 'fraud_dna' ? 'Fraud DNA' : 'Network Intelligence').join(' / ') : undefined
  }
  return undefined
}

export function explainLimitation(code: string, context: LimitationContext = {}): string {
  const meaning = limitationMeanings[code]
  if (!meaning) return `${code} — no verified explanation is available in the current catalog.`
  const source = context.source ?? meaning.source
  return `${code} — ${source ? `Source: ${source}. ` : ''}${meaning.text}`
}

export function officialRuleLabel(code: string, name?: string | null): string {
  return name ? `${code} — ${name}` : `${code} — official name unavailable in this session.`
}
