import { useEffect, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { useMutation, useQueries, useQuery, useQueryClient } from '@tanstack/react-query'
import { Activity, AlertTriangle, ArrowDown, ArrowUp, BarChart3, Check, ChevronDown, ChevronRight, CircleHelp, Columns2, Filter, LockKeyhole, Maximize2, Minimize2, PanelRightClose, PanelRightOpen, Play, RefreshCw, Search, Settings2, ShieldCheck, Sparkles, X, ArrowLeftRight, Trash2 } from 'lucide-react'
import { Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { ApiRequestError, api, type Detail, type ResolutionCapabilities, type ResolutionHumanReviewRecord, type ResolutionHumanReviewStatus, type ResolutionHumanReviewSummary, type ResolutionRecommendation, type ResolutionRecommendationPage, type ResolutionReviewPreview, type ResolutionRun, type ResolutionRunOption, type ResolutionRuns, type ResolutionSummary, type Run } from './api'
import { InvestigatorWorkspace, type ResolutionInvestigationContext } from './InvestigatorWorkspace'
import { explainLimitation, limitationSource, officialRuleLabel } from './explanations'
import './resolution-workspace.css'
import './resolution-fix.css'

const colors: Record<string, string> = {
  PRIORITY_ESCALATION: '#fb7185', CONTINUE_INVESTIGATION: '#fbbf24',
  CLOSURE_CANDIDATE: '#2dd4bf', ABSTAIN: '#94a3b8',
}
const actionLabel: Record<string, string> = {
  PRIORITY_ESCALATION: 'Priority escalation', CONTINUE_INVESTIGATION: 'Continue investigation',
  CLOSURE_CANDIDATE: 'Closure candidate', ABSTAIN: 'Abstain',
}
const profileNames = ['STRICT', 'BALANCED', 'FLEXIBLE', 'CUSTOM'] as const
const resolutionActions = ['CLOSURE_CANDIDATE', 'CONTINUE_INVESTIGATION', 'PRIORITY_ESCALATION', 'ABSTAIN'] as const
const humanReviewPreviewBatchSize = 8
const reviewStatusLabels: Record<ResolutionHumanReviewStatus, string> = {
  PENDING_REVIEW: 'Pending Review', ACCEPTED: 'Accepted', MODIFIED: 'Modified', REJECTED: 'Rejected',
}
type PanelId = 'recommendations' | 'scores' | 'rules' | 'coverage' | 'blockers' | 'groups' | 'policies' | 'generative'
const originLabels: Record<string, string> = {
  DETERMINISTIC_ONLY: 'Deterministic Only', GENERATIVE_ENRICHED: 'AI Enriched',
  GENERATIVE_ACTION_CHANGED: 'AI Revised', GENERATIVE_REJECTED: 'AI Rejected', GENERATIVE_UNAVAILABLE: 'AI Unavailable',
}
const scoreBounds: Record<string, { min?: number; max?: number }> = {
  all: {}, low: { min: 0, max: 0.3 - Number.EPSILON * 0.3 },
  medium: { min: 0.3, max: 0.7 - Number.EPSILON * 0.7 }, high: { min: 0.7, max: 1 },
}
export function scoreLevelMatches(value: number | null | undefined, level: keyof typeof scoreBounds): boolean {
  if (level === 'all') return true
  if (value == null || !Number.isFinite(value)) return false
  const bounds = scoreBounds[level]
  return (bounds.min == null || value >= bounds.min) && (bounds.max == null || value <= bounds.max)
}
const panelNames: Record<PanelId, string> = {
  recommendations: 'Recommendation distribution', scores: 'Score analysis', rules: 'Rule analysis',
  coverage: 'Evidence coverage', blockers: 'Closure blockers', groups: 'Group comparison',
  policies: 'Policy simulation', generative: 'Generative impact',
}
const defaultPanels: Record<PanelId, boolean> = {
  recommendations: true, scores: true, rules: true, coverage: true,
  blockers: true, groups: true, policies: true, generative: true,
}
const localDate = (value?: string | null) => value ? new Date(value).toLocaleString() : '—'
const formatPct = (value: number, total: number) => total ? `${(100 * value / total).toFixed(1)}%` : '—'
function partialRunReasons(run: ResolutionRun): string[] {
  if (run.status !== 'PARTIAL') return []
  const metrics = run.performance_metrics
  const pending = Number(metrics.planner_cases_not_fully_investigated ?? 0)
  if (!pending) return ['The run completed with a partial outcome; no selected-case shortfall was recorded.']
  const reasons: string[] = []
  const limit = (usedKey: string, limitKey: string, label: string) => {
    const used = Number(metrics[usedKey]); const maximum = Number(metrics[limitKey])
    if (Number.isFinite(used) && Number.isFinite(maximum) && maximum > 0 && used >= maximum)
      reasons.push(`${label} reached (${used}/${maximum}).`)
  }
  limit('iterations', 'limit_max_iterations', 'Planner iteration limit')
  limit('logical_calls', 'limit_max_logical_calls', 'Logical call limit')
  limit('http_requests', 'limit_max_http_requests', 'HTTP request limit')
  limit('tool_calls', 'limit_max_tool_calls', 'MCP tool-call limit')
  const elapsed = Number(metrics.elapsed_ms); const deadline = Number(metrics.limit_deadline_seconds)
  if (Number.isFinite(elapsed) && Number.isFinite(deadline) && deadline > 0 && elapsed >= deadline * 1000)
    reasons.push(`Run deadline reached (${(elapsed / 1000).toFixed(0)}/${deadline} seconds).`)
  const maximumCost = Number(metrics.limit_max_cost_usd); const reserved = Number(metrics.reserved_cost_usd)
  if (Number.isFinite(maximumCost) && maximumCost > 0 && Number.isFinite(reserved) && reserved >= maximumCost)
    reasons.push(`Run cost reservation reached the configured cap ($${reserved.toFixed(5)}/$${maximumCost.toFixed(5)}).`)
  const batchErrors = Number(metrics.planner_batch_errors ?? 0)
  if (batchErrors > 0) reasons.push(`${batchErrors} Planner or synthesis batch error(s) were recorded.`)
  if (!reasons.length) reasons.push(`${pending} selected case(s) were not fully investigated; no more specific stop cause was persisted.`)
  return reasons
}
const recommendationMetrics = (row: import('./api').ResolutionCandidateSummary | ResolutionRecommendation) => {
  if ('favorable_evidence' in row) {
    const all = [...row.favorable_evidence, ...row.contradictory_evidence]
    const metrics = Object.assign({}, ...all.map(item => item.metrics || {})) as Record<string, any>
    return { category: row.operational_category, priority: metrics.priority ?? '—', model: metrics.model_score,
      rule: metrics.rule_score, rules: [...new Set(all.flatMap(item => {
        const ids = item.metrics?.rule_ids
        return Array.isArray(ids) ? ids.map(String) : typeof item.metrics?.rule_id === 'string' ? [item.metrics.rule_id] : []
      }))], sources: [...new Set([...row.available_sources, ...all.map(item => item.source)])] }
  }
  return { category: row.operational_category, priority: row.priority ?? '—',
    model: row.model_score, rule: row.rule_score, rules: row.rule_ids, sources: [] }
}

function makeQuery(filters: Record<string, string | string[] | number | undefined>, offset: number, caseRefs: string[] = []) {
  const params = new URLSearchParams({ limit: '10', offset: String(offset), order_by: 'case_ref' })
  Object.entries(filters).forEach(([key, value]) => {
    if (Array.isArray(value)) value.forEach(item => params.append(key, item))
    else if (value !== undefined && value !== '') params.set(key, String(value))
  })
  caseRefs.forEach(ref => params.append('case_refs', ref))
  return params.toString()
}

async function fetchCandidateAliases(resolutionRunId: string, filters: Record<string, string | string[] | number | undefined>, maximum: number) {
  const refs: string[] = []
  let total: number | undefined
  for (let offset = 0; offset < maximum; offset += 10) {
    const params = new URLSearchParams(makeQuery(filters, offset))
    params.set('limit', '10')
    const page = await api<ResolutionRecommendationPage>(`/resolution/runs/${resolutionRunId}/analytics/candidates?${params}`)
    total ??= page.total
    if (total > maximum) throw new Error(`Filtered case set exceeds the ${maximum}-case limit`)
    if (page.total !== total) throw new Error('Candidate population changed while paging')
    refs.push(...page.items.map(item => item.case_ref))
    if (refs.length >= total) return refs
    if (!page.items.length) break
  }
  if (total !== undefined && refs.length !== total) throw new Error('Candidate population could not be loaded completely')
  return refs
}

export function ResolutionWorkspace({ onRun, onOpenOperationalCase, onRequestSignIn }: { onRun: (id: string) => void; onOpenOperationalCase?: (runId: string, caseRef: string) => void; onRequestSignIn?: () => void }) {
  const qc = useQueryClient()
  const capabilities = useQuery({ queryKey: ['resolution-capabilities'], queryFn: () => api<ResolutionCapabilities>('/resolution/capabilities') })
  const ruleCatalog = useQuery({ queryKey: ['resolution-rule-catalog'], queryFn: () => api<{rules:{rule_id:string;name:string;critical:boolean}[]}>('/resolution/rule-catalog') })
  const operationalRuns = useQuery({ queryKey: ['resolution-operational-runs'], queryFn: () => api<Run[]>('/alertas?limite=100') })
  const [operationalRunIds, setOperationalRunIds] = useState<string[]>([])
  const [resolutionRunId, setResolutionRunId] = useState('')
  const [unavailableRunMessage, setUnavailableRunMessage] = useState('')
  const [resolutionRunOffset, setResolutionRunOffset] = useState(0)
  const [resolutionRunCache, setResolutionRunCache] = useState<Record<string, ResolutionRunOption>>({})
  const [policy, setPolicy] = useState<(typeof profileNames)[number]>('BALANCED')
  const [executionMode, setExecutionMode] = useState<'deterministic' | 'generative'>('deterministic')
  useEffect(() => {
    if (capabilities.data?.generative_start_available) setExecutionMode('generative')
    else if (capabilities.data) setExecutionMode('deterministic')
  }, [capabilities.data?.generative_start_available])
  const [filters, setFilters] = useState({ action: '', category: '', priority: '', score_type: 'model_score',
    score_level: 'all', rule_id: '', origin: [] as string[], generative_status: '', validation_status: '', evidence_source: '', evidence_state: '', search: '' })
  const [offset, setOffset] = useState(0)
  const [edaPopulation, setEdaPopulation] = useState<'FULL_POPULATION' | 'FILTERED_POPULATION'>('FULL_POPULATION')
  const [filtersOpen, setFiltersOpen] = useState(true)
  const [selectedCases, setSelectedCases] = useState<string[]>([])
  const [selectionLoading, setSelectionLoading] = useState(false)
  const [selectionError, setSelectionError] = useState('')
  const [groupA, setGroupA] = useState<string[]>([])
  const [groupB, setGroupB] = useState<string[]>([])
  const [groupAName, setGroupAName] = useState('Group A')
  const [groupBName, setGroupBName] = useState('Group B')
  const [groupACriteria, setGroupACriteria] = useState('Manually assigned aliases')
  const [groupBCriteria, setGroupBCriteria] = useState('Manually assigned aliases')
  const [groupError, setGroupError] = useState('')
  const [compareRequested, setCompareRequested] = useState(false)
  const [detailCase, setDetailCase] = useState('')
  const [reviewDialogOpen, setReviewDialogOpen] = useState(false)
  const [reviewDecision, setReviewDecision] = useState<'ACCEPT'|'MODIFY'|'REJECT'>('ACCEPT')
  const [reviewModifiedActions, setReviewModifiedActions] = useState<Record<string, (typeof resolutionActions)[number]>>({})
  const [reviewReason, setReviewReason] = useState('')
  const [reviewCaseRefs, setReviewCaseRefs] = useState<string[]>([])
  const [reviewRequestId, setReviewRequestId] = useState('')
  const [reviewOffset, setReviewOffset] = useState(0)
  const [reviewStatusFilter, setReviewStatusFilter] = useState<'ALL'|ResolutionHumanReviewStatus>('ALL')
  const [copilotOpen, setCopilotOpen] = useState(true)
  const [copilotExpanded, setCopilotExpanded] = useState(false)
  const customizeDetailsRef = useRef<HTMLDetailsElement>(null)
  const reviewDialogRef = useRef<HTMLElement>(null)
  const reviewSubmittingRef = useRef(false)
  const [copilotWidth, setCopilotWidth] = useState(370)
  const [copilotScope, setCopilotScope] = useState<'FULL_POPULATION' | 'FILTERED_POPULATION' | 'SELECTED_CASES' | 'COMPARE_GROUPS'>('FULL_POPULATION')
  const [visiblePanels, setVisiblePanels] = useState<Record<PanelId, boolean>>(() => {
    try { const stored = localStorage.getItem('fraudguard-resolution-panels-v1'); return stored ? { ...defaultPanels, ...JSON.parse(stored) } : defaultPanels }
    catch { return defaultPanels }
  })
  const [minimized, setMinimized] = useState<Partial<Record<PanelId, boolean>>>({})
  const [custom, setCustom] = useState<Record<string, boolean | number>>({
    require_sufficient_history: false, require_positive_evidence: true, require_independent_mitigation: false,
    require_score_consistency: false, require_no_active_rules: false, require_original_false_positive_category: false,
    require_behavioral_stability: false, require_escalation_for_high_priority_hitl: false,
    model_score_ceiling: 0.2, rule_score_ceiling: 0.2, score_disagreement_delta: 0.3,
    minimum_history_observations: 20, minimum_evidence_count: 1,
  })
  const scoreRange = scoreBounds[filters.score_level] ?? {}
  const candidateFilters = { action: filters.action, category: filters.category, priority: filters.priority,
    score_type: filters.score_type, score_min: scoreRange.min, score_max: scoreRange.max,
    rule_id: filters.rule_id, origins: filters.origin, generative_status: filters.generative_status || undefined,
    validation_status: filters.validation_status,
    evidence_source: filters.evidence_source, evidence_state: filters.evidence_state, search: filters.search }
  const reviewCandidateFilters = { ...candidateFilters,
    human_review_status: reviewStatusFilter === 'ALL' ? undefined : reviewStatusFilter }

  const completedRuns = (operationalRuns.data ?? []).filter(item => item.estado === 'completado')
  const cachedSelectedRun = resolutionRunCache[resolutionRunId]
  const resolutionRunLimit = operationalRunIds.length > 1 ? 100 : 20
  const resolutionRunQueries = useQueries({ queries: operationalRunIds.map(operationalRunId => ({
    queryKey: ['resolution-runs', operationalRunId, resolutionRunOffset, resolutionRunLimit],
    queryFn: () => api<ResolutionRuns>(`/resolution/runs?limit=${resolutionRunLimit}&offset=${operationalRunIds.length > 1 ? 0 : resolutionRunOffset}&operational_run_id=${encodeURIComponent(operationalRunId)}`),
    enabled: capabilities.data?.enabled === true,
    refetchInterval: (query: any) => {
      if (!resolutionRunId) return false
      const persistedSelected = query.state.data?.items?.find(
        (item: ResolutionRunOption) => item.resolution_run_id === resolutionRunId,
      )
      const pendingCachedSelected = !persistedSelected && cachedSelectedRun?.operational_run_id === operationalRunId &&
        ['CREATED', 'RUNNING'].includes(cachedSelectedRun.status)
      return !query.state.data || pendingCachedSelected ||
        query.state.data.items.some((item: ResolutionRunOption) => item.status === 'RUNNING' || item.status === 'CREATED')
        ? 2500 : false
    },
  })) })
  const resolutionRuns = {
    data: resolutionRunQueries.some(query => query.data) ? {
      items: resolutionRunQueries.flatMap(query => query.data?.items ?? []),
      total: resolutionRunQueries.reduce((total, query) => total + (query.data?.total ?? 0), 0),
    } : undefined,
    isFetching: resolutionRunQueries.some(query => query.isFetching),
    error: resolutionRunQueries.find(query => query.error)?.error ?? null,
  }
  const resolutionRunsUpdateKey = resolutionRunQueries.map(query => query.dataUpdatedAt).join(':')
  // Prefer persisted status over the optimistic CREATED entry inserted after start.
  const selectedRun = resolutionRuns.data?.items.find(item => item.resolution_run_id === resolutionRunId)
    ?? resolutionRunCache[resolutionRunId]
  const runInProgress = selectedRun?.status === 'RUNNING' || selectedRun?.status === 'CREATED'
  const operationalRun = selectedRun?.operational_run_id ?? (operationalRunIds.length === 1 ? operationalRunIds[0] : '')
  const knownResolutionRuns = [...new Map([
    ...Object.values(resolutionRunCache).filter(item => operationalRunIds.includes(item.operational_run_id)),
    ...(resolutionRuns.data?.items ?? []),
  ].map(item => [item.resolution_run_id, item])).values()]
    .sort((left, right) => String(right.started_at).localeCompare(String(left.started_at)))
  const resolutionRunTotal = resolutionRuns.data?.total ?? knownResolutionRuns.length
  const detail = useQuery({ queryKey: ['resolution-run-detail', resolutionRunId],
    queryFn: () => api<ResolutionRun>(`/resolution/runs/${resolutionRunId}`), enabled: Boolean(resolutionRunId),
    refetchInterval: () => runInProgress ? 2500 : false })
  const partialReasons = detail.data ? partialRunReasons(detail.data) : []
  useEffect(() => {
    if (!resolutionRunId || !['CREATED', 'RUNNING'].includes(cachedSelectedRun?.status ?? '')
      || !(detail.error instanceof ApiRequestError) || detail.error.status !== 404) return
    const missingId = resolutionRunId
    setResolutionRunCache(current => { const next = { ...current }; delete next[missingId]; return next })
    setResolutionRunId(current => current === missingId ? '' : current)
    setUnavailableRunMessage('This run is no longer available. Select a saved Resolution Run or refresh the saved runs list.')
    void qc.invalidateQueries({ queryKey: ['resolution-runs'] })
  }, [detail.error, resolutionRunId, cachedSelectedRun?.status, qc])
  const summary = useQuery<ResolutionSummary>({ queryKey: ['resolution-analytics', resolutionRunId, 'summary'],
    queryFn: () => api<ResolutionSummary>(`/resolution/runs/${resolutionRunId}/analytics/summary`), enabled: Boolean(resolutionRunId),
    staleTime: 0, refetchOnMount: 'always',
    refetchInterval: query => runInProgress ? 2500 : false })
  const analyticsScope = edaPopulation
  const distributionParams = new URLSearchParams({ scope: analyticsScope })
  if (analyticsScope === 'FILTERED_POPULATION') Object.entries(candidateFilters).forEach(([key, value]) => {
    if (Array.isArray(value)) value.forEach(item => distributionParams.append(key, item))
    else if (value !== undefined && value !== '') distributionParams.set(key, String(value))
  })
  const distribution = useQuery({ queryKey: ['resolution-analytics', resolutionRunId, 'distribution', analyticsScope, candidateFilters],
    queryFn: () => api<any>(`/resolution/runs/${resolutionRunId}/analytics/distribution?${distributionParams}`), enabled: Boolean(resolutionRunId),
    refetchInterval: runInProgress ? 2500 : false })
  const blockers = useQuery({ queryKey: ['resolution-analytics', resolutionRunId, 'blockers', analyticsScope, candidateFilters],
    queryFn: () => api<any>(`/resolution/runs/${resolutionRunId}/analytics/blockers?${distributionParams}`), enabled: Boolean(resolutionRunId),
    refetchInterval: runInProgress ? 2500 : false })
  const filteredPopulationParams = new URLSearchParams({ scope: 'FILTERED_POPULATION' })
  Object.entries(reviewCandidateFilters).forEach(([key, value]) => {
    if (Array.isArray(value)) value.forEach(item => filteredPopulationParams.append(key, item))
    else if (value !== undefined && value !== '') filteredPopulationParams.set(key, String(value))
  })
  const filteredPopulationStats = useQuery({
    queryKey: ['resolution-analytics', resolutionRunId, 'filtered-population-summary', reviewCandidateFilters],
    queryFn: () => api<any>(`/resolution/runs/${resolutionRunId}/analytics/distribution?${filteredPopulationParams}`),
    enabled: Boolean(resolutionRunId), staleTime: 0, refetchOnMount: 'always',
    refetchInterval: runInProgress ? 2500 : false,
  })
  const customOverrides = useMemo(() => JSON.stringify(Object.fromEntries(Object.entries(custom).filter(([key]) => key !== 'require_positive_evidence'))), [custom])
  const policyComparison = useQuery({ queryKey: ['resolution-analytics', resolutionRunId, 'policies', policy, customOverrides],
    queryFn: () => api<any>(`/resolution/runs/${resolutionRunId}/analytics/policy-comparison?custom_overrides=${encodeURIComponent(customOverrides)}`), enabled: Boolean(resolutionRunId),
    refetchInterval: runInProgress ? 2500 : false })
  const generativeImpact = useQuery({ queryKey: ['resolution-analytics', resolutionRunId, 'generative-impact'],
    queryFn: () => api<any>(`/resolution/runs/${resolutionRunId}/analytics/generative-impact`), enabled: Boolean(resolutionRunId),
    refetchInterval: runInProgress ? 2500 : false })
  const performance = useQuery({ queryKey: ['resolution-analytics', resolutionRunId, 'performance'],
    queryFn: () => api<any>(`/resolution/runs/${resolutionRunId}/analytics/performance`), enabled: Boolean(resolutionRunId),
    refetchInterval: runInProgress ? 2500 : false })
  const previousSelectedRunStatus = useRef<{ runId: string; status?: ResolutionRunOption['status'] }>({ runId: '' })
  useEffect(() => {
    const previous = previousSelectedRunStatus.current
    const currentStatus = selectedRun?.status
    if (previous.runId === resolutionRunId && ['CREATED', 'RUNNING'].includes(previous.status ?? '') &&
      ['COMPLETED', 'PARTIAL', 'FAILED'].includes(currentStatus ?? '')) {
      void qc.invalidateQueries({ queryKey: ['resolution-run-detail', resolutionRunId] })
      void qc.invalidateQueries({ queryKey: ['resolution-analytics', resolutionRunId] })
      void qc.invalidateQueries({ queryKey: ['resolution-candidates', resolutionRunId] })
    }
    previousSelectedRunStatus.current = { runId: resolutionRunId, status: currentStatus }
  }, [resolutionRunId, selectedRun?.status, qc])
  const operationalDetail = useQuery({ queryKey: ['resolution-op-detail', operationalRun],
    queryFn: () => api<Detail>(`/alertas/${operationalRun}`), enabled: Boolean(operationalRun) })
  const categoryOptions = [...new Set((operationalDetail.data?.casos ?? []).map(row => row.categoria))]
  const ruleOptions = [...new Set((operationalDetail.data?.casos ?? []).flatMap(row => row.reglas_activadas ?? []))].sort()
  const ruleName = (id: string) => ruleCatalog.data?.rules.find(rule => rule.rule_id === id)?.name ?? id
  const shortRuleName = (id: string) => ruleName(id).split(/\s+vs\.\s*/i)[0].replace(/\s*\([^)]*\)/g, '').slice(0, 34)
  const displayRule = (id: string) => officialRuleLabel(id, ruleCatalog.data?.rules.find(rule => rule.rule_id === id)?.name)
  const candidateQuery = useQuery({ queryKey: ['resolution-candidates', resolutionRunId, reviewCandidateFilters, offset],
    queryFn: () => api<ResolutionRecommendationPage>(`/resolution/runs/${resolutionRunId}/analytics/candidates?${makeQuery(reviewCandidateFilters, offset)}`), enabled: Boolean(resolutionRunId),
    staleTime: 0, refetchOnMount: 'always',
    refetchInterval: runInProgress ? 2500 : false })
  const filteredAliases = useQuery({ queryKey: ['resolution-filtered-aliases', resolutionRunId, reviewCandidateFilters],
    queryFn: () => fetchCandidateAliases(resolutionRunId, reviewCandidateFilters, 20),
    enabled: Boolean(resolutionRunId && copilotScope === 'FILTERED_POPULATION' && candidateQuery.data && candidateQuery.data.total > 0 && candidateQuery.data.total <= 20) })
  const caseDetail = useQuery({ queryKey: ['resolution-case-detail', resolutionRunId, detailCase],
    queryFn: () => api<ResolutionRecommendation>(`/resolution/runs/${resolutionRunId}/analytics/recommendations/${detailCase}`), enabled: Boolean(resolutionRunId && detailCase) })
  const compareUrl = useMemo(() => {
    const params = new URLSearchParams()
    groupA.forEach(ref => params.append('group_a', ref)); groupB.forEach(ref => params.append('group_b', ref))
    return `/resolution/runs/${resolutionRunId}/analytics/compare?${params.toString()}`
  }, [resolutionRunId, groupA, groupB])
  const comparison = useQuery({ queryKey: ['resolution-group-comparison', resolutionRunId, groupA, groupB],
    queryFn: () => api<any>(compareUrl), enabled: Boolean(resolutionRunId && compareRequested && groupA.length && groupB.length) })
  const humanReviews = useQuery({ queryKey: ['resolution-human-reviews', resolutionRunId, reviewOffset],
    queryFn: () => api<{items:ResolutionHumanReviewRecord[];limit:number;offset:number;total:number}>(`/resolution/runs/${resolutionRunId}/reviews?limit=100&offset=${reviewOffset}`),
    enabled: Boolean(resolutionRunId) })
  const reviewSummary = useQuery({ queryKey: ['resolution-human-review-summary', resolutionRunId],
    queryFn: () => api<ResolutionHumanReviewSummary>(`/resolution/runs/${resolutionRunId}/reviews/summary`), enabled: Boolean(resolutionRunId) })
  const reviewPreview = useQuery({ queryKey: ['resolution-review-preview', resolutionRunId, reviewCaseRefs],
    queryFn: async () => {
      const getPreview = (refs: string[], compact: boolean) => {
      const params = new URLSearchParams()
        refs.forEach(ref => params.append('case_refs', ref))
        if (compact) params.set('compact', 'true')
        return api<ResolutionReviewPreview>(`/resolution/runs/${resolutionRunId}/reviews/preview?${params}`)
      }
      const validateBatch = (preview: ResolutionReviewPreview, refs: string[]) => {
        const returned = preview.items.map(item => item.case_ref)
        if (preview.total !== refs.length || returned.length !== refs.length ||
            new Set(returned).size !== refs.length || refs.some(ref => !returned.includes(ref))) {
          throw new Error('The preview did not match the exact selected cases. Refresh the selection and retry.')
        }
        return preview
      }
      if (reviewCaseRefs.length === 1) {
        try { return validateBatch(await getPreview(reviewCaseRefs, false), reviewCaseRefs) }
        catch (error) {
          if (!(error instanceof ApiRequestError) || error.status !== 413) throw error
          return validateBatch(await getPreview(reviewCaseRefs, true), reviewCaseRefs)
        }
      }
      const items: ResolutionReviewPreview['items'] = []
      const loadCompactBatch = async (refs: string[]): Promise<void> => {
        try {
          const batch = validateBatch(await getPreview(refs, true), refs)
          items.push(...batch.items)
        } catch (error) {
          if (!(error instanceof ApiRequestError) || error.status !== 413 || refs.length === 1) throw error
          const middle = Math.ceil(refs.length / 2)
          await loadCompactBatch(refs.slice(0, middle))
          await loadCompactBatch(refs.slice(middle))
        }
      }
      for (let index = 0; index < reviewCaseRefs.length; index += humanReviewPreviewBatchSize) {
        await loadCompactBatch(reviewCaseRefs.slice(index, index + humanReviewPreviewBatchSize))
      }
      validateBatch({resolution_run_id:resolutionRunId!,operational_run_id:operationalRun??'',total:items.length,compact:true,items},reviewCaseRefs)
      return {resolution_run_id:resolutionRunId!,operational_run_id:operationalRun??'',total:items.length,compact:true,items}
    }, enabled: Boolean(reviewDialogOpen && resolutionRunId && reviewCaseRefs.length && reviewCaseRefs.length <= 50) })
  const submitHumanReview = useMutation({ mutationFn: () => api<any>(`/resolution/runs/${resolutionRunId}/reviews`, {
      method: 'POST', body: JSON.stringify({ request_id: reviewRequestId, items: reviewCaseRefs.map(case_ref => ({
        case_ref, decision: reviewDecision,
        ...(reviewDecision === 'MODIFY' ? { modified_action: reviewModifiedActions[case_ref] } : {}),
        ...(reviewReason.trim() ? { reason: reviewReason.trim() } : {}),
      })) }),
    }), onSuccess: () => {
      reviewSubmittingRef.current = false
      setReviewDialogOpen(false); setReviewOffset(0); setReviewReason(''); setReviewRequestId('')
      void qc.invalidateQueries({ queryKey: ['resolution-human-reviews', resolutionRunId] })
      void qc.invalidateQueries({ queryKey: ['resolution-human-review-summary', resolutionRunId] })
      void qc.invalidateQueries({ queryKey: ['resolution-candidates', resolutionRunId] })
    }, onError: () => {
      reviewSubmittingRef.current = false
      void qc.invalidateQueries({ queryKey: ['resolution-human-reviews', resolutionRunId] })
      void qc.invalidateQueries({ queryKey: ['resolution-human-review-summary', resolutionRunId] })
      void qc.invalidateQueries({ queryKey: ['resolution-candidates', resolutionRunId] })
    } })

  useEffect(() => {
    if (!reviewDialogOpen) return
    const previouslyFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null
    const frame = window.requestAnimationFrame(() => reviewDialogRef.current?.querySelector<HTMLElement>('[data-review-autofocus]')?.focus())
    return () => {
      window.cancelAnimationFrame(frame)
      previouslyFocused?.focus()
    }
  }, [reviewDialogOpen])

  useEffect(() => {
    if (!copilotExpanded) return
    const previousOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setCopilotExpanded(false)
    }
    window.addEventListener('keydown', closeOnEscape)
    return () => {
      document.body.style.overflow = previousOverflow
      window.removeEventListener('keydown', closeOnEscape)
    }
  }, [copilotExpanded])

  useEffect(() => { setResolutionRunCache(current => ({ ...current, ...Object.fromEntries((resolutionRuns.data?.items ?? []).map(item => [item.resolution_run_id, item])) })) }, [resolutionRunsUpdateKey])
  useEffect(() => { setOffset(0); setSelectedCases([]); setGroupA([]); setGroupB([]); setDetailCase(''); setResolutionRunId(''); setResolutionRunOffset(0); setReviewOffset(0) }, [operationalRunIds.join(',')])
  useEffect(() => { setCompareRequested(false) }, [groupA, groupB, resolutionRunId])
  useEffect(() => { try { localStorage.setItem('fraudguard-resolution-panels-v1', JSON.stringify(visiblePanels)) } catch { /* keep preferences in this tab */ } }, [visiblePanels])
  useEffect(() => { onRun(operationalRun) }, [operationalRun, onRun])
  const resetFilters = () => { setFilters({ action: '', category: '', priority: '', score_type: 'model_score', score_level: 'all', rule_id: '', origin: [], generative_status: '', validation_status: '', evidence_source: '', evidence_state: '', search: '' }); setReviewStatusFilter('ALL'); setOffset(0) }
  const activeFilterCount = Object.entries(filters).filter(([key, value]) => (Array.isArray(value) ? value.length > 0 : Boolean(value)) && !(key === 'score_type' && filters.score_level === 'all') && !(key === 'score_level' && value === 'all')).length + (reviewStatusFilter === 'ALL' ? 0 : 1)
  const setFilter = (key: keyof typeof filters, value: string | string[]) => { setFilters(current => ({ ...current, [key]: value })); setOffset(0) }
  const applyGenerativeFilter = (status: string) => {
    setFilter('generative_status', status)
    window.requestAnimationFrame(() => document.getElementById('recommendation-explorer')?.scrollIntoView({ behavior: 'smooth', block: 'start' }))
  }
  const changeOperationalRuns = (ids: string[]) => { setOperationalRunIds(ids); setResolutionRunId('') }
  const openWorkspaceCustomization = () => {
    if (customizeDetailsRef.current) customizeDetailsRef.current.open = true
    document.getElementById('resolution-customize')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }
  const beginHumanReview = (caseRefs: string[]) => {
    if (reviewSubmittingRef.current) return
    const exactCases = [...new Set(caseRefs)]
    setReviewCaseRefs(exactCases)
    setSelectedCases(exactCases)
    if (exactCases.length) setCopilotScope('SELECTED_CASES')
    setReviewDecision('ACCEPT')
    setReviewModifiedActions({})
    setReviewReason('')
    setReviewRequestId(crypto.randomUUID())
    submitHumanReview.reset()
    setReviewDialogOpen(true)
  }
  const changeReviewDecision = (decision: 'ACCEPT'|'MODIFY'|'REJECT') => {
    setReviewDecision(decision); setReviewRequestId(crypto.randomUUID()); submitHumanReview.reset()
  }
  const excludeHumanReviewCase = (caseRef: string) => {
    const remaining = reviewCaseRefs.filter(ref => ref !== caseRef)
    setReviewCaseRefs(remaining)
    setSelectedCases(remaining)
    setReviewModifiedActions(current => Object.fromEntries(Object.entries(current).filter(([ref]) => ref !== caseRef)))
    setReviewRequestId(crypto.randomUUID())
    submitHumanReview.reset()
    if (detailCase === caseRef) setDetailCase('')
  }
  const changeResolutionRun = (id: string) => {
    setUnavailableRunMessage('')
    if (id !== resolutionRunId) { setSelectedCases([]); setSelectionError(''); setGroupA([]); setGroupB([]); setGroupACriteria('Manually assigned aliases'); setGroupBCriteria('Manually assigned aliases'); setDetailCase(''); setGroupError(''); setCopilotScope('FULL_POPULATION') }
    setResolutionRunId(id)
  }
  const showPanel = (id: PanelId) => setVisiblePanels(value => ({ ...value, [id]: !value[id] }))
  const refresh = () => { void qc.invalidateQueries({ queryKey: ['resolution-runs'] }); void qc.invalidateQueries({ queryKey: ['resolution-run-detail', resolutionRunId] }); void qc.invalidateQueries({ queryKey: ['resolution-analytics', resolutionRunId] }); void qc.invalidateQueries({ queryKey: ['resolution-candidates', resolutionRunId] }) }

  const startRun = useMutation({ mutationFn: () => api<{resolution_run_id:string;status:string;operational_run_id:string}>('/resolution/runs/start', {
    method: 'POST', body: JSON.stringify({ operational_run_id: operationalRun, policy_profile: policy,
      execution_mode: executionMode, shadow_mode: true, policy_overrides: policy === 'CUSTOM' ? custom : {} }),
  }), onSuccess: result => {
    setUnavailableRunMessage('')
    setResolutionRunOffset(0)
    setResolutionRunCache(current => ({...current,[result.resolution_run_id]:{
      resolution_run_id:result.resolution_run_id,operational_run_id:result.operational_run_id,
      status:result.status as ResolutionRunOption['status'],started_at:new Date().toISOString(),finished_at:null,
      eligible_cases:0,processed_cases:0,recommendation_count:0,shadow_mode:true,
    }}))
    changeResolutionRun(result.resolution_run_id)
    void qc.invalidateQueries({ queryKey: ['resolution-runs'] })
  } })

  const fetchAllFilteredAliases = async () => {
    if (!resolutionRunId || !candidateQuery.data) return
    setSelectionLoading(true)
    setSelectionError('')
    try {
      const refs = await fetchCandidateAliases(resolutionRunId, reviewCandidateFilters, 200)
      setSelectedCases(refs)
      if (refs.length) setCopilotScope('SELECTED_CASES')
    } catch (error) {
      setSelectionError(error instanceof Error ? error.message : 'Filtered cases could not be selected. Retry the selection.')
    } finally {
      setSelectionLoading(false)
    }
  }
  const assignSelectedGroup = (target: 'A' | 'B') => {
    const other = target === 'A' ? groupB : groupA
    const overlap = selectedCases.filter(ref => other.includes(ref))
    if (overlap.length) { setGroupError(`${overlap.length} selected case(s) already belong to the other group. Remove them there first; no cases were moved.`); return }
    setGroupError('')
    if (target === 'A') { setGroupA(current => [...new Set([...current, ...selectedCases])]); setGroupACriteria('Manually assigned aliases') }
    else { setGroupB(current => [...new Set([...current, ...selectedCases])]); setGroupBCriteria('Manually assigned aliases') }
  }
  const removeGroupMember = (target: 'A' | 'B', ref: string) => {
    if (target === 'A') { setGroupA(rows => rows.filter(item => item !== ref)); setGroupACriteria('Manually edited membership') }
    else { setGroupB(rows => rows.filter(item => item !== ref)); setGroupBCriteria('Manually edited membership') }
  }
  const buildGroupFromFilters = async (target: 'A' | 'B') => {
    try {
    if (!resolutionRunId) return
    const refs = await fetchCandidateAliases(resolutionRunId, candidateFilters, 200)
    const other = target === 'A' ? groupB : groupA
    const overlap = refs.filter(ref => other.includes(ref))
    if (overlap.length) { setGroupError(`The filtered population overlaps the other group by ${overlap.length} case(s). Clear or edit the other group first.`); return }
    setGroupError('')
    if (target === 'A') { setGroupA(refs); setGroupACriteria(`${refs.length} cases matching current filters (snapshot)` ) }
    else { setGroupB(refs); setGroupBCriteria(`${refs.length} cases matching current filters (snapshot)` ) }
    } catch { setGroupError('The filtered population could not be loaded completely. Existing group membership was preserved; retry after checking API availability.') }
  }
  const buildComplement = async () => {
    try {
    if (!resolutionRunId || groupA.length > 200) { setGroupError('Groups are limited to 200 cases.'); return }
    const refs = await fetchCandidateAliases(resolutionRunId, {}, 200)
    const complement = refs.filter(ref => !groupA.includes(ref))
    if (complement.length > 200) { setGroupError(`The complement contains ${complement.length} cases and exceeds the 200-case comparison limit. Apply narrower filters or build Group B manually.`); return }
    setGroupB(complement); setGroupBCriteria(`Complement of ${groupAName} in this Resolution Run (${complement.length} cases)`); setGroupError('')
    } catch { setGroupError('The full population could not be loaded completely. Existing Group B membership was preserved; retry after checking API availability.') }
  }
  const policies = policyComparison.data?.profiles ?? {}
  const actionData = (Object.entries(summary.data?.actions ?? {}) as [string, number][]).map(([name, value]) => ({ name, label: actionLabel[name] ?? name, value, color: colors[name] ?? '#8b5cf6' }))
  const scoreHistogram = useMemo(() => {
    const byAction = distribution.data?.scores_by_action ?? {}
    const names = Object.keys(byAction)
    return Array.from({ length: 10 }, (_, index) => {
      const first = names.map(name => byAction[name]?.histogram?.[index]).find(Boolean)
      return { bin: first ? `${Number(first.lower).toFixed(2)}–${Number(first.upper).toFixed(2)}` : `Bin ${index + 1}`,
        ...Object.fromEntries(names.map(name => [name, byAction[name]?.histogram?.[index]?.count ?? 0])) }
    })
  }, [distribution.data])
  const ruleData = Object.entries(distribution.data?.rule_evidence_frequency ?? {}).map(([rule, value]) => ({ rule, display: displayRule(rule), count: value as number })).sort((a, b) => b.count - a.count)
  const sourceData = Object.entries(distribution.data?.evidence_case_coverage ?? {}).map(([source, count]) => ({ source: source.replaceAll('_', ' '), count }))
  const allCases = operationalDetail.data?.casos ?? []
  const hasFilters = activeFilterCount > 0
  const filteredPopulationSize = candidateQuery.isSuccess ? candidateQuery.data.total : 0
  const filteredCountLabel = candidateQuery.isSuccess ? String(candidateQuery.data.total)
    : candidateQuery.isFetching ? 'Loading…' : 'Unavailable'
  const filteredStatsCount = filteredPopulationStats.isSuccess ? filteredPopulationStats.data.population_cases : undefined
  const filteredCountsMatchExplorer = candidateQuery.isSuccess && filteredStatsCount === candidateQuery.data.total
  const compareRefs = [...new Set([...groupA, ...groupB])]
  const canUseFilteredScope = filteredPopulationSize > 0 && filteredPopulationSize <= 20
  const copilotCaseRefs = copilotScope === 'SELECTED_CASES' ? (selectedCases.length <= 20 ? selectedCases : [])
    : copilotScope === 'COMPARE_GROUPS' ? (compareRefs.length <= 20 ? compareRefs : [])
      : copilotScope === 'FILTERED_POPULATION' ? (canUseFilteredScope ? (filteredAliases.data ?? []) : []) : []
  const copilotContext: ResolutionInvestigationContext = {
    resolutionRunId, scopeKey: `${copilotScope}:${operationalRun}:${resolutionRunId}:${copilotCaseRefs.join(',')}:${groupA.slice().sort().join(',')}:${groupB.slice().sort().join(',')}`,
    scopeLabel: copilotScope === 'FULL_POPULATION' ? 'Full Population' : copilotScope === 'FILTERED_POPULATION' ? `Filtered Population · ${filteredPopulationSize}` : copilotScope === 'COMPARE_GROUPS' ? `${groupAName} · ${groupA.length} vs ${groupBName} · ${groupB.length}` : `Selected Cases · ${copilotCaseRefs.length}`,
    caseRefs: copilotCaseRefs, allCases: copilotScope === 'FULL_POPULATION',
    ...(copilotScope === 'COMPARE_GROUPS' ? { groups: { group_a: [...groupA], group_b: [...groupB] } } : {}),
  }

  return <div className="resolution-workspace">
    <header className="resolution-global-header">
      <div className="resolution-header-title"><span className="eyebrow">FRAUD INTELLIGENCE · SHADOW MODE</span><h1>Resolution Workspace</h1><p>Explore recommendations, evidence, policy simulations and risk signals in one analytical space.</p></div>
          <div className="resolution-context-controls">
        <div className="resolution-run-selectors">
          <label>Operational Run<select aria-label="Operational run" multiple size={Math.min(5, Math.max(2, completedRuns.length))} value={operationalRunIds} onChange={event => changeOperationalRuns(Array.from(event.currentTarget.selectedOptions, option => option.value))}>{completedRuns.map(run => <option key={run.run_id} value={run.run_id}>{run.dataset?.display_name ?? run.run_id.slice(0, 12)} · {run.archivo} · {localDate(run.inicio)} · {run.n_casos} cases</option>)}</select><small>Select one or more runs to browse their saved Resolution Runs. Select exactly one to start a new run; use Ctrl/Cmd for multiple selections.</small>{operationalRunIds.length===1&&operationalRuns.data?.find(run=>run.run_id===operationalRunIds[0])?.dataset&&<small>{operationalRuns.data.find(run=>run.run_id===operationalRunIds[0])?.dataset?.source_id} · {operationalRuns.data.find(run=>run.run_id===operationalRunIds[0])?.dataset?.source_version} · as of {operationalRuns.data.find(run=>run.run_id===operationalRunIds[0])?.dataset?.as_of}</small>}</label>
          <label>Resolution Run<select aria-label="Resolution run" value={resolutionRunId} onChange={event => changeResolutionRun(event.target.value)} disabled={!operationalRunIds.length}><option value="">Select persisted run</option>{knownResolutionRuns.map(run => <option key={run.resolution_run_id} value={run.resolution_run_id}>{operationalRunIds.length > 1 ? `${run.operational_run_id.slice(0, 8)} · ` : ''}{run.resolution_run_id.slice(0, 8)} · {run.status} · {localDate(run.started_at)}</option>)}</select>{operationalRunIds.length === 1 && <span className="resolution-run-pages"><button type="button" className="text-btn" disabled={!resolutionRunOffset||resolutionRuns.isFetching} onClick={() => setResolutionRunOffset(value => Math.max(0, value - 20))}>Newer</button><small>{resolutionRunTotal ? `${resolutionRunOffset + 1}–${Math.min(resolutionRunOffset + 20, resolutionRunTotal)} of ${resolutionRunTotal}` : 'No saved runs'}</small><button type="button" className="text-btn" disabled={!resolutionRuns.data||resolutionRunOffset + 20 >= resolutionRunTotal||resolutionRuns.isFetching} onClick={() => setResolutionRunOffset(value => value + 20)}>Older</button></span>}{operationalRunIds.length > 1 && <small>{knownResolutionRuns.length} runs loaded across {operationalRunIds.length} selected operational runs.</small>}</label>
        </div>
        <label>Policy<select aria-label="Policy profile" value={policy} onChange={event => setPolicy(event.target.value as typeof policy)}>{profileNames.map(item => <option key={item}>{item}</option>)}</select></label>
        <label>Mode<select aria-label="Resolution execution mode" value={executionMode} onChange={event => setExecutionMode(event.target.value as typeof executionMode)}><option value="deterministic">Deterministic</option><option value="generative" disabled={!capabilities.data?.generative_start_available}>Generative · admin only</option></select></label>
        <div className="resolution-header-actions">
          <button className="primary" title={operationalRunIds.length !== 1 ? 'Select exactly one Operational Run to start Resolution.' : undefined} disabled={operationalRunIds.length !== 1 || !operationalRun || !capabilities.data?.deterministic_start_available || startRun.isPending || (executionMode === 'generative' && !capabilities.data?.generative_start_available)} onClick={() => startRun.mutate()}><Play size={15}/>{startRun.isPending ? 'Starting…' : 'Run Resolution'}</button>
          <button className="secondary" onClick={refresh} disabled={!resolutionRunId}><RefreshCw size={15}/>Refresh</button>
        <button className="secondary" onClick={openWorkspaceCustomization}><Settings2 size={15}/>Customize Workspace</button>
        </div>
      </div>
      <div className="resolution-run-status">
        <span><i className="status-dot"/>{selectedRun?.status ?? (capabilities.data?.enabled ? 'Select a Resolution Run' : 'Resolution disabled')}</span>
        <span>Policy {summary.data?.policy_profile ?? detail.data?.policy_version ?? policy}</span>
        <span>Started {localDate(selectedRun?.started_at ?? detail.data?.started_at)}</span>
        <span>Updated {localDate(selectedRun?.finished_at ?? detail.data?.finished_at)}</span>
        <b><ShieldCheck size={14}/> SHADOW MODE · HUMAN DECISION REQUIRED</b>
      </div>
    </header>

    {startRun.error && <WorkspaceApiError error={startRun.error} featureEnabled={capabilities.data?.enabled} onRequestSignIn={onRequestSignIn} onRetry={() => startRun.mutate()}/>}
    {unavailableRunMessage && <div className="resolution-error" role="alert"><AlertTriangle size={15}/><span>{unavailableRunMessage}</span><button className="text-btn" onClick={() => { setUnavailableRunMessage(''); void qc.invalidateQueries({ queryKey: ['resolution-runs'] }) }}>Refresh saved runs</button></div>}
    {capabilities.error && <div className="resolution-error"><AlertTriangle size={15}/>Resolution capabilities are unavailable for this session.</div>}
    {operationalRuns.error && <WorkspaceApiError error={operationalRuns.error} featureEnabled={capabilities.data?.enabled} onRequestSignIn={onRequestSignIn} onRetry={() => void operationalRuns.refetch()}/>}
    {operationalRunIds.length > 0 && resolutionRuns.error && <WorkspaceApiError error={resolutionRuns.error} featureEnabled={capabilities.data?.enabled} onRequestSignIn={onRequestSignIn} onRetry={() => resolutionRunQueries.forEach(query => void query.refetch())}/>}
    {selectedRun?.status === 'RUNNING' && <div className="resolution-progress"><span className="spinner"/><b>Resolution is running</b><span>{summary.data?.processed_cases ?? selectedRun.processed_cases} / {summary.data?.total_cases ?? selectedRun.eligible_cases} cases processed</span><small>Progress reflects persisted counters; no estimated percentages are shown.</small></div>}
    {detail.data?.status === 'PARTIAL' && <div className="resolution-partial-notice" role="status"><b>PARTIAL · {Number(detail.data.performance_metrics.planner_cases_not_fully_investigated ?? 0)} selected case(s) were not fully investigated.</b><ul>{partialReasons.map(reason=><li key={reason}>{reason}</li>)}</ul>{Number(detail.data.performance_metrics.intentionally_unselected_cases ?? 0) > 0 && <small>{Number(detail.data.performance_metrics.intentionally_unselected_cases)} eligible case(s) were intentionally outside the LIMITED selection; they are not counted as selected pending.</small>}</div>}
    {detail.data?.performance_metrics?.execution_mode === 'generative' && detail.data.performance_metrics?.total_batches !== undefined && <div className="resolution-progress resolution-batch-progress" aria-live="polite"><b>Generative batch progress</b><div className="resolution-batch-metrics">{[
      ['Total cases', detail.data.performance_metrics.total_cases], ['Eligible', detail.data.performance_metrics.eligible_cases],
      ['Selected', detail.data.performance_metrics.selected_cases], ['Processed', detail.data.performance_metrics.processed_selected_cases],
      ['Remaining', detail.data.performance_metrics.remaining_selected_cases],
      ['Batch', `${detail.data.performance_metrics.current_batch ?? 0} / ${detail.data.performance_metrics.total_batches ?? 0}`],
      ['Accepted', detail.data.performance_metrics.accepted_cases], ['Rejected', detail.data.performance_metrics.rejected_cases],
      ['Unavailable', detail.data.performance_metrics.unavailable_cases],
      ['Not selected', detail.data.performance_metrics.intentionally_unselected_cases],
      ['Selected not processed', detail.data.performance_metrics.not_processed_selected_cases],
      ['Confirmed cost', detail.data.performance_metrics.confirmed_cost_usd == null ? 'Unavailable' : `$${Number(detail.data.performance_metrics.confirmed_cost_usd).toFixed(6)}`],
      ['Unknown cost exposure', detail.data.performance_metrics.unknown_cost_exposure_usd == null ? 'Unavailable' : `$${Number(detail.data.performance_metrics.unknown_cost_exposure_usd).toFixed(6)}`],
      ['Elapsed', detail.data.performance_metrics.elapsed_ms == null ? '—' : `${(Number(detail.data.performance_metrics.elapsed_ms)/1000).toFixed(1)} s`],
    ].map(([label,value])=>{const target:Record<string,string>={Eligible:'ELIGIBLE',Selected:'SELECTED',Accepted:'ACCEPTED',Rejected:'REJECTED',Unavailable:'UNAVAILABLE','Not selected':'NOT_SELECTED','Selected not processed':'SELECTED_NOT_PROCESSED'};return target[String(label)]?<button type="button" className="resolution-batch-metric-filter" key={String(label)} aria-label={String(label)} disabled={value==null||value==='—'} onClick={()=>applyGenerativeFilter(target[String(label)])}><small>{label}</small><b>{value ?? '—'}</b></button>:<span key={String(label)}><small>{label}</small><b>{value ?? '—'}</b></span>})}</div></div>}

    <div className="resolution-kpis" aria-label="Resolution indicators">
      <Kpi label="Total cases" value={summary.data?.total_cases} foot="Full population"/>
      <Kpi label="Priority escalation" value={summary.data ? summary.data.actions?.PRIORITY_ESCALATION ?? 0 : '—'} filter={() => setFilter('action', 'PRIORITY_ESCALATION')} color="risk"/>
      <Kpi label="Continue investigation" value={summary.data ? summary.data.actions?.CONTINUE_INVESTIGATION ?? 0 : '—'} filter={() => setFilter('action', 'CONTINUE_INVESTIGATION')} color="warning"/>
      <Kpi label="Closure candidates" value={summary.data ? summary.data.actions?.CLOSURE_CANDIDATE ?? 0 : '—'} filter={() => setFilter('action', 'CLOSURE_CANDIDATE')} color="teal"/>
      <Kpi label="Abstain" value={summary.data ? summary.data.actions?.ABSTAIN ?? 0 : '—'} filter={() => setFilter('action', 'ABSTAIN')} color="muted"/>
      <Kpi label="Deterministic coverage" value={summary.data ? `${summary.data.deterministic_coverage}/${summary.data.total_cases}` : '—'} foot="Baseline action present; may overlap AI"/>
      <Kpi label="Generative coverage" value={summary.data ? `${summary.data.generative_coverage}/${summary.data.total_cases}` : '—'} foot="Generative origin in full population"/>
    </div>
    <section className="resolution-filtered-kpis" aria-label="Filtered population indicators">
      <header><b>Filtered population</b><span>{filteredCountLabel} / {summary.data?.total_cases ?? '—'} cases · Recommendation Explorer</span>
        {filteredPopulationStats.isFetching && <small>Refreshing filtered totals…</small>}
        {!filteredPopulationStats.isFetching && filteredPopulationStats.isError && <small role="status">Filtered statistics unavailable</small>}
        {!filteredPopulationStats.isFetching && filteredPopulationStats.isSuccess && !filteredCountsMatchExplorer && <small role="alert">Filtered analytics count does not match Recommendation Explorer; refresh to reconcile.</small>}
      </header>
      {filteredPopulationStats.isSuccess && filteredCountsMatchExplorer && <div className="resolution-filtered-kpi-grid">
        <div><small>Priority escalation</small><b>{filteredPopulationStats.data.actions?.PRIORITY_ESCALATION ?? 0}</b></div>
        <div><small>Continue investigation</small><b>{filteredPopulationStats.data.actions?.CONTINUE_INVESTIGATION ?? 0}</b></div>
        <div><small>Deterministic only</small><b>{filteredPopulationStats.data.deterministic_only_cases ?? 0}</b></div>
        <div><small>Generative origin</small><b>{filteredPopulationStats.data.generative_coverage ?? 0}</b></div>
      </div>}
    </section>

    <div className="resolution-main-layout" style={{ '--copilot-width': `${copilotWidth}px` } as React.CSSProperties}>
      <main className="resolution-analysis-column">
        <section className={`resolution-filterbar ${filtersOpen ? 'expanded' : 'collapsed'}`}>
          <div className="resolution-filter-title"><Filter size={15}/><b>Global filters</b><span>{activeFilterCount} active · {filteredCountLabel} Explorer matches · {selectedCases.length} selected</span><button className="text-btn" onClick={() => setFiltersOpen(value => !value)}>{filtersOpen ? 'Collapse filters' : 'Expand filters'}</button><button className="text-btn" onClick={resetFilters} disabled={!activeFilterCount}>Reset filters</button></div>
          {!filtersOpen && hasFilters && <div className="active-filter-chips compact">{Object.entries(filters).filter(([key,value]) => (Array.isArray(value) ? value.length > 0 : Boolean(value)) && !(key==='score_type'&&filters.score_level==='all') && !(key==='score_level'&&value==='all')).map(([key,value]) => <button key={key} onClick={() => setFilter(key as keyof typeof filters, key==='score_type'?'model_score':key==='score_level'?'all':'')}><X size={12}/>{key.replaceAll('_',' ')}: {key==='rule_id'?displayRule(String(value)):String(value)}</button>)}</div>}
          {filtersOpen && <div className="resolution-filter-grid">
            <label>Recommendation<select value={filters.action} onChange={e => setFilter('action', e.target.value)}><option value="">All actions</option>{Object.entries(actionLabel).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select></label>
            <label>Category<select value={filters.category} onChange={e => setFilter('category', e.target.value)}><option value="">All categories</option>{categoryOptions.map(x => <option key={x}>{x}</option>)}</select></label>
            <label>Priority<select value={filters.priority} onChange={e => setFilter('priority', e.target.value)}><option value="">All priorities</option><option>Alta</option><option>Media</option><option>Baja</option></select></label>
            <label title="Choose which persisted score is filtered. Scores are not calibrated probabilities of fraud.">Score type<select value={filters.score_type} onChange={e => setFilter('score_type', e.target.value)}><option value="model_score">Model score</option><option value="rule_score">Rule score</option></select></label>
            <label title="Exploration bands only: Low [0.00, 0.30), Medium [0.30, 0.70), High [0.70, 1.00]. Missing values are excluded from a selected band.">Score level<select value={filters.score_level} onChange={e => setFilter('score_level', e.target.value)}><option value="all">All scores</option><option value="low">Low · [0.00, 0.30)</option><option value="medium">Medium · [0.30, 0.70)</option><option value="high">High · [0.70, 1.00]</option></select></label>
            <label>Rule<select value={filters.rule_id} onChange={e => setFilter('rule_id', e.target.value)}><option value="">All rules</option>{ruleOptions.map(x => <option key={x} title={ruleName(x)} value={x}>{displayRule(x)}</option>)}</select></label>
            <label>Origin<select multiple aria-label="Filter by recommendation origin" value={Array.isArray(filters.origin)?filters.origin:[]} onChange={e => setFilter('origin', Array.from(e.target.selectedOptions, option => option.value))}>{Object.entries(originLabels).map(([code,label]) => <option key={code} title={code} value={code}>{label}</option>)}</select></label>
            <label>Generative status<select aria-label="Filter by generative status" value={filters.generative_status} onChange={e => setFilter('generative_status', e.target.value)}><option value="">All</option><option value="UNKNOWN">Unknown · selection scope not recorded</option><option value="ELIGIBLE">Eligible</option><option value="NOT_ELIGIBLE">Not eligible</option><option value="SELECTED">Selected</option><option value="ACCEPTED">Accepted</option><option value="REJECTED">Rejected</option><option value="UNAVAILABLE">Unavailable</option><option value="NOT_SELECTED">Not selected</option><option value="SELECTED_NOT_PROCESSED">Selected not processed</option><option value="ACTION_CHANGED">Action changed</option><option value="NEW_EVIDENCE_REFS">New evidence refs</option></select></label>
            <label>Validation<select value={filters.validation_status} onChange={e => setFilter('validation_status', e.target.value)}><option value="">All validation states</option>{['NOT_PROPOSED','ACCEPTED','REJECTED','UNAVAILABLE'].map(x => <option key={x}>{x}</option>)}</select></label>
            <label>Evidence source<select value={filters.evidence_source} onChange={e => { setFilter('evidence_source', e.target.value); if (!e.target.value) setFilter('evidence_state', '') }}><option value="">All sources</option>{['operational_case','operational_rules','risk_model','fraud_dna','fraud_network','fraud_memory','human_review','data_availability','independent_case_mitigation'].map(x => <option key={x} value={x}>{x.replaceAll('_',' ')}</option>)}</select></label>
            <label>Evidence state<select value={filters.evidence_state} onChange={e => setFilter('evidence_state', e.target.value)} disabled={!filters.evidence_source}><option value="">Any state</option><option>AVAILABLE</option><option>UNAVAILABLE</option><option>NOT_EVALUABLE</option></select></label>
            <label className="resolution-search"><Search size={14}/><input aria-label="Search recommendation aliases" placeholder="Search case alias" maxLength={80} value={filters.search} onChange={e => setFilter('search', e.target.value)}/></label>
          </div>}
          {filtersOpen && hasFilters && <div className="active-filter-chips">{Object.entries(filters).filter(([key,value]) => (Array.isArray(value) ? value.length > 0 : Boolean(value)) && !(key==='score_type'&&filters.score_level==='all') && !(key==='score_level'&&value==='all')).map(([key,value]) => <button key={key} onClick={() => setFilter(key as keyof typeof filters, key==='score_type'?'model_score':key==='score_level'?'all':'')}><X size={12}/>{key.replaceAll('_',' ')}: {key==='rule_id'?displayRule(String(value)):key==='origin'?originLabels[String(value)]??value:String(value)}</button>)}</div>}
        </section>

        <section id="resolution-customize" className="resolution-customize">
          <details ref={customizeDetailsRef}><summary><Settings2 size={15}/> Customize Workspace <span>Show/hide panels and configure temporary CUSTOM simulation</span></summary>
            <div className="customize-grid"><div><b>Optional analysis panels</b><div className="panel-toggle-grid">{(Object.keys(panelNames) as PanelId[]).map(id => <label key={id}><input type="checkbox" checked={visiblePanels[id]} onChange={() => showPanel(id)}/>{panelNames[id]}</label>)}</div><small>Use Customize Workspace to hide or restore sections.</small></div>
              <div className="custom-policy"><b>Temporary CUSTOM profile</b><small>Read-only simulation controls. Mandatory positive evidence, freshness, critical-rule, contradiction and human-review gates cannot be disabled.</small><div className="custom-switches">{Object.entries(custom).map(([key,value]) => <label key={key}><span>{key.replaceAll('_',' ')}</span>{typeof value==='boolean'?<input type="checkbox" checked={value} disabled={key==='require_positive_evidence'} onChange={e=>setCustom(current=>({...current,[key]:e.target.checked}))}/>:<input type="number" value={value} step={key.includes('score')?0.01:1} min={key==='score_disagreement_delta'?0.05:key.includes('score')?0:1} max={key==='score_disagreement_delta'?0.45:key.includes('score')?0.3:10000} onChange={e=>setCustom(current=>({...current,[key]:Number(e.target.value)}))}/>}</label>)}</div><span className="mandatory-note"><LockKeyhole size={12}/> Mandatory controls remain server-enforced</span></div>
            </div>
          </details>
        </section>
        {!resolutionRunId ? <EmptyPanel message={capabilities.data?.enabled ? 'Select a persisted Resolution Run or start an authorized shadow execution.' : 'Fraud Resolution is disabled in this environment.'}/> : <>
          <div className="resolution-scope-note"><Activity size={14}/><span><b>Population scope</b> Overview KPIs and Policy Simulation use the full persisted run. EDA can use the full or filtered population; filtered statistics are recalculated by the backend from every matching persisted recommendation. The visible table page is never used as the statistical population.</span></div>
          <div className="analysis-population-control"><label>EDA population<select aria-label="EDA population" value={edaPopulation} onChange={event => setEdaPopulation(event.target.value as typeof edaPopulation)}><option value="FULL_POPULATION">Full Population</option><option value="FILTERED_POPULATION">Filtered Population</option></select></label><span>{distribution.data?.population_cases ?? '—'} cases · {activeFilterCount ? `${activeFilterCount} active filter(s)` : 'no active filters; filtered equals full population'}</span></div>
          <div className="resolution-panels">
            {visiblePanels.recommendations && <Panel id="recommendations" title={panelNames.recommendations} subtitle="Persisted final actions · click a segment to filter cases" minimized={minimized.recommendations} setMinimized={value=>setMinimized(v=>({...v,recommendations:value}))}><div className="resolution-donut-area">{summary.isLoading?<PanelLoading/>:actionData.length?<><div className="resolution-donut"><ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={actionData} dataKey="value" nameKey="label" innerRadius="62%" outerRadius="86%" paddingAngle={2} onClick={(entry:any)=>entry?.name&&setFilter('action',entry.name)}>{actionData.map(entry=><Cell key={entry.name} fill={entry.color}/>)}</Pie><Tooltip/></PieChart></ResponsiveContainer><b>{summary.data?.total_cases ?? '—'}</b><small>cases</small></div><div className="action-summary-list">{actionData.map(item=><button key={item.name} onClick={()=>setFilter('action',item.name)}><i style={{background:item.color}}/><span>{item.label}</span><b>{item.value}</b><small>{formatPct(item.value,summary.data?.total_cases??0)}</small></button>)}</div></>:<EmptyPanel message="No recommendation distribution is available."/>}</div></Panel>}
            {visiblePanels.scores && <Panel id="scores" title={panelNames.scores} subtitle="Backend model score histogram by persisted recommendation · not calibrated probabilities" minimized={minimized.scores} setMinimized={value=>setMinimized(v=>({...v,scores:value}))}><ChartLoading loading={distribution.isLoading} error={distribution.error}>{scoreHistogram.length&&<div className="resolution-chart"><ResponsiveContainer width="100%" height="100%"><BarChart data={scoreHistogram}><CartesianGrid stroke="#263449" vertical={false}/><XAxis dataKey="bin" tick={{fill:'#94a3b8',fontSize:9}}/><YAxis tick={{fill:'#94a3b8',fontSize:9}}/><Tooltip/><Legend/>{Object.keys(distribution.data?.scores_by_action??{}).map(action=><Bar key={action} dataKey={action} stackId="scores" fill={colors[action]??'#8b5cf6'} onClick={()=>setFilter('action',action)}/>)}</BarChart></ResponsiveContainer></div>}<div className="quantile-grid">{Object.entries(distribution.data?.scores_by_action??{}).map(([action,stats]:any)=><button key={action} onClick={()=>setFilter('action',action)}><b style={{color:colors[action]}}>{actionLabel[action]??action}</b><span>Mean {stats.mean?.toFixed?.(3)??'—'} · median {stats.median?.toFixed?.(3)??'—'}</span><small>Q1 {stats.q1?.toFixed?.(3)??'—'} · Q3 {stats.q3?.toFixed?.(3)??'—'} · IQR {stats.iqr?.toFixed?.(3)??'—'} · n={stats.available}, missing {stats.missing}</small></button>)}</div></ChartLoading></Panel>}
            {visiblePanels.rules && <Panel id="rules" title={panelNames.rules} subtitle={`Rule occurrence per case · denominator ${distribution.data?.population_cases??summary.data?.total_cases??'—'}`} minimized={minimized.rules} setMinimized={value=>setMinimized(v=>({...v,rules:value}))}><ChartLoading loading={distribution.isLoading} error={distribution.error}>{ruleData.length?<div className="resolution-chart"><ResponsiveContainer width="100%" height="100%"><BarChart data={ruleData.slice(0,12)} layout="vertical" margin={{left:8,right:14}}><CartesianGrid stroke="#263449" horizontal={false}/><XAxis type="number" tick={{fill:'#94a3b8',fontSize:9}}/><YAxis dataKey="display" type="category" width={180} tick={{fill:'#c4cedc',fontSize:9}}/><Tooltip/><Bar dataKey="count" fill="#8b5cf6" radius={[0,4,4,0]} onClick={(entry:any)=>setFilter('rule_id',String(entry?.payload?.rule??''))}/></BarChart></ResponsiveContainer></div>:<EmptyPanel message="No rule evidence is present in persisted recommendations."/>}<div className="cooccurrence-list"><b>Rule co-occurrence</b>{Object.entries(distribution.data?.rule_cooccurrence_case_frequency??{}).slice(0,8).map(([pair,count])=><span key={pair} title={pair}>{pair.split('+').map(id=>displayRule(id)).join(' + ')} <b>{count as number}</b></span>)}{!Object.keys(distribution.data?.rule_cooccurrence_case_frequency??{}).length&&<small>No co-occurring rules were recorded.</small>}</div></ChartLoading></Panel>}
            {visiblePanels.coverage && <Panel id="coverage" title={panelNames.coverage} subtitle="Recommendation case coverage by evidence source; unavailable is not a negative finding" minimized={minimized.coverage} setMinimized={value=>setMinimized(v=>({...v,coverage:value}))}><ChartLoading loading={distribution.isLoading} error={distribution.error}>{sourceData.length?<div className="resolution-chart compact"><ResponsiveContainer width="100%" height="100%"><BarChart data={sourceData} layout="vertical" margin={{left:10,right:12}}><CartesianGrid stroke="#263449" horizontal={false}/><XAxis type="number" tick={{fill:'#94a3b8',fontSize:9}}/><YAxis dataKey="source" type="category" width={130} tick={{fill:'#c4cedc',fontSize:9}}/><Tooltip/><Bar dataKey="count" fill="#2dd4bf" radius={[0,4,4,0]}/></BarChart></ResponsiveContainer></div>:<EmptyPanel message="Evidence source coverage is not available."/>}<p className="coverage-foot">{Object.entries(distribution.data?.evidence_source_counts??{}).map(([source,count])=>`${source.replaceAll('_',' ')} ${count as number}`).join(' · ')}</p><small>DNA/Network/Fraud Memory counts appear only when compatible evidence is persisted; missing sources are not imputed.</small></ChartLoading></Panel>}
            {visiblePanels.blockers && <Panel id="blockers" title={panelNames.blockers} subtitle="Separate evidence gaps, proposal rejection and residual risk" minimized={minimized.blockers} setMinimized={value=>setMinimized(v=>({...v,blockers:value}))}><ChartLoading loading={blockers.isLoading} error={blockers.error}>{blockers.data?<div className="blocker-columns"><BlockerList title="Proposal rejection" items={blockers.data.proposal_rejection_frequencies}/><BlockerList title="Information gaps" items={blockers.data.information_limitation_frequencies}/><BlockerList title="Residual risk signals" items={blockers.data.residual_risk_frequencies}/><BlockerList title="Rule evidence" items={blockers.data.rule_evidence_frequency}/></div>:<EmptyPanel message="No blocker summary is available."/>}<small>{blockers.data?.interpretation}</small></ChartLoading></Panel>}
            {visiblePanels.groups && <Panel id="groups" title={panelNames.groups} subtitle="Build disjoint groups from the shared Recommendation Explorer selection; calculations run in the backend" minimized={minimized.groups} setMinimized={value=>setMinimized(v=>({...v,groups:value}))}><div className="group-tools"><span>{groupAName}: {groupA.length} · {groupBName}: {groupB.length} · {selectedCases.length} selected in Recommendation Explorer</span><button className="secondary" onClick={()=>{setGroupA(groupB);setGroupB(groupA);setGroupACriteria(groupBCriteria);setGroupBCriteria(groupACriteria);setGroupError('')}} disabled={!groupA.length&&!groupB.length}><ArrowLeftRight size={14}/>Swap groups</button><button className="secondary" onClick={()=>void buildComplement()} disabled={!groupA.length}><Columns2 size={14}/>B = population minus A</button><button className="primary" onClick={()=>setCompareRequested(true)} disabled={!groupA.length||!groupB.length||groupA.some(ref=>groupB.includes(ref))||comparison.isFetching}><Activity size={14}/>Compare Groups</button></div>{groupError&&<div className="resolution-error" role="alert">{groupError}</div>}<div className="group-builder"><GroupEditor name={groupAName} setName={setGroupAName} criteria={groupACriteria} refs={groupA} target="A" selectedCount={selectedCases.length} assign={assignSelectedGroup} buildFiltered={buildGroupFromFilters} remove={removeGroupMember} clear={()=>{setGroupA([]);setGroupACriteria('Manually assigned aliases')}}/><GroupEditor name={groupBName} setName={setGroupBName} criteria={groupBCriteria} refs={groupB} target="B" selectedCount={selectedCases.length} assign={assignSelectedGroup} buildFiltered={buildGroupFromFilters} remove={removeGroupMember} clear={()=>{setGroupB([]);setGroupBCriteria('Manually assigned aliases')}}/></div>{comparison.isLoading?<PanelLoading/>:comparison.error?<InlineError error={comparison.error}/>:comparison.data?<div className="compare-results"><CompareGroup title={groupAName} group={comparison.data.group_a} ruleLabel={displayRule}/><CompareGroup title={groupBName} group={comparison.data.group_b} ruleLabel={displayRule}/><small>{comparison.data.limitations?.join(' ')}</small></div>:<EmptyPanel message={compareRequested?'The comparison returned no data. Check that both groups match this Resolution Run.':'Assign disjoint groups and choose Compare Groups to run the backend comparison.'}/>}</Panel>}
            {visiblePanels.policies && <Panel id="policies" title={panelNames.policies} subtitle="Read-only simulation against the same authorized snapshot" minimized={minimized.policies} setMinimized={value=>setMinimized(v=>({...v,policies:value}))}><ChartLoading loading={policyComparison.isLoading} error={policyComparison.error}>{Object.keys(policies).length?<><div className="resolution-chart policy-chart"><ResponsiveContainer width="100%" height="100%"><BarChart data={profileNames.map(name=>({profile:name,...(policies[name]?.counts??{})}))}><CartesianGrid stroke="#263449" vertical={false}/><XAxis dataKey="profile" tick={{fill:'#94a3b8',fontSize:9}}/><YAxis tick={{fill:'#94a3b8',fontSize:9}}/><Tooltip/><Legend/>{Object.keys(actionLabel).map(action=><Bar key={action} dataKey={action} stackId="policies" fill={colors[action]} />)}</BarChart></ResponsiveContainer></div><div className="policy-cards">{profileNames.map(name=>{const item=policies[name];return item&&<div key={name}><b>{name}</b><span>{item.counts.CLOSURE_CANDIDATE??0} closure · {item.counts.CONTINUE_INVESTIGATION??0} continue</span><small>{Object.entries(item.decision_reason_counts??{}).map(([reason,count])=>`${reason.replaceAll('_',' ')} ${count}`).join(' · ')}</small><small>{item.changed_cases_count??0} cases changed vs STRICT · human confirmation {item.human_confirmation_still_required}</small><small>Transition matrix {Object.entries(item.transitions_vs_strict??{}).map(([pair,count])=>`${pair.replace('->',' → ')}: ${count}`).join(' · ')}</small><small>Blocker deltas {Object.entries(item.blocker_deltas_vs_strict??{}).map(([code,count])=>`${code.replaceAll('_',' ')} ${Number(count)>0?'+':''}${count}`).join(' · ')||'none'} · active conditions {Object.entries(item.effective_conditions??{}).filter(([,value])=>value).map(([key])=>key.replaceAll('_',' ')).join(', ')||'none'}</small><small>Thresholds: {Object.entries(item.effective_thresholds??{}).map(([key,value])=>`${key.replaceAll('_',' ')} ${value}`).join(' · ')}</small></div>})}</div><div className="policy-note"><ShieldCheck size={14}/> Simulation is temporary. Persisted recommendations and operational decisions do not change.</div></>:<EmptyPanel message="Policy comparison requires a compatible source snapshot."/>}</ChartLoading></Panel>}
            {visiblePanels.generative && <Panel id="generative" title={panelNames.generative} subtitle="Persisted generative stage coverage, not model quality" minimized={minimized.generative} setMinimized={value=>setMinimized(v=>({...v,generative:value}))}><ChartLoading loading={generativeImpact.isLoading||performance.isLoading} error={generativeImpact.error||performance.error}>{generativeImpact.data&&<div className="generative-grid">{[['Eligible',detail.data?.performance_metrics?.eligible_cases??'—'],['Selected',detail.data?.performance_metrics?.selected_cases??generativeImpact.data.generative_cases],['Processed',detail.data?.performance_metrics?.processed_selected_cases??'—'],['Remaining',detail.data?.performance_metrics?.remaining_selected_cases??'—'],['Batch',detail.data?.performance_metrics?.total_batches?`${detail.data.performance_metrics.current_batch??0} / ${detail.data.performance_metrics.total_batches}`:'—'],['Accepted',generativeImpact.data.accepted],['Rejected',generativeImpact.data.rejected],['Unavailable',generativeImpact.data.unavailable],['Not selected',detail.data?.performance_metrics?.intentionally_unselected_cases??'—'],['Action changed',generativeImpact.data.actions_changed],['Enriched',generativeImpact.data.explanations_enriched],['New evidence refs',generativeImpact.data.new_evidence_refs],['HTTP calls',performance.data?.http_requests??'—']].map(([label,value])=>{const target:Record<string,string>={Eligible:'ELIGIBLE',Selected:'SELECTED',Accepted:'ACCEPTED',Rejected:'REJECTED',Unavailable:'UNAVAILABLE','Not selected':'NOT_SELECTED','Action changed':'ACTION_CHANGED','New evidence refs':'NEW_EVIDENCE_REFS'};return <button type="button" key={String(label)} disabled={!target[String(label)]||value==='—'} onClick={()=>target[String(label)]&&applyGenerativeFilter(target[String(label)])} aria-label={String(label)}><small>{label}</small><b>{value}</b></button>})}</div>}<div className="generative-telemetry"><span>Input / output tokens: {performance.data?.input_tokens??'Unavailable'} / {performance.data?.output_tokens??'Unavailable'}</span><span>Confirmed cost: {detail.data?.performance_metrics.confirmed_cost_usd==null?'Unavailable':`$${Number(detail.data.performance_metrics.confirmed_cost_usd).toFixed(6)}`}</span><span>Unknown cost exposure: {detail.data?.performance_metrics.unknown_cost_exposure_usd==null?'Unavailable':`$${Number(detail.data.performance_metrics.unknown_cost_exposure_usd).toFixed(6)}`}</span><span>Tools: {performance.data?.tool_calls??'Unavailable'}</span><span>Status: {performance.data?.status??'—'}</span></div><small>Reported missing telemetry remains unavailable, not zero.</small></ChartLoading></Panel>}
          </div>

          <section id="recommendation-explorer" className="resolution-recommendations card">
            <div className="human-review-summary" aria-label="Persisted human review indicators">{reviewSummary.isLoading?<span>Loading persisted review indicators…</span>:reviewSummary.error?<InlineError error={reviewSummary.error}/>:<>{[['Total recommendations',reviewSummary.data?.total_recommendations],['Reviewed',reviewSummary.data?.reviewed],['Pending',reviewSummary.data?.pending],['Accepted',reviewSummary.data?.accepted],['Modified',reviewSummary.data?.modified],['Rejected',reviewSummary.data?.rejected],['Coverage',`${reviewSummary.data?.coverage_percent ?? 0}%`]].map(([label,value])=><div key={String(label)}><small>{label}</small><b>{value ?? '—'}</b></div>)}</>}</div>
            <div className="card-head"><div><h3>Recommendation Explorer</h3><p>{filteredCountLabel} / {summary.data?.total_cases ?? "—"} filtered · selection persists across pages · table is paginated by API</p></div><div className="explorer-actions"><label className="review-filter-control">Human review<select aria-label="Filter by human review status" value={reviewStatusFilter} onChange={event=>{setReviewStatusFilter(event.target.value as typeof reviewStatusFilter);setOffset(0)}}><option value="ALL">All statuses</option><option value="PENDING_REVIEW">Pending Review</option><option value="ACCEPTED">Accepted</option><option value="MODIFIED">Modified</option><option value="REJECTED">Rejected</option></select></label><button className="secondary" onClick={() => void fetchAllFilteredAliases()} disabled={selectionLoading||!candidateQuery.data?.total||candidateQuery.data.total>200} title={candidateQuery.data?.total && candidateQuery.data.total>200 ? 'Selection is limited to 200 cases.' : undefined}><Check size={14}/>{selectionLoading?'Selecting…':'Select all filtered'}</button><button className="secondary" onClick={() => {setSelectedCases([]);setSelectionError('')}} disabled={!selectedCases.length}>Clear selection</button><button className="secondary" onClick={() => assignSelectedGroup('A')} disabled={!selectedCases.length}>Add selected → A</button><button className="secondary" onClick={() => assignSelectedGroup('B')} disabled={!selectedCases.length}>Add selected → B</button><button className="secondary" onClick={() => beginHumanReview(selectedCases)} disabled={!selectedCases.length || selectedCases.length > 50 || selectedRun?.status !== 'COMPLETED'} title={selectedCases.length>50?'Reduce the selection to 50 cases or fewer.':selectedRun?.status!=='COMPLETED'?'Review is available after the Resolution Run completes.':undefined}>Review selected</button><span>{selectedCases.length} selected · max 50 per review</span></div>{selectionError&&<div className="resolution-error" role="alert">{selectionError}</div>}</div>
            {candidateQuery.isLoading ? <PanelLoading/> : candidateQuery.error ? <InlineError error={candidateQuery.error}/> : <div className="resolution-table-scroll"><table className="resolution-table"><thead><tr><th>Select</th><th>Case alias</th><th>Original category</th><th>Priority</th><th>Model score</th><th>Rule score</th><th>Activated rules</th><th>Deterministic</th><th>Generative proposal</th><th>Final action</th><th>Origin</th><th>Validation</th><th>Residual risk</th><th>HITL</th><th>Human review</th></tr></thead><tbody>{(candidateQuery.data?.items ?? []).map(row => {
              const values = recommendationMetrics(row)
              const reviewed = row.human_review_status !== 'PENDING_REVIEW'
              const selected = selectedCases.includes(row.case_ref)
              const selectionLimitReached = !selected && selectedCases.length >= 200
              return <tr key={row.case_ref} className={detailCase === row.case_ref ? 'active-case-row' : ''}>
                <td><input aria-label={`Select ${row.case_ref}`} type="checkbox" checked={selected} disabled={selectionLimitReached} title={selectionLimitReached ? 'Selection is limited to 200 cases.' : undefined} onChange={() => {
                  const next = selected ? selectedCases.filter(ref => ref !== row.case_ref) : [...selectedCases, row.case_ref]
                  setSelectedCases(next); setSelectionError('')
                  if (next.length) setCopilotScope('SELECTED_CASES')
                }}/></td>
                <td><button className="alias-button" onClick={() => setDetailCase(row.case_ref)}>{row.case_ref}</button></td>
                <td>{values.category}</td><td>{values.priority}</td>
                <td>{values.model == null ? '—' : Number(values.model).toFixed(3)}</td><td>{values.rule == null ? '—' : Number(values.rule).toFixed(3)}</td><td>{row.rule_ids?.length ? row.rule_ids.map(displayRule).join('; ') : 'Not recorded'}</td>
                <td>{row.deterministic_action ?? '—'}</td><td>{row.generative_proposed_action ?? '—'}</td><td><ActionBadge action={row.action}/></td>
                <td title={row.recommendation_origin}>{originLabels[row.recommendation_origin] ?? row.recommendation_origin}</td><td>{row.proposal_validation_status}</td>
                <td title="Residual risk is not a fraud confirmation">{row.residual_risk_codes.length ? row.residual_risk_codes.join('; ') : '—'}</td><td>{row.human_review_still_required ? 'Required' : ''}</td>
                <td><span className={`review-status ${row.human_review_status.toLowerCase()}`}>{reviewStatusLabels[row.human_review_status]}</span>{!reviewed && <button className="text-btn" disabled={selectedRun?.status !== 'COMPLETED'} title={selectedRun?.status !== 'COMPLETED' ? 'Review is available after the Resolution Run completes.' : undefined} onClick={event => { event.stopPropagation(); beginHumanReview([row.case_ref]) }}>Review</button>}</td>
              </tr>
            })}</tbody></table>{!candidateQuery.data?.items.length && <EmptyPanel message="No recommendations match the current filters."/>}</div>}
            <div className="resolution-pagination"><span>Page {Math.floor(offset/10)+1} · {candidateQuery.data?.total??0} rows</span><button className="secondary" disabled={offset===0} onClick={()=>setOffset(Math.max(0,offset-10))}><ArrowDown size={13}/>Previous</button><button className="secondary" disabled={!candidateQuery.data||offset+10>=candidateQuery.data.total} onClick={()=>setOffset(offset+10)}>Next<ArrowUp size={13}/></button></div>
            <section className="human-review-log" aria-label="Experimental human feedback">
              <div className="card-head"><div><h3>Human feedback · experimental</h3><p>Append-only feedback on recommendations; it does not change operational cases or analyst decisions.</p></div><span>{humanReviews.data?.total ?? '—'} recorded</span></div>
              {humanReviews.isLoading ? <PanelLoading/> : humanReviews.error ? <InlineError error={humanReviews.error}/> : humanReviews.data?.items?.length ? <div className="resolution-table-scroll"><table className="resolution-table human-review-table"><thead><tr><th>Operational Run</th><th>Resolution Run</th><th>Case</th><th>Original recommendation</th><th>Human decision</th><th>Modified recommendation</th><th>Analyst comments</th><th>Authenticated analyst</th><th>Date / time</th><th>Review ID</th><th>Context</th></tr></thead><tbody>{humanReviews.data.items.map(item=><tr key={item.review_id}><td>{item.operational_run_id}</td><td>{item.resolution_run_id}</td><td>{item.case_ref}</td><td><ActionBadge action={item.original_action}/></td><td>{item.decision}</td><td>{item.modified_action?<ActionBadge action={item.modified_action}/>: '—'}</td><td title={item.reason ?? ''}>{item.reason ?? '—'}</td><td>{item.actor}</td><td>{localDate(item.created_at)}</td><td><code>{item.review_id}</code></td><td><button className="text-btn" onClick={()=>onOpenOperationalCase?.(item.operational_run_id,item.case_ref)}>Open in Alert Management</button></td></tr>)}</tbody></table></div> : <EmptyPanel message="No human feedback has been recorded for this Resolution Run."/>}
              {(humanReviews.data?.total ?? 0) > 100 && <div className="resolution-pagination"><button className="secondary" disabled={reviewOffset===0} onClick={()=>setReviewOffset(value=>Math.max(0,value-100))}>Newer feedback</button><span>{reviewOffset+1}–{Math.min(reviewOffset+100,humanReviews.data?.total ?? 0)} of {humanReviews.data?.total ?? 0}</span><button className="secondary" disabled={reviewOffset+100>=(humanReviews.data?.total ?? 0)} onClick={()=>setReviewOffset(value=>value+100)}>Older feedback</button></div>}
            </section>
          </section>
        </>}
      </main>
      <aside className={`resolution-copilot ${copilotOpen?'open':'closed'} ${copilotExpanded?'expanded':''}`}>
        <div className="copilot-top"><div><Sparkles size={16}/><div><b>Investigator Copilot</b><small>Read-only · context is explicit</small></div></div><div className="copilot-header-actions">{copilotOpen&&<button aria-label={copilotExpanded?'Restore Copilot size':'Expand chat'} title={copilotExpanded?'Restore Copilot size':'Expand chat'} onClick={()=>setCopilotExpanded(value=>!value)}>{copilotExpanded?<Minimize2 size={16}/>:<Maximize2 size={16}/>}</button>}{copilotOpen&&<button aria-label="Collapse Copilot" title="Collapse Copilot" onClick={()=>{setCopilotExpanded(false);setCopilotOpen(false)}}><PanelRightClose size={16}/></button>}</div></div>
        {!copilotOpen && <button className="copilot-reopen" onClick={()=>setCopilotOpen(true)}><PanelRightOpen size={15}/> Open Copilot</button>}
        <div className="copilot-content" aria-hidden={!copilotOpen}>
          <details className="copilot-context"><summary>Research context · {selectedCases.length} selected · {resolutionRunId?resolutionRunId.slice(0,8):'no Resolution Run'}</summary><div className="copilot-context-body"><b>Current context</b><span>Operational {operationalRun?operationalRun.slice(0,12):'—'} · Resolution {resolutionRunId?resolutionRunId.slice(0,8):'—'}</span><span>{summary.data?.policy_profile??policy} · {summary.data?.total_cases??0} population</span><span>Filters {activeFilterCount} · selected {selectedCases.length}</span>{copilotScope==='COMPARE_GROUPS'&&<span>{groupAName} ({groupA.length}; {groupACriteria}) vs {groupBName} ({groupB.length}; {groupBCriteria})</span>}
            <label>Investigation scope<select value={copilotScope} onChange={e=>setCopilotScope(e.target.value as typeof copilotScope)}><option value="FULL_POPULATION">Full Population</option><option value="FILTERED_POPULATION" disabled={!canUseFilteredScope}>Filtered Population</option><option value="SELECTED_CASES" disabled={!selectedCases.length||selectedCases.length>20}>Selected Cases</option><option value="COMPARE_GROUPS" disabled={!groupA.length||!groupB.length||compareRefs.length>20}>Compare Groups</option></select></label>
            {copilotScope==='SELECTED_CASES'&&selectedCases.length>20&&<small className="scope-guidance">Investigator Copilot supports up to 20 selected cases per question. Reduce the selection in Recommendation Explorer; Human Review keeps its separate 50-case limit.</small>}
            {!canUseFilteredScope&&<small className="scope-guidance">Filtered Population requires active filters matching 1–20 authorized cases.</small>}
            {!selectedCases.length&&<small className="scope-guidance">Selected Cases requires selected authorized cases.</small>}
            {(!groupA.length||!groupB.length||compareRefs.length>20)&&<small className="scope-guidance">Compare Groups requires two disjoint groups whose combined scope is at most 20 cases.</small>}
          </div></details>
          {resolutionRunId&&operationalRun&&<InvestigatorWorkspace selectedRun={operationalRun} onRun={()=>{}} embedded resolutionContext={copilotContext}/>}
          {(!resolutionRunId||!operationalRun)&&<EmptyPanel message="Select an operational run and its Resolution run to activate Copilot context."/>}
          <label className="copilot-resize-label">Copilot width<input aria-label="Copilot width" type="range" min="320" max="500" value={copilotWidth} onChange={e=>setCopilotWidth(Number(e.target.value))}/><span>{copilotWidth}px</span></label>
        </div>
      </aside>
    </div>
    {reviewDialogOpen && createPortal(<div className="resolution-review-backdrop" role="presentation" onClick={event=>{event.stopPropagation();if(event.target===event.currentTarget&&!submitHumanReview.isPending)setReviewDialogOpen(false)}}>
      <section ref={reviewDialogRef} className="resolution-review-dialog" role="dialog" aria-modal="true" aria-labelledby="resolution-review-title" aria-describedby="resolution-review-description" aria-busy={submitHumanReview.isPending} tabIndex={-1}
        onClick={event=>event.stopPropagation()} onKeyDown={event=>{
          if(event.key==='Escape'&&!submitHumanReview.isPending){event.preventDefault();setReviewDialogOpen(false);return}
          if(event.key==='Tab'){
            const controls=Array.from(event.currentTarget.querySelectorAll<HTMLElement>('button:not(:disabled),select:not(:disabled),textarea:not(:disabled),input:not(:disabled),[tabindex]:not([tabindex="-1"])')).filter(node=>node.offsetParent!==null)
            if(!controls.length)return
            const first=controls[0],last=controls[controls.length-1]
            if(event.shiftKey&&document.activeElement===first){event.preventDefault();last.focus()}
            else if(!event.shiftKey&&document.activeElement===last){event.preventDefault();first.focus()}
          }
        }}>
        <header><div><span className="eyebrow">SHADOW MODE · FEEDBACK ONLY</span><h2 id="resolution-review-title">Confirm human review</h2></div><button aria-label="Close human review" onClick={()=>setReviewDialogOpen(false)}><X/></button></header>
        <p id="resolution-review-description"><b>Agent recommendation:</b> original persisted proposal. <b>Human feedback:</b> append-only review record. <b>Operational decision:</b> remains unchanged and requires Alert Management authorization separately.</p>
        {reviewCaseRefs.length===0?<div className="resolution-empty">No cases are included. Close this dialog and select cases in Recommendation Explorer.</div>:reviewPreview.isLoading?<PanelLoading/>:reviewPreview.error?<div className="resolution-error" role="alert"><InlineError error={reviewPreview.error}/><button className="secondary" onClick={()=>void reviewPreview.refetch()}>Retry preview</button></div>:<div className="resolution-review-selected"><b>Exactly {reviewCaseRefs.length} selected case(s) · included aliases:</b>{(reviewPreview.data?.items ?? []).map(item=><article key={item.case_ref} className={!item.eligible?'review-preview-ineligible':''}><header><b>{item.case_ref} · {item.operational_category}</b><button className="text-btn" disabled={submitHumanReview.isPending} onClick={()=>excludeHumanReviewCase(item.case_ref)}>Exclude</button></header><span>Original recommendation: <ActionBadge action={item.original_action}/></span><span>Review status: <span className={`review-status ${item.human_review_status.toLowerCase()}`}>{reviewStatusLabels[item.human_review_status]}</span> · {item.eligible?'Eligible to review':'Not eligible · already reviewed'}</span>{reviewPreview.data?.compact?<><p>{item.summary ?? 'No short rationale recorded.'}</p><button className="text-btn" onClick={()=>setDetailCase(current=>current===item.case_ref?'':item.case_ref)}>{detailCase===item.case_ref?'Hide evidence':'View case evidence'}</button>{detailCase===item.case_ref&&<div className="review-preview-evidence">{caseDetail.isLoading?<PanelLoading/>:caseDetail.error?<div className="resolution-error" role="alert"><InlineError error={caseDetail.error}/><button className="secondary" onClick={()=>void caseDetail.refetch()}>Retry evidence</button></div>:caseDetail.data?<RecommendationDetail item={caseDetail.data} ruleLabel={displayRule}/>:null}</div>}</>:<><p>{item.rationale?.text ?? 'No recommendation rationale recorded.'}</p><EvidenceSection title="Favorable evidence" items={item.favorable_evidence??[]}/><EvidenceSection title="Contradictory evidence" items={item.contradictory_evidence??[]}/><small>Evidence references: {[...(item.rationale?.evidence_refs??[]),...(item.favorable_evidence??[]).map(x=>x.evidence_ref),...(item.contradictory_evidence??[]).map(x=>x.evidence_ref),...(item.facts??[]).flatMap(x=>x.evidence_refs),...(item.inferences??[]).flatMap(x=>x.evidence_refs)].filter((x,i,a)=>a.indexOf(x)===i).join(', ')||'None recorded'}</small></>}{!item.eligible&&<div className="resolution-error">This case already has a persisted review and cannot be reopened.</div>}</article>)}</div>}
        <label>Human feedback<select data-review-autofocus disabled={submitHumanReview.isPending} value={reviewDecision} onChange={event=>changeReviewDecision(event.target.value as typeof reviewDecision)}><option value="ACCEPT">Accept recommendation</option><option value="MODIFY">Modify recommendation</option><option value="REJECT">Reject recommendation</option></select></label>
        {reviewDecision==='MODIFY'&&<div className="resolution-review-modifications"><b>New action for each included case</b>{(reviewPreview.data?.items??[]).map(item=><label key={item.case_ref}>{item.case_ref}<select disabled={submitHumanReview.isPending} value={reviewModifiedActions[item.case_ref]??''} onChange={event=>{setReviewModifiedActions(current=>({...current,[item.case_ref]:event.target.value as (typeof resolutionActions)[number]}));setReviewRequestId(crypto.randomUUID());submitHumanReview.reset()}}><option value="">Choose an action</option>{resolutionActions.filter(action=>action!==item.original_action).map(action=><option key={action} value={action}>{actionLabel[action]}</option>)}</select></label>)}</div>}
        <label>Analyst comments (optional)<textarea disabled={submitHumanReview.isPending} maxLength={500} value={reviewReason} onChange={event=>{setReviewReason(event.target.value);setReviewRequestId(crypto.randomUUID());submitHumanReview.reset()}} placeholder="Add an optional comment for the review history"/></label>
        {submitHumanReview.error&&<div className="resolution-error" role="alert">{submitHumanReview.error instanceof Error?submitHumanReview.error.message:'Feedback could not be recorded.'}</div>}
        <footer><button className="secondary" onClick={()=>setReviewDialogOpen(false)}>Cancel</button><button className="primary" disabled={submitHumanReview.isPending||reviewSubmittingRef.current||selectedRun?.status!=='COMPLETED'||!reviewPreview.data||reviewPreview.data.total!==reviewCaseRefs.length||reviewCaseRefs.length<1||reviewCaseRefs.length>50||reviewPreview.data.items.some(item=>!item.eligible)||(reviewDecision==='MODIFY'&&reviewPreview.data.items.some(item=>!reviewModifiedActions[item.case_ref]||item.original_action===reviewModifiedActions[item.case_ref]))} onClick={()=>{if(reviewSubmittingRef.current)return;reviewSubmittingRef.current=true;submitHumanReview.mutate()}}>{submitHumanReview.isPending?'Saving…':'Confirm and save feedback'}</button></footer>
      </section>
    </div>,document.body)}
    {!reviewDialogOpen && detailCase && caseDetail.data && <div className="resolution-detail-backdrop" onClick={()=>setDetailCase('')}><aside className="resolution-detail-drawer" onClick={event=>event.stopPropagation()}><div className="resolution-detail-head"><div><span className="eyebrow">RECOMMENDATION DETAIL</span><h2>{caseDetail.data.case_ref}</h2></div><button aria-label="Close recommendation detail" onClick={()=>setDetailCase('')}><X/></button></div><RecommendationDetail item={caseDetail.data} ruleLabel={displayRule}/></aside></div>}
    {!reviewDialogOpen && detailCase && caseDetail.isLoading && <div className="resolution-detail-loading"><PanelLoading/></div>}
  </div>
}

function Kpi({label,value,foot,filter,color='teal'}:{label:string;value?:string|number;foot?:string;filter?:()=>void;color?:string}) { return <button className={`resolution-kpi ${color}`} onClick={filter} disabled={!filter}><small>{label}</small><b>{value??'—'}</b><span>{foot??'Click to filter recommendations'}</span></button> }
function GroupEditor({name,setName,criteria,refs,target,selectedCount,assign,buildFiltered,remove,clear}:{name:string;setName:(name:string)=>void;criteria:string;refs:string[];target:'A'|'B';selectedCount:number;assign:(target:'A'|'B')=>void;buildFiltered:(target:'A'|'B')=>Promise<void>;remove:(target:'A'|'B',ref:string)=>void;clear:()=>void}) { return <section className="group-editor"><label>Group name<input aria-label={`Group ${target} name`} maxLength={40} value={name} onChange={event=>setName(event.target.value)}/></label><strong>{refs.length} cases</strong><small className="group-criteria">Criteria: {criteria}</small><div className="group-editor-actions"><button className="secondary" disabled={!selectedCount} onClick={()=>assign(target)}>Add selected to {target}</button><button className="secondary" onClick={()=>void buildFiltered(target)}>Build from filters</button><button className="text-btn" onClick={clear}><Trash2 size={13}/>Clear {target}</button></div><div className="group-members">{refs.map(ref=><span key={ref}>{ref}<button aria-label={`Remove ${ref} from group ${target}`} onClick={()=>remove(target,ref)}><X size={12}/></button></span>)}</div></section> }
function Panel({id,title,subtitle,minimized,setMinimized,children}:{id:PanelId;title:string;subtitle:string;minimized?:boolean;setMinimized:(value:boolean)=>void;children:React.ReactNode}) { return <section data-panel-id={id} className={`resolution-panel ${minimized?'minimized':''}`}><header><div><h3>{title}</h3><p>{subtitle}</p></div><div className="panel-actions"><button aria-label={minimized?'Expand panel':'Minimize panel'} onClick={()=>setMinimized(!minimized)}>{minimized?<ChevronDown size={14}/>:<Minimize2 size={14}/>}</button></div></header>{!minimized&&<div className="resolution-panel-body">{children}</div>}</section> }
function ChartLoading({loading,error,children}:{loading:boolean;error:unknown;children:React.ReactNode}) { if(loading)return <PanelLoading/>; if(error)return <InlineError error={error}/>; return <>{children}</> }
function PanelLoading(){return <div className="resolution-panel-loading"><span className="spinner"/>Loading authorized analytics…</div>}
function InlineError({error}:{error:unknown}) { return <div className="resolution-error"><AlertTriangle size={14}/>{error instanceof Error?error.message:'The analytic panel could not be loaded.'}</div> }
function WorkspaceApiError({error,featureEnabled,onRequestSignIn,onRetry}:{error:unknown;featureEnabled?:boolean;onRequestSignIn?:()=>void;onRetry:()=>void}) {
  const status = error instanceof ApiRequestError ? error.status : undefined
  const message = status === 401 ? 'Your analyst session is invalid or expired. Sign in again to reload authorized Resolution runs.'
    : status === 403 ? 'Your role does not have permission to view Resolution runs in this scope.'
      : status === 404 && featureEnabled === false ? 'Fraud Resolution is disabled in this environment.'
        : status === 404 ? 'The requested Resolution run is unavailable in this authorized scope.'
          : status === 413 ? 'The API response exceeded its configured size limit. Narrow the page or filters and retry.'
      : status === 500 ? 'Resolution service error. Your session remains active; retry after checking service health.'
        : status === 503 ? 'Resolution is temporarily unavailable. Your session remains active; retry when the service is healthy.'
              : status === 408 || (error instanceof Error && /timeout|timed out/i.test(error.message))
                ? 'The request timed out. Your session remains active; refresh to retry.'
                  : 'Resolution is temporarily unavailable. Check the API connection and retry; your session remains active.'
  return <div className="resolution-error" role="alert"><AlertTriangle size={15}/><span>{message}</span>
    {status === 401 && onRequestSignIn && <button className="secondary" onClick={onRequestSignIn}>Sign in again</button>}
    <button className="secondary" onClick={onRetry}>Retry</button>
  </div>
}
function EmptyPanel({message}:{message:string}) { return <div className="resolution-empty"><CircleHelp size={20}/><span>{message}</span></div> }
function ActionBadge({action}:{action:string}) { return <span className="resolution-action-badge" style={{'--action-color':colors[action]??'#94a3b8'} as React.CSSProperties}>{actionLabel[action]??action}</span> }
function BlockerList({title,items}:{title:string;items:Record<string,number>}) { const entries=Object.entries(items??{}); return <div className="blocker-list"><b>{title}</b>{entries.length?entries.map(([name,count])=><span key={name}>{name.replaceAll('_',' ')}<strong>{count}</strong></span>):<small>None recorded</small>}</div> }
function CompareGroup({title,group,ruleLabel=(id:string)=>id}:{title:string;group:any;ruleLabel?:(id:string)=>string}) { if(!group)return <div className="compare-group"><b>{title}</b><small>not defined</small></div>; return <div className="compare-group"><b>{title} · n={group.count}</b><span>Actions {Object.entries(group.actions??{}).map(([k,v])=>`${k.replaceAll('_',' ')} ${v}`).join(' · ')||'—'}</span><span>Rules {Object.entries(group.rule_case_frequency??{}).map(([k,v])=>`${ruleLabel(k)} ${v}`).join(' · ')||'—'}</span><span>Model median {group.model_score?.median?.toFixed?.(3)??'—'} · Rule median {group.rule_score?.median?.toFixed?.(3)??'—'}</span><span>HITL {JSON.stringify(group.human_review_distribution??{})}</span></div> }
function RecommendationDetail({item,ruleLabel=(id:string)=>id}:{item:ResolutionRecommendation;ruleLabel?:(id:string)=>string}) { const metrics=recommendationMetrics(item); return <div className="recommendation-detail-content"><div className="detail-action-grid"><span>Original category<b>{item.operational_category}</b></span><span>Priority<b>{metrics.priority}</b></span><span title="Not a calibrated probability">Model score<b>{metrics.model==null?'Unavailable':Number(metrics.model).toFixed(3)}</b></span><span title="Not a calibrated probability">Rule score<b>{metrics.rule==null?'Unavailable':Number(metrics.rule).toFixed(3)}</b></span></div><ActionBadge action={item.action}/><div className="detail-section"><h3>Decision path</h3><p><b>Deterministic:</b> {item.deterministic_action??'Not available'} · {item.deterministic_rationale?.text??'No rationale recorded'}</p><p><b>Generative proposal:</b> {item.generative_proposed_action??'None'} · {item.proposal_validation_status}</p><p><b>Final recommendation:</b> {item.action} · <span title={item.recommendation_origin}>{originLabels[item.recommendation_origin]??item.recommendation_origin}</span></p><p>{item.rationale?.text??item.abstention_reason??'No final rationale recorded'}</p></div><EvidenceSection title="Favorable evidence" items={item.favorable_evidence}/><EvidenceSection title="Contradictory evidence" items={item.contradictory_evidence}/><div className="detail-section"><h3>Facts and inferences</h3>{[...item.facts.map(x=>({kind:'Fact',...x})),...item.inferences.map(x=>({kind:'Inference',...x}))].map((x,i)=><p key={i}><b>{x.kind}:</b> {x.text} <code>{x.evidence_refs.join(', ')}</code></p>)}</div><div className="detail-section"><h3>Residual risk & blockers</h3>{item.residual_risk_signals.map((x,i)=><p key={i}>{x.text} <code>{x.evidence_refs.join(', ')}</code></p>)}{item.proposal_rejection_reasons.map(x=><span className="blocker-tag" key={x}>{explainLimitation(x)}</span>)}{!item.residual_risk_signals.length&&!item.proposal_rejection_reasons.length&&<small>No residual risks or proposal blockers recorded.</small>}</div><div className="detail-section"><h3>Rules and source availability</h3><p>Rules: {metrics.rules.map(ruleLabel).join(', ')||'No rule IDs in available evidence'}</p><small>Rule activations are risk signals; they do not establish fraud.</small><p>Available: {item.available_sources.join(', ')||'None recorded'}</p><p>Unavailable: {item.unavailable_sources.join(', ')||'None recorded'}</p>{item.information_limitations.length>0?<ul className="detail-limitation-list">{item.information_limitations.map(code=><li key={code}>{explainLimitation(code,{source:limitationSource(code,item.unavailable_sources)})}</li>)}</ul>:<p>Limitations: none recorded.</p>}<p>HITL remains required: <b>{item.human_review_still_required?'Yes':'No'}</b></p></div></div> }
function EvidenceSection({title,items}:{title:string;items:ResolutionRecommendation['favorable_evidence']}) { return <div className="detail-section"><h3>{title} · {items.length}</h3>{items.length?items.map(item=><article key={item.evidence_ref}><b>{item.source.replaceAll('_',' ')}</b><code>{item.evidence_ref}</code><p>{item.summary}</p>{item.limitations.length>0&&<ul>{item.limitations.map(code=><li key={code}>{explainLimitation(code)}</li>)}</ul>}</article>):<small>No evidence in this category.</small>}</div> }
