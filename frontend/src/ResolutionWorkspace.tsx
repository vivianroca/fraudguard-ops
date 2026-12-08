import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Activity, AlertTriangle, ArrowDown, ArrowUp, BarChart3, Check, ChevronDown, ChevronRight, CircleHelp, Columns2, Filter, LockKeyhole, Maximize2, Minimize2, PanelRightClose, PanelRightOpen, Play, RefreshCw, Search, Settings2, ShieldCheck, Sparkles, X, ArrowLeftRight, Trash2 } from 'lucide-react'
import { Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { ApiRequestError, api, type Detail, type ResolutionCapabilities, type ResolutionRecommendation, type ResolutionRecommendationPage, type ResolutionRun, type ResolutionRunOption, type ResolutionRuns, type ResolutionSummary, type Run } from './api'
import { InvestigatorWorkspace, type ResolutionInvestigationContext } from './InvestigatorWorkspace'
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
type PanelId = 'recommendations' | 'scores' | 'rules' | 'coverage' | 'blockers' | 'groups' | 'policies' | 'generative'
type WorkspaceTab = 'Overview' | 'Recommendations' | 'EDA' | 'Group Comparison' | 'Policy Simulation' | 'AI Impact'
const workspaceTabs: WorkspaceTab[] = ['Overview', 'Recommendations', 'EDA', 'Group Comparison', 'Policy Simulation', 'AI Impact']
const requiredPanelsByTab: Record<WorkspaceTab, PanelId[]> = {
  Overview: ['recommendations', 'coverage'], Recommendations: [],
  EDA: ['scores', 'rules', 'coverage', 'blockers'],
  'Group Comparison': ['groups'], 'Policy Simulation': ['policies'], 'AI Impact': ['generative'],
}
const originLabels: Record<string, string> = {
  DETERMINISTIC_ONLY: 'Deterministic', GENERATIVE_ENRICHED: 'AI Enriched',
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

function makeQuery(filters: Record<string, string | number | undefined>, offset: number, caseRefs: string[] = []) {
  const params = new URLSearchParams({ limit: '10', offset: String(offset), order_by: 'case_ref' })
  Object.entries(filters).forEach(([key, value]) => { if (value !== undefined && value !== '') params.set(key, String(value)) })
  caseRefs.forEach(ref => params.append('case_refs', ref))
  return params.toString()
}

async function fetchCandidateAliases(resolutionRunId: string, filters: Record<string, string | number | undefined>, maximum: number) {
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

export function ResolutionWorkspace({ onRun, onRequestSignIn }: { onRun: (id: string) => void; onRequestSignIn?: () => void }) {
  const qc = useQueryClient()
  const capabilities = useQuery({ queryKey: ['resolution-capabilities'], queryFn: () => api<ResolutionCapabilities>('/resolution/capabilities') })
  const ruleCatalog = useQuery({ queryKey: ['resolution-rule-catalog'], queryFn: () => api<{rules:{rule_id:string;name:string;critical:boolean}[]}>('/resolution/rule-catalog') })
  const operationalRuns = useQuery({ queryKey: ['resolution-operational-runs'], queryFn: () => api<Run[]>('/alertas?limite=100') })
  const [operationalRun, setOperationalRun] = useState('')
  const [resolutionRunId, setResolutionRunId] = useState('')
  const [resolutionRunOffset, setResolutionRunOffset] = useState(0)
  const [resolutionRunCache, setResolutionRunCache] = useState<Record<string, ResolutionRunOption>>({})
  const [policy, setPolicy] = useState<(typeof profileNames)[number]>('BALANCED')
  const [executionMode, setExecutionMode] = useState<'deterministic' | 'generative'>('deterministic')
  const [filters, setFilters] = useState({ action: '', category: '', priority: '', score_type: 'model_score',
    score_level: 'all', rule_id: '', origin: '', validation_status: '', evidence_source: '', evidence_state: '', search: '' })
  const [offset, setOffset] = useState(0)
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('Overview')
  const [edaPopulation, setEdaPopulation] = useState<'FULL_POPULATION' | 'FILTERED_POPULATION'>('FULL_POPULATION')
  const [filtersOpen, setFiltersOpen] = useState(true)
  const [selectedCases, setSelectedCases] = useState<string[]>([])
  const [groupA, setGroupA] = useState<string[]>([])
  const [groupB, setGroupB] = useState<string[]>([])
  const [groupAName, setGroupAName] = useState('Group A')
  const [groupBName, setGroupBName] = useState('Group B')
  const [groupACriteria, setGroupACriteria] = useState('Manually assigned aliases')
  const [groupBCriteria, setGroupBCriteria] = useState('Manually assigned aliases')
  const [groupError, setGroupError] = useState('')
  const [detailCase, setDetailCase] = useState('')
  const [copilotOpen, setCopilotOpen] = useState(true)
  const [copilotWidth, setCopilotWidth] = useState(370)
  const [copilotScope, setCopilotScope] = useState<'FULL_POPULATION' | 'FILTERED_POPULATION' | 'SELECTED_CASES' | 'INDIVIDUAL_CASE' | 'COMPARE_GROUPS'>('FULL_POPULATION')
  const [visiblePanels, setVisiblePanels] = useState<Record<PanelId, boolean>>(() => {
    try { const stored = localStorage.getItem('fraudguard-resolution-panels-v1'); return stored ? { ...defaultPanels, ...JSON.parse(stored) } : defaultPanels }
    catch { return defaultPanels }
  })
  const [minimized, setMinimized] = useState<Partial<Record<PanelId, boolean>>>({})
  const [maximized, setMaximized] = useState<PanelId | null>(null)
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
    rule_id: filters.rule_id, origin: filters.origin, validation_status: filters.validation_status,
    evidence_source: filters.evidence_source, evidence_state: filters.evidence_state, search: filters.search }

  const completedRuns = (operationalRuns.data ?? []).filter(item => item.estado === 'completado')
  const resolutionRuns = useQuery({
    queryKey: ['resolution-runs', operationalRun, resolutionRunOffset],
    queryFn: () => api<ResolutionRuns>(`/resolution/runs?limit=20&offset=${resolutionRunOffset}${operationalRun ? `&operational_run_id=${encodeURIComponent(operationalRun)}` : ''}`),
    enabled: capabilities.data?.enabled === true,
    refetchInterval: resolutionRunId ? 2500 : false,
  })
  const selectedRun = resolutionRunCache[resolutionRunId] ?? resolutionRuns.data?.items.find(item => item.resolution_run_id === resolutionRunId)
  const knownResolutionRuns = Object.values(resolutionRunCache).filter(item => item.operational_run_id === operationalRun)
    .sort((left, right) => String(right.started_at).localeCompare(String(left.started_at)))
  const resolutionRunTotal = resolutionRuns.data?.total ?? knownResolutionRuns.length
  const detail = useQuery({ queryKey: ['resolution-run-detail', resolutionRunId],
    queryFn: () => api<ResolutionRun>(`/resolution/runs/${resolutionRunId}`), enabled: Boolean(resolutionRunId) })
  const summary = useQuery<ResolutionSummary>({ queryKey: ['resolution-analytics', resolutionRunId, 'summary'],
    queryFn: () => api<ResolutionSummary>(`/resolution/runs/${resolutionRunId}/analytics/summary`), enabled: Boolean(resolutionRunId),
    refetchInterval: query => selectedRun?.status === 'RUNNING' || selectedRun?.status === 'CREATED' || !query.state.data ? 2500 : false })
  const analyticsScope = activeTab === 'EDA' ? edaPopulation : 'FULL_POPULATION'
  const distributionParams = new URLSearchParams({ scope: analyticsScope })
  if (analyticsScope === 'FILTERED_POPULATION') Object.entries(candidateFilters).forEach(([key, value]) => {
    if (value !== undefined && value !== '') distributionParams.set(key, String(value))
  })
  const distribution = useQuery({ queryKey: ['resolution-analytics', resolutionRunId, 'distribution', analyticsScope, candidateFilters],
    queryFn: () => api<any>(`/resolution/runs/${resolutionRunId}/analytics/distribution?${distributionParams}`), enabled: Boolean(resolutionRunId) })
  const blockers = useQuery({ queryKey: ['resolution-analytics', resolutionRunId, 'blockers', analyticsScope, candidateFilters],
    queryFn: () => api<any>(`/resolution/runs/${resolutionRunId}/analytics/blockers?${distributionParams}`), enabled: Boolean(resolutionRunId) })
  const customOverrides = useMemo(() => JSON.stringify(Object.fromEntries(Object.entries(custom).filter(([key]) => key !== 'require_positive_evidence'))), [custom])
  const policyComparison = useQuery({ queryKey: ['resolution-analytics', resolutionRunId, 'policies', policy, customOverrides],
    queryFn: () => api<any>(`/resolution/runs/${resolutionRunId}/analytics/policy-comparison?custom_overrides=${encodeURIComponent(customOverrides)}`), enabled: Boolean(resolutionRunId) })
  const generativeImpact = useQuery({ queryKey: ['resolution-analytics', resolutionRunId, 'generative-impact'],
    queryFn: () => api<any>(`/resolution/runs/${resolutionRunId}/analytics/generative-impact`), enabled: Boolean(resolutionRunId) })
  const performance = useQuery({ queryKey: ['resolution-analytics', resolutionRunId, 'performance'],
    queryFn: () => api<any>(`/resolution/runs/${resolutionRunId}/analytics/performance`), enabled: Boolean(resolutionRunId) })
  const operationalDetail = useQuery({ queryKey: ['resolution-op-detail', operationalRun],
    queryFn: () => api<Detail>(`/alertas/${operationalRun}`), enabled: Boolean(operationalRun) })
  const categoryOptions = [...new Set((operationalDetail.data?.casos ?? []).map(row => row.categoria))]
  const ruleOptions = [...new Set((operationalDetail.data?.casos ?? []).flatMap(row => row.reglas_activadas ?? []))].sort()
  const ruleName = (id: string) => ruleCatalog.data?.rules.find(rule => rule.rule_id === id)?.name ?? id
  const shortRuleName = (id: string) => ruleName(id).split(/\s+vs\.\s*/i)[0].replace(/\s*\([^)]*\)/g, '').slice(0, 34)
  const displayRule = (id: string) => `${id} - ${shortRuleName(id)}`
  const candidateQuery = useQuery({ queryKey: ['resolution-candidates', resolutionRunId, candidateFilters, offset],
    queryFn: () => api<ResolutionRecommendationPage>(`/resolution/runs/${resolutionRunId}/analytics/candidates?${makeQuery(candidateFilters, offset)}`), enabled: Boolean(resolutionRunId) })
  const filteredAliases = useQuery({ queryKey: ['resolution-filtered-aliases', resolutionRunId, candidateFilters],
    queryFn: () => fetchCandidateAliases(resolutionRunId, candidateFilters, 20),
    enabled: Boolean(resolutionRunId && copilotScope === 'FILTERED_POPULATION' && candidateQuery.data && candidateQuery.data.total > 0 && candidateQuery.data.total <= 20) })
  const caseDetail = useQuery({ queryKey: ['resolution-case-detail', resolutionRunId, detailCase],
    queryFn: () => api<ResolutionRecommendation>(`/resolution/runs/${resolutionRunId}/analytics/recommendations/${detailCase}`), enabled: Boolean(resolutionRunId && detailCase) })
  const compareUrl = useMemo(() => {
    const params = new URLSearchParams()
    groupA.forEach(ref => params.append('group_a', ref)); groupB.forEach(ref => params.append('group_b', ref))
    return `/resolution/runs/${resolutionRunId}/analytics/compare?${params.toString()}`
  }, [resolutionRunId, groupA, groupB])
  const comparison = useQuery({ queryKey: ['resolution-group-comparison', resolutionRunId, groupA, groupB],
    queryFn: () => api<any>(compareUrl), enabled: Boolean(resolutionRunId && groupA.length && groupB.length) })

  useEffect(() => { setOffset(0); setSelectedCases([]); setGroupA([]); setGroupB([]); setDetailCase(''); setResolutionRunId(''); setResolutionRunOffset(0); setResolutionRunCache({}) }, [operationalRun])
  useEffect(() => { if (resolutionRuns.data?.items) setResolutionRunCache(current => ({ ...current, ...Object.fromEntries(resolutionRuns.data!.items.map(item => [item.resolution_run_id, item])) })) }, [resolutionRuns.data])
  useEffect(() => { try { localStorage.setItem('fraudguard-resolution-panels-v1', JSON.stringify(visiblePanels)) } catch { /* keep preferences in this tab */ } }, [visiblePanels])
  useEffect(() => { onRun(operationalRun) }, [operationalRun, onRun])
  const resetFilters = () => { setFilters({ action: '', category: '', priority: '', score_type: 'model_score', score_level: 'all', rule_id: '', origin: '', validation_status: '', evidence_source: '', evidence_state: '', search: '' }); setOffset(0) }
  const activeFilterCount = Object.entries(filters).filter(([key, value]) => value && !(key === 'score_type' && filters.score_level === 'all') && !(key === 'score_level' && value === 'all')).length
  const setFilter = (key: keyof typeof filters, value: string) => { setFilters(current => ({ ...current, [key]: value })); setOffset(0) }
  const changeOperationalRun = (id: string) => { setOperationalRun(id); setResolutionRunId('') }
  const changeResolutionRun = (id: string) => {
    if (id !== resolutionRunId) { setSelectedCases([]); setGroupA([]); setGroupB([]); setGroupACriteria('Manually assigned aliases'); setGroupBCriteria('Manually assigned aliases'); setDetailCase(''); setGroupError(''); setCopilotScope('FULL_POPULATION') }
    setResolutionRunId(id)
  }
  const showPanel = (id: PanelId) => setVisiblePanels(value => ({ ...value, [id]: !value[id] }))
  const panelRequired = (id: PanelId) => requiredPanelsByTab[activeTab].includes(id)
  const changeTab = (tab: WorkspaceTab) => {
    setActiveTab(tab)
    setMaximized(null)
    setMinimized(current => Object.fromEntries(Object.entries(current).filter(([id]) => !requiredPanelsByTab[tab].includes(id as PanelId))))
  }
  const refresh = () => { void qc.invalidateQueries({ queryKey: ['resolution-runs', operationalRun] }); void qc.invalidateQueries({ queryKey: ['resolution-run-detail', resolutionRunId] }); void qc.invalidateQueries({ queryKey: ['resolution-analytics', resolutionRunId] }); void qc.invalidateQueries({ queryKey: ['resolution-candidates', resolutionRunId] }) }

  const startRun = useMutation({ mutationFn: () => api<{resolution_run_id:string;status:string}>('/resolution/runs/start', {
    method: 'POST', body: JSON.stringify({ operational_run_id: operationalRun, policy_profile: policy,
      execution_mode: executionMode, shadow_mode: true, policy_overrides: policy === 'CUSTOM' ? custom : {} }),
  }), onSuccess: result => { changeResolutionRun(result.resolution_run_id); void qc.invalidateQueries({ queryKey: ['resolution-runs', operationalRun] }) } })

  const fetchAllFilteredAliases = async () => {
    if (!resolutionRunId || !candidateQuery.data) return
    const refs = await fetchCandidateAliases(resolutionRunId, candidateFilters, 200)
    setSelectedCases(refs)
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
  const filteredPopulationSize = candidateQuery.data?.total ?? 0
  const compareRefs = [...new Set([...groupA, ...groupB])]
  const canUseFilteredScope = filteredPopulationSize > 0 && filteredPopulationSize <= 20
  const copilotCaseRefs = copilotScope === 'SELECTED_CASES' ? (selectedCases.length <= 20 ? selectedCases : [])
    : copilotScope === 'INDIVIDUAL_CASE' ? selectedCases.slice(0, 1)
      : copilotScope === 'COMPARE_GROUPS' ? (compareRefs.length <= 20 ? compareRefs : [])
        : copilotScope === 'FILTERED_POPULATION' ? (canUseFilteredScope ? (filteredAliases.data ?? []) : []) : []
  const copilotContext: ResolutionInvestigationContext = {
    resolutionRunId, scopeKey: `${copilotScope}:${operationalRun}:${resolutionRunId}:${copilotCaseRefs.join(',')}:${groupA.slice().sort().join(',')}:${groupB.slice().sort().join(',')}`,
    scopeLabel: copilotScope === 'FULL_POPULATION' ? 'Full Population' : copilotScope === 'FILTERED_POPULATION' ? `Filtered Population · ${filteredPopulationSize}` : copilotScope === 'COMPARE_GROUPS' ? `${groupAName} · ${groupA.length} vs ${groupBName} · ${groupB.length}` : `${copilotScope === 'INDIVIDUAL_CASE' ? 'Individual Case' : 'Selected Cases'} · ${copilotCaseRefs.length}`,
    caseRefs: copilotCaseRefs, allCases: copilotScope === 'FULL_POPULATION',
    ...(copilotScope === 'COMPARE_GROUPS' ? { groups: { group_a: [...groupA], group_b: [...groupB] } } : {}),
  }

  return <div className="resolution-workspace">
    <header className="resolution-global-header">
      <div className="resolution-header-title"><span className="eyebrow">FRAUD INTELLIGENCE · SHADOW MODE</span><h1>Resolution Workspace</h1><p>Explore recommendations, evidence, policy simulations and risk signals in one analytical space.</p></div>
          <div className="resolution-context-controls">
        <label>Operational Run<select aria-label="Operational run" value={operationalRun} onChange={event => changeOperationalRun(event.target.value)}><option value="">Select completed run</option>{completedRuns.map(run => <option key={run.run_id} value={run.run_id}>{run.run_id.slice(0, 12)} · {run.archivo} · {localDate(run.inicio)} · {run.n_casos} cases</option>)}</select></label>
        <label>Resolution Run<select aria-label="Resolution run" value={resolutionRunId} onChange={event => changeResolutionRun(event.target.value)} disabled={!operationalRun}><option value="">Select persisted run</option>{knownResolutionRuns.map(run => <option key={run.resolution_run_id} value={run.resolution_run_id}>{run.resolution_run_id.slice(0, 8)} · {run.status} · {localDate(run.started_at)}</option>)}</select><span className="resolution-run-pages"><button type="button" className="text-btn" disabled={!resolutionRunOffset||resolutionRuns.isFetching} onClick={() => setResolutionRunOffset(value => Math.max(0, value - 20))}>Newer</button><small>{resolutionRunTotal ? `${resolutionRunOffset + 1}–${Math.min(resolutionRunOffset + 20, resolutionRunTotal)} of ${resolutionRunTotal}` : 'No saved runs'}</small><button type="button" className="text-btn" disabled={!resolutionRuns.data||resolutionRunOffset + 20 >= resolutionRuns.data.total||resolutionRuns.isFetching} onClick={() => setResolutionRunOffset(value => value + 20)}>Older</button></span></label>
        <label>Policy<select aria-label="Policy profile" value={policy} onChange={event => setPolicy(event.target.value as typeof policy)}>{profileNames.map(item => <option key={item}>{item}</option>)}</select></label>
        <label>Mode<select aria-label="Resolution execution mode" value={executionMode} onChange={event => setExecutionMode(event.target.value as typeof executionMode)}><option value="deterministic">Deterministic</option><option value="generative" disabled={!capabilities.data?.generative_start_available}>Generative · admin only</option></select></label>
        <div className="resolution-header-actions">
          <button className="primary" disabled={!operationalRun || !capabilities.data?.deterministic_start_available || startRun.isPending || (executionMode === 'generative' && !capabilities.data?.generative_start_available)} onClick={() => startRun.mutate()}><Play size={15}/>{startRun.isPending ? 'Starting…' : 'Run Resolution'}</button>
          <button className="secondary" onClick={refresh} disabled={!resolutionRunId}><RefreshCw size={15}/>Refresh</button>
        <button className="secondary" onClick={() => { changeTab('Policy Simulation'); window.setTimeout(() => document.getElementById('resolution-customize')?.scrollIntoView({ behavior: 'smooth' }), 0) }}><Settings2 size={15}/>Customize Workspace</button>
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
    {capabilities.error && <div className="resolution-error"><AlertTriangle size={15}/>Resolution capabilities are unavailable for this session.</div>}
    {operationalRuns.error && <WorkspaceApiError error={operationalRuns.error} featureEnabled={capabilities.data?.enabled} onRequestSignIn={onRequestSignIn} onRetry={() => void operationalRuns.refetch()}/>}
    {operationalRun && resolutionRuns.error && <WorkspaceApiError error={resolutionRuns.error} featureEnabled={capabilities.data?.enabled} onRequestSignIn={onRequestSignIn} onRetry={() => void resolutionRuns.refetch()}/>}
    {selectedRun?.status === 'RUNNING' && <div className="resolution-progress"><span className="spinner"/><b>Resolution is running</b><span>{summary.data?.processed_cases ?? selectedRun.processed_cases} / {summary.data?.total_cases ?? selectedRun.eligible_cases} cases processed</span><small>Progress reflects persisted counters; no estimated percentages are shown.</small></div>}

    {activeTab === 'Overview' && <div className="resolution-kpis" aria-label="Resolution indicators">
      <Kpi label="Total cases" value={summary.data?.total_cases} foot="Full population"/>
      <Kpi label="Priority escalation" value={summary.data ? summary.data.actions?.PRIORITY_ESCALATION ?? 0 : '—'} filter={() => setFilter('action', 'PRIORITY_ESCALATION')} color="risk"/>
      <Kpi label="Continue investigation" value={summary.data ? summary.data.actions?.CONTINUE_INVESTIGATION ?? 0 : '—'} filter={() => setFilter('action', 'CONTINUE_INVESTIGATION')} color="warning"/>
      <Kpi label="Closure candidates" value={summary.data ? summary.data.actions?.CLOSURE_CANDIDATE ?? 0 : '—'} filter={() => setFilter('action', 'CLOSURE_CANDIDATE')} color="teal"/>
      <Kpi label="Abstain" value={summary.data ? summary.data.actions?.ABSTAIN ?? 0 : '—'} filter={() => setFilter('action', 'ABSTAIN')} color="muted"/>
      <Kpi label="Deterministic coverage" value={summary.data ? `${summary.data.deterministic_coverage}/${summary.data.total_cases}` : '—'} foot="Persisted recommendations"/>
      <Kpi label="Generative coverage" value={summary.data ? `${summary.data.generative_coverage}/${summary.data.total_cases}` : '—'} foot="Selected for generation, not accuracy"/>
    </div>}

    <div className="resolution-main-layout" style={{ '--copilot-width': `${copilotWidth}px` } as React.CSSProperties}>
      <main className="resolution-analysis-column" data-active-tab={activeTab}>
        <section className={`resolution-filterbar ${filtersOpen ? 'expanded' : 'collapsed'}`}>
          <div className="resolution-filter-title"><Filter size={15}/><b>Global filters</b><span>{activeFilterCount} active · {filteredPopulationSize} matching · {selectedCases.length} selected</span><button className="text-btn" onClick={() => setFiltersOpen(value => !value)}>{filtersOpen ? 'Collapse filters' : 'Expand filters'}</button><button className="text-btn" onClick={resetFilters} disabled={!activeFilterCount}>Reset filters</button></div>
          {!filtersOpen && hasFilters && <div className="active-filter-chips compact">{Object.entries(filters).filter(([key,value]) => value && !(key==='score_type'&&filters.score_level==='all') && !(key==='score_level'&&value==='all')).map(([key,value]) => <button key={key} onClick={() => setFilter(key as keyof typeof filters, key==='score_type'?'model_score':key==='score_level'?'all':'')}><X size={12}/>{key.replaceAll('_',' ')}: {key==='rule_id'?displayRule(String(value)):String(value)}</button>)}</div>}
          {filtersOpen && <div className="resolution-filter-grid">
            <label>Recommendation<select value={filters.action} onChange={e => setFilter('action', e.target.value)}><option value="">All actions</option>{Object.entries(actionLabel).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select></label>
            <label>Category<select value={filters.category} onChange={e => setFilter('category', e.target.value)}><option value="">All categories</option>{categoryOptions.map(x => <option key={x}>{x}</option>)}</select></label>
            <label>Priority<select value={filters.priority} onChange={e => setFilter('priority', e.target.value)}><option value="">All priorities</option><option>Alta</option><option>Media</option><option>Baja</option></select></label>
            <label title="Choose which persisted score is filtered. Scores are not calibrated probabilities of fraud.">Score type<select value={filters.score_type} onChange={e => setFilter('score_type', e.target.value)}><option value="model_score">Model score</option><option value="rule_score">Rule score</option></select></label>
            <label title="Exploration bands only: Low [0.00, 0.30), Medium [0.30, 0.70), High [0.70, 1.00]. Missing values are excluded from a selected band.">Score level<select value={filters.score_level} onChange={e => setFilter('score_level', e.target.value)}><option value="all">All scores</option><option value="low">Low · [0.00, 0.30)</option><option value="medium">Medium · [0.30, 0.70)</option><option value="high">High · [0.70, 1.00]</option></select></label>
            <label>Rule<select value={filters.rule_id} onChange={e => setFilter('rule_id', e.target.value)}><option value="">All rules</option>{ruleOptions.map(x => <option key={x} title={ruleName(x)} value={x}>{displayRule(x)}</option>)}</select></label>
            <label>Origin<select value={filters.origin} onChange={e => setFilter('origin', e.target.value)}><option value="">All origins</option>{Object.entries(originLabels).map(([code,label]) => <option key={code} title={code} value={code}>{label}</option>)}</select></label>
            <label>Validation<select value={filters.validation_status} onChange={e => setFilter('validation_status', e.target.value)}><option value="">All validation states</option>{['NOT_PROPOSED','ACCEPTED','REJECTED','UNAVAILABLE'].map(x => <option key={x}>{x}</option>)}</select></label>
            <label>Evidence source<select value={filters.evidence_source} onChange={e => { setFilter('evidence_source', e.target.value); if (!e.target.value) setFilter('evidence_state', '') }}><option value="">All sources</option>{['operational_case','operational_rules','risk_model','fraud_dna','fraud_network','fraud_memory','human_review','data_availability','independent_case_mitigation'].map(x => <option key={x} value={x}>{x.replaceAll('_',' ')}</option>)}</select></label>
            <label>Evidence state<select value={filters.evidence_state} onChange={e => setFilter('evidence_state', e.target.value)} disabled={!filters.evidence_source}><option value="">Any state</option><option>AVAILABLE</option><option>UNAVAILABLE</option><option>NOT_EVALUABLE</option></select></label>
            <label className="resolution-search"><Search size={14}/><input aria-label="Search recommendation aliases" placeholder="Search case alias" maxLength={80} value={filters.search} onChange={e => setFilter('search', e.target.value)}/></label>
          </div>}
          {filtersOpen && hasFilters && <div className="active-filter-chips">{Object.entries(filters).filter(([key,value]) => value && !(key==='score_type'&&filters.score_level==='all') && !(key==='score_level'&&value==='all')).map(([key,value]) => <button key={key} onClick={() => setFilter(key as keyof typeof filters, key==='score_type'?'model_score':key==='score_level'?'all':'')}><X size={12}/>{key.replaceAll('_',' ')}: {key==='rule_id'?displayRule(String(value)):key==='origin'?originLabels[String(value)]??value:String(value)}</button>)}</div>}
        </section>

        {!resolutionRunId ? <EmptyPanel message={capabilities.data?.enabled ? 'Select a persisted Resolution Run or start an authorized shadow execution.' : 'Fraud Resolution is disabled in this environment.'}/> : <>
          <div className="resolution-scope-note"><Activity size={14}/><span><b>Population scope</b> Overview KPIs and Policy Simulation use the full persisted run. EDA can use the full or filtered population; filtered statistics are recalculated by the backend from every matching persisted recommendation. The visible table page is never used as the statistical population.</span></div>
          <section id="resolution-customize" className="resolution-customize" data-tab="Policy Simulation">
            <details><summary><Settings2 size={15}/> Customize Workspace <span>Show/hide panels and configure temporary CUSTOM simulation</span></summary>
              <div className="customize-grid"><div><b>Optional Overview panels</b><div className="panel-toggle-grid">{(Object.keys(panelNames) as PanelId[]).map(id => <label key={id}><input type="checkbox" checked={visiblePanels[id] || panelRequired(id)} disabled={panelRequired(id)} onChange={() => showPanel(id)}/>{panelNames[id]}</label>)}</div><small>Core panels for each tab stay visible so saved preferences cannot leave a tab blank.</small></div>
                <div className="custom-policy"><b>Temporary CUSTOM profile</b><small>Read-only simulation controls. Mandatory positive evidence, freshness, critical-rule, contradiction and human-review gates cannot be disabled.</small><div className="custom-switches">{Object.entries(custom).map(([key,value]) => <label key={key}><span>{key.replaceAll('_',' ')}</span>{typeof value==='boolean'?<input type="checkbox" checked={value} disabled={key==='require_positive_evidence'} onChange={e=>setCustom(current=>({...current,[key]:e.target.checked}))}/>:<input type="number" value={value} step={key.includes('score')?0.01:1} min={key==='score_disagreement_delta'?0.05:key.includes('score')?0:1} max={key==='score_disagreement_delta'?0.45:key.includes('score')?0.3:10000} onChange={e=>setCustom(current=>({...current,[key]:Number(e.target.value)}))}/>}</label>)}</div><span className="mandatory-note"><LockKeyhole size={12}/> Mandatory controls remain server-enforced</span></div>
              </div>
            </details>
          </section>
          <nav className="resolution-tabs" role="tablist" aria-label="Resolution analysis sections">{workspaceTabs.map(tab => <button key={tab} type="button" role="tab" aria-selected={activeTab===tab} onClick={() => changeTab(tab)}>{tab}</button>)}</nav>
          {activeTab === 'EDA' && <div className="analysis-population-control"><label>EDA population<select aria-label="EDA population" value={edaPopulation} onChange={event => setEdaPopulation(event.target.value as typeof edaPopulation)}><option value="FULL_POPULATION">Full Population</option><option value="FILTERED_POPULATION">Filtered Population</option></select></label><span>{distribution.data?.population_cases ?? '—'} cases · {activeFilterCount ? `${activeFilterCount} active filter(s)` : 'no active filters; filtered equals full population'}</span></div>}
          {maximized && <div className="maximize-banner">Expanded analysis: {panelNames[maximized]} <button onClick={() => setMaximized(null)}><Minimize2 size={14}/> Restore panels</button></div>}
          <div className={`resolution-panels ${maximized ? 'has-maximized' : ''}`}>
            {(visiblePanels.recommendations || panelRequired('recommendations')) && (!maximized || maximized==='recommendations') && <Panel id="recommendations" title={panelNames.recommendations} subtitle="Persisted final actions · click a segment to filter cases" minimized={minimized.recommendations} setMinimized={value=>setMinimized(v=>({...v,recommendations:value}))} maximized={maximized==='recommendations'} toggleMaximize={()=>setMaximized(maximized==='recommendations'?null:'recommendations')}><div className="resolution-donut-area">{summary.isLoading?<PanelLoading/>:actionData.length?<><div className="resolution-donut"><ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={actionData} dataKey="value" nameKey="label" innerRadius="62%" outerRadius="86%" paddingAngle={2} onClick={(entry:any)=>entry?.name&&setFilter('action',entry.name)}>{actionData.map(entry=><Cell key={entry.name} fill={entry.color}/>)}</Pie><Tooltip/></PieChart></ResponsiveContainer><b>{summary.data?.total_cases ?? '—'}</b><small>cases</small></div><div className="action-summary-list">{actionData.map(item=><button key={item.name} onClick={()=>setFilter('action',item.name)}><i style={{background:item.color}}/><span>{item.label}</span><b>{item.value}</b><small>{formatPct(item.value,summary.data?.total_cases??0)}</small></button>)}</div></>:<EmptyPanel message="No recommendation distribution is available."/>}</div></Panel>}
            {(visiblePanels.scores || panelRequired("scores")) && (!maximized || maximized==='scores') && <Panel id="scores" title={panelNames.scores} subtitle="Backend model score histogram by persisted recommendation · not calibrated probabilities" minimized={minimized.scores} setMinimized={value=>setMinimized(v=>({...v,scores:value}))} maximized={maximized==='scores'} toggleMaximize={()=>setMaximized(maximized==='scores'?null:'scores')}><ChartLoading loading={distribution.isLoading} error={distribution.error}>{scoreHistogram.length&&<div className="resolution-chart"><ResponsiveContainer width="100%" height="100%"><BarChart data={scoreHistogram}><CartesianGrid stroke="#263449" vertical={false}/><XAxis dataKey="bin" tick={{fill:'#94a3b8',fontSize:9}}/><YAxis tick={{fill:'#94a3b8',fontSize:9}}/><Tooltip/><Legend/>{Object.keys(distribution.data?.scores_by_action??{}).map(action=><Bar key={action} dataKey={action} stackId="scores" fill={colors[action]??'#8b5cf6'} onClick={()=>setFilter('action',action)}/>)}</BarChart></ResponsiveContainer></div>}<div className="quantile-grid">{Object.entries(distribution.data?.scores_by_action??{}).map(([action,stats]:any)=><button key={action} onClick={()=>setFilter('action',action)}><b style={{color:colors[action]}}>{actionLabel[action]??action}</b><span>Mean {stats.mean?.toFixed?.(3)??'—'} · median {stats.median?.toFixed?.(3)??'—'}</span><small>Q1 {stats.q1?.toFixed?.(3)??'—'} · Q3 {stats.q3?.toFixed?.(3)??'—'} · IQR {stats.iqr?.toFixed?.(3)??'—'} · n={stats.available}, missing {stats.missing}</small></button>)}</div></ChartLoading></Panel>}
            {(visiblePanels.rules || panelRequired("rules")) && (!maximized || maximized==='rules') && <Panel id="rules" title={panelNames.rules} subtitle={`Rule occurrence per case · denominator ${distribution.data?.population_cases??summary.data?.total_cases??'—'}`} minimized={minimized.rules} setMinimized={value=>setMinimized(v=>({...v,rules:value}))} maximized={maximized==='rules'} toggleMaximize={()=>setMaximized(maximized==='rules'?null:'rules')}><ChartLoading loading={distribution.isLoading} error={distribution.error}>{ruleData.length?<div className="resolution-chart"><ResponsiveContainer width="100%" height="100%"><BarChart data={ruleData.slice(0,12)} layout="vertical" margin={{left:8,right:14}}><CartesianGrid stroke="#263449" horizontal={false}/><XAxis type="number" tick={{fill:'#94a3b8',fontSize:9}}/><YAxis dataKey="display" type="category" width={180} tick={{fill:'#c4cedc',fontSize:9}}/><Tooltip/><Bar dataKey="count" fill="#8b5cf6" radius={[0,4,4,0]} onClick={(entry:any)=>setFilter('rule_id',String(entry?.payload?.rule??''))}/></BarChart></ResponsiveContainer></div>:<EmptyPanel message="No rule evidence is present in persisted recommendations."/>}<div className="cooccurrence-list"><b>Rule co-occurrence</b>{Object.entries(distribution.data?.rule_cooccurrence_case_frequency??{}).slice(0,8).map(([pair,count])=><span key={pair} title={pair}>{pair.split('+').map(id=>displayRule(id)).join(' + ')} <b>{count as number}</b></span>)}{!Object.keys(distribution.data?.rule_cooccurrence_case_frequency??{}).length&&<small>No co-occurring rules were recorded.</small>}</div></ChartLoading></Panel>}
            {(visiblePanels.coverage || panelRequired("coverage")) && (!maximized || maximized==='coverage') && <Panel id="coverage" title={panelNames.coverage} subtitle="Recommendation case coverage by evidence source; unavailable is not a negative finding" minimized={minimized.coverage} setMinimized={value=>setMinimized(v=>({...v,coverage:value}))} maximized={maximized==='coverage'} toggleMaximize={()=>setMaximized(maximized==='coverage'?null:'coverage')}><ChartLoading loading={distribution.isLoading} error={distribution.error}>{sourceData.length?<div className="resolution-chart compact"><ResponsiveContainer width="100%" height="100%"><BarChart data={sourceData} layout="vertical" margin={{left:10,right:12}}><CartesianGrid stroke="#263449" horizontal={false}/><XAxis type="number" tick={{fill:'#94a3b8',fontSize:9}}/><YAxis dataKey="source" type="category" width={130} tick={{fill:'#c4cedc',fontSize:9}}/><Tooltip/><Bar dataKey="count" fill="#2dd4bf" radius={[0,4,4,0]}/></BarChart></ResponsiveContainer></div>:<EmptyPanel message="Evidence source coverage is not available."/>}<p className="coverage-foot">{Object.entries(distribution.data?.evidence_source_counts??{}).map(([source,count])=>`${source.replaceAll('_',' ')} ${count as number}`).join(' · ')}</p><small>DNA/Network/Fraud Memory counts appear only when compatible evidence is persisted; missing sources are not imputed.</small></ChartLoading></Panel>}
            {(visiblePanels.blockers || panelRequired("blockers")) && (!maximized || maximized==='blockers') && <Panel id="blockers" title={panelNames.blockers} subtitle="Separate evidence gaps, proposal rejection and residual risk" minimized={minimized.blockers} setMinimized={value=>setMinimized(v=>({...v,blockers:value}))} maximized={maximized==='blockers'} toggleMaximize={()=>setMaximized(maximized==='blockers'?null:'blockers')}><ChartLoading loading={blockers.isLoading} error={blockers.error}>{blockers.data?<div className="blocker-columns"><BlockerList title="Proposal rejection" items={blockers.data.proposal_rejection_frequencies}/><BlockerList title="Information gaps" items={blockers.data.information_limitation_frequencies}/><BlockerList title="Residual risk signals" items={blockers.data.residual_risk_frequencies}/><BlockerList title="Rule evidence" items={blockers.data.rule_evidence_frequency}/></div>:<EmptyPanel message="No blocker summary is available."/>}<small>{blockers.data?.interpretation}</small></ChartLoading></Panel>}
            {(visiblePanels.groups || panelRequired("groups")) && (!maximized || maximized==='groups') && <Panel id="groups" title={panelNames.groups} subtitle="Build disjoint groups from selected aliases; all calculations run in the backend" minimized={minimized.groups} setMinimized={value=>setMinimized(v=>({...v,groups:value}))} maximized={maximized==='groups'} toggleMaximize={()=>setMaximized(maximized==='groups'?null:'groups')}><div className="group-tools"><span>{groupAName}: {groupA.length} · {groupBName}: {groupB.length}</span><button className="secondary" onClick={()=>{setGroupA(groupB);setGroupB(groupA);setGroupACriteria(groupBCriteria);setGroupBCriteria(groupACriteria);setGroupError('')}} disabled={!groupA.length&&!groupB.length}><ArrowLeftRight size={14}/>Swap groups</button><button className="secondary" onClick={()=>void buildComplement()} disabled={!groupA.length}><Columns2 size={14}/>B = population minus A</button></div>{groupError&&<div className="resolution-error" role="alert">{groupError}</div>}<div className="group-builder"><GroupEditor name={groupAName} setName={setGroupAName} criteria={groupACriteria} refs={groupA} target="A" selectedCount={selectedCases.length} assign={assignSelectedGroup} buildFiltered={buildGroupFromFilters} remove={removeGroupMember} clear={()=>{setGroupA([]);setGroupACriteria('Manually assigned aliases')}}/><GroupEditor name={groupBName} setName={setGroupBName} criteria={groupBCriteria} refs={groupB} target="B" selectedCount={selectedCases.length} assign={assignSelectedGroup} buildFiltered={buildGroupFromFilters} remove={removeGroupMember} clear={()=>{setGroupB([]);setGroupBCriteria('Manually assigned aliases')}}/></div><section className="group-case-explorer" aria-label="Available cases for group comparison">
          <header><div><b>Available cases</b><small>{candidateQuery.data?.total ?? 0} matching · page {Math.floor(offset / 10) + 1}</small></div>
            <button className="secondary" onClick={() => void fetchAllFilteredAliases()} disabled={!candidateQuery.data?.total || candidateQuery.data.total > 200}><Check size={13}/>Select all filtered</button>
            <button className="secondary" onClick={() => setSelectedCases([])} disabled={!selectedCases.length}>Clear selection</button>
            <button className="secondary" onClick={() => assignSelectedGroup('A')} disabled={!selectedCases.length}>Add selected → A</button>
            <button className="secondary" onClick={() => assignSelectedGroup('B')} disabled={!selectedCases.length}>Add selected → B</button>
            <span>{selectedCases.length} selected</span></header>
          {candidateQuery.isLoading ? <PanelLoading/> : candidateQuery.error ? <InlineError error={candidateQuery.error}/> : <div className="group-case-rows">{(candidateQuery.data?.items ?? []).map(row => <div className="group-case-row" key={row.case_ref}>
            <label><input aria-label={`Select ${row.case_ref}`} type="checkbox" checked={selectedCases.includes(row.case_ref)} disabled={!selectedCases.includes(row.case_ref) && selectedCases.length >= 200}
              onChange={() => setSelectedCases(current => current.includes(row.case_ref) ? current.filter(ref => ref !== row.case_ref) : [...current, row.case_ref])}/>
              <b>{row.case_ref}</b><ActionBadge action={row.action}/><small>{row.operational_category} · {row.priority ?? 'priority unavailable'} · Model {row.model_score == null ? '—' : Number(row.model_score).toFixed(3)} · Rule {row.rule_score == null ? '—' : Number(row.rule_score).toFixed(3)}</small></label>
            <button className="text-btn" onClick={() => setDetailCase(row.case_ref)}>Evidence</button>
          </div>)}</div>}
          <div className="resolution-pagination"><span>Groups contain authorized cases from this Resolution Run; analysis uses backend statistics.</span>
            <button className="secondary" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 10))}>Previous</button>
            <button className="secondary" disabled={!candidateQuery.data || offset + 10 >= candidateQuery.data.total} onClick={() => setOffset(offset + 10)}>Next</button></div>
        </section>{comparison.isLoading?<PanelLoading/>:comparison.error?<InlineError error={comparison.error}/>:comparison.data?<div className="compare-results"><CompareGroup title={groupAName} group={comparison.data.group_a} ruleLabel={displayRule}/><CompareGroup title={groupBName} group={comparison.data.group_b} ruleLabel={displayRule}/><small>{comparison.data.limitations?.join(' ')}</small></div>:<EmptyPanel message="Assign cases to disjoint groups A and B to compare them."/>}</Panel>}
            {(visiblePanels.policies || panelRequired("policies")) && (!maximized || maximized==='policies') && <Panel id="policies" title={panelNames.policies} subtitle="Read-only simulation against the same authorized snapshot" minimized={minimized.policies} setMinimized={value=>setMinimized(v=>({...v,policies:value}))} maximized={maximized==='policies'} toggleMaximize={()=>setMaximized(maximized==='policies'?null:'policies')}><ChartLoading loading={policyComparison.isLoading} error={policyComparison.error}>{Object.keys(policies).length?<><div className="resolution-chart policy-chart"><ResponsiveContainer width="100%" height="100%"><BarChart data={profileNames.map(name=>({profile:name,...(policies[name]?.counts??{})}))}><CartesianGrid stroke="#263449" vertical={false}/><XAxis dataKey="profile" tick={{fill:'#94a3b8',fontSize:9}}/><YAxis tick={{fill:'#94a3b8',fontSize:9}}/><Tooltip/><Legend/>{Object.keys(actionLabel).map(action=><Bar key={action} dataKey={action} stackId="policies" fill={colors[action]} />)}</BarChart></ResponsiveContainer></div><div className="policy-cards">{profileNames.map(name=>{const item=policies[name];return item&&<div key={name}><b>{name}</b><span>{item.counts.CLOSURE_CANDIDATE??0} closure · {item.counts.CONTINUE_INVESTIGATION??0} continue</span><small>{Object.entries(item.decision_reason_counts??{}).map(([reason,count])=>`${reason.replaceAll('_',' ')} ${count}`).join(' · ')}</small><small>{item.changed_cases_count??0} cases changed vs STRICT · human confirmation {item.human_confirmation_still_required}</small><small>Transition matrix {Object.entries(item.transitions_vs_strict??{}).map(([pair,count])=>`${pair.replace('->',' → ')}: ${count}`).join(' · ')}</small><small>Blocker deltas {Object.entries(item.blocker_deltas_vs_strict??{}).map(([code,count])=>`${code.replaceAll('_',' ')} ${Number(count)>0?'+':''}${count}`).join(' · ')||'none'} · active conditions {Object.entries(item.effective_conditions??{}).filter(([,value])=>value).map(([key])=>key.replaceAll('_',' ')).join(', ')||'none'}</small><small>Thresholds: {Object.entries(item.effective_thresholds??{}).map(([key,value])=>`${key.replaceAll('_',' ')} ${value}`).join(' · ')}</small></div>})}</div><div className="policy-note"><ShieldCheck size={14}/> Simulation is temporary. Persisted recommendations and operational decisions do not change.</div></>:<EmptyPanel message="Policy comparison requires a compatible source snapshot."/>}</ChartLoading></Panel>}
            {(visiblePanels.generative || panelRequired("generative")) && (!maximized || maximized==='generative') && <Panel id="generative" title={panelNames.generative} subtitle="Persisted generative stage coverage, not model quality" minimized={minimized.generative} setMinimized={value=>setMinimized(v=>({...v,generative:value}))} maximized={maximized==='generative'} toggleMaximize={()=>setMaximized(maximized==='generative'?null:'generative')}><ChartLoading loading={generativeImpact.isLoading||performance.isLoading} error={generativeImpact.error||performance.error}>{generativeImpact.data&&<div className="generative-grid">{[['Selected',generativeImpact.data.generative_cases],['Accepted',generativeImpact.data.accepted],['Rejected',generativeImpact.data.rejected],['Unavailable',generativeImpact.data.unavailable],['Action changed',generativeImpact.data.actions_changed],['Enriched',generativeImpact.data.explanations_enriched],['New evidence refs',generativeImpact.data.new_evidence_refs],['HTTP calls',performance.data?.http_requests??'—']].map(([label,value])=><div key={String(label)}><small>{label}</small><b>{value}</b></div>)}</div>}<div className="generative-telemetry"><span>Input / output tokens: {performance.data?.input_tokens??'Unavailable'} / {performance.data?.output_tokens??'Unavailable'}</span><span>Cost: {performance.data?.cost_usd==null?'Unavailable':`$${Number(performance.data.cost_usd).toFixed(4)}`}</span><span>Tools: {performance.data?.tool_calls??'Unavailable'}</span><span>Status: {performance.data?.status??'—'}</span></div><small>Reported missing telemetry remains unavailable, not zero.</small></ChartLoading></Panel>}
          </div>

          <section className="resolution-recommendations card">
            <div className="card-head"><div><h3>Recommendation Explorer</h3><p>{candidateQuery.data?.total ?? 0} cases match filters · selection persists across pages · table is paginated by API</p></div><div className="explorer-actions"><button className="secondary" onClick={() => void fetchAllFilteredAliases()} disabled={!candidateQuery.data?.total||candidateQuery.data.total>200}><Check size={14}/>Select all filtered</button><button className="secondary" onClick={() => setSelectedCases([])} disabled={!selectedCases.length}>Clear selection</button><button className="secondary" onClick={() => assignSelectedGroup('A')} disabled={!selectedCases.length}>Add selected → A</button><button className="secondary" onClick={() => assignSelectedGroup('B')} disabled={!selectedCases.length}>Add selected → B</button><span>{selectedCases.length} selected</span></div></div>
            {candidateQuery.isLoading?<PanelLoading/>:candidateQuery.error?<InlineError error={candidateQuery.error}/>:<div className="resolution-table-scroll"><table className="resolution-table"><thead><tr><th>Select</th><th>Case alias</th><th>Original category</th><th>Priority</th><th title="Persisted model score; not a calibrated probability">Model Score</th><th title="Persisted rule score; not a calibrated probability">Rule Score</th><th>Deterministic</th><th>Generative proposal</th><th>Final action</th><th title="Experimental recommendation origin, not an operational decision">Origin</th><th title="Structured proposal validation result">Validation</th><th title="Persisted residual risk signals">Residual risk</th><th title="Human review remains an operational requirement">HITL</th></tr></thead><tbody>{(candidateQuery.data?.items??[]).map(row=>{const values=recommendationMetrics(row);return <tr key={row.case_ref} className={detailCase===row.case_ref?'active-case-row':''} onClick={()=>setDetailCase(row.case_ref)}><td><input aria-label={`Select ${row.case_ref}`} type="checkbox" checked={selectedCases.includes(row.case_ref)} onClick={event=>event.stopPropagation()} onChange={()=>setSelectedCases(current=>current.includes(row.case_ref)?current.filter(x=>x!==row.case_ref):current.length<200?[...current,row.case_ref]:current)}/></td><td><button className="alias-button" onClick={event=>{event.stopPropagation();setDetailCase(row.case_ref)}}>{row.case_ref}</button></td><td>{values.category}</td><td>{values.priority}</td><td>{values.model==null?'—':Number(values.model).toFixed(3)}</td><td>{values.rule==null?'—':Number(values.rule).toFixed(3)}</td><td>{row.deterministic_action??'—'}</td><td>{row.generative_proposed_action??'—'}</td><td><ActionBadge action={row.action}/></td><td title={row.recommendation_origin}>{originLabels[row.recommendation_origin]??row.recommendation_origin}</td><td title="Validation status">{row.proposal_validation_status}</td><td title="Residual risk is not a fraud confirmation">{row.residual_risk_codes.length?row.residual_risk_codes.join('; '):'—'}</td><td title="Operational human review is unchanged">{row.human_review_still_required?'Required':''}</td></tr>})}</tbody></table>{!candidateQuery.data?.items.length&&<EmptyPanel message="No recommendations match the current filters."/>}</div>}
            <div className="resolution-pagination"><span>Page {Math.floor(offset/10)+1} · {candidateQuery.data?.total??0} rows</span><button className="secondary" disabled={offset===0} onClick={()=>setOffset(Math.max(0,offset-10))}><ArrowDown size={13}/>Previous</button><button className="secondary" disabled={!candidateQuery.data||offset+10>=candidateQuery.data.total} onClick={()=>setOffset(offset+10)}>Next<ArrowUp size={13}/></button></div>
          </section>
        </>}
      </main>
      <aside className={`resolution-copilot ${copilotOpen?'open':'closed'}`}>
        <div className="copilot-top"><div><Sparkles size={16}/><div><b>Investigator Copilot</b><small>Read-only · context is explicit</small></div></div><div><button aria-label="Collapse Copilot" onClick={()=>setCopilotOpen(false)}><PanelRightClose size={16}/></button></div></div>
        {!copilotOpen && <button className="copilot-reopen" onClick={()=>setCopilotOpen(true)}><PanelRightOpen size={15}/> Open Copilot</button>}
        <div className="copilot-content" aria-hidden={!copilotOpen}>
          <div className="copilot-context"><b>Current context</b><span>Operational {operationalRun?operationalRun.slice(0,12):'—'} · Resolution {resolutionRunId?resolutionRunId.slice(0,8):'—'}</span><span>{summary.data?.policy_profile??policy} · {summary.data?.total_cases??0} population</span><span>Filters {activeFilterCount} · selected {selectedCases.length}</span>{copilotScope==='COMPARE_GROUPS'&&<span>{groupAName} ({groupA.length}; {groupACriteria}) vs {groupBName} ({groupB.length}; {groupBCriteria})</span>}
            <label>Investigation scope<select value={copilotScope} onChange={e=>setCopilotScope(e.target.value as typeof copilotScope)}><option value="FULL_POPULATION">Full Population</option><option value="FILTERED_POPULATION" disabled={!canUseFilteredScope}>Filtered Population</option><option value="SELECTED_CASES" disabled={!selectedCases.length||selectedCases.length>20}>Selected Cases</option><option value="INDIVIDUAL_CASE" disabled={!selectedCases.length}>Individual Case</option><option value="COMPARE_GROUPS" disabled={!groupA.length||!groupB.length||compareRefs.length>20}>Compare Groups</option></select></label>
            {!canUseFilteredScope&&<small className="scope-guidance">Filtered Population requires active filters matching 1–20 authorized cases.</small>}
            {!selectedCases.length&&<small className="scope-guidance">Selected Cases and Individual Case require selected authorized cases.</small>}
            {(!groupA.length||!groupB.length||compareRefs.length>20)&&<small className="scope-guidance">Compare Groups requires two disjoint groups whose combined scope is at most 20 cases.</small>}
          </div>
          {resolutionRunId&&operationalRun&&<InvestigatorWorkspace selectedRun={operationalRun} onRun={()=>{}} embedded resolutionContext={copilotContext}/>}
          {(!resolutionRunId||!operationalRun)&&<EmptyPanel message="Select an operational run and its Resolution run to activate Copilot context."/>}
          <label className="copilot-resize-label">Copilot width<input aria-label="Copilot width" type="range" min="320" max="500" value={copilotWidth} onChange={e=>setCopilotWidth(Number(e.target.value))}/><span>{copilotWidth}px</span></label>
        </div>
      </aside>
    </div>
    {detailCase && caseDetail.data && <div className="resolution-detail-backdrop" onClick={()=>setDetailCase('')}><aside className="resolution-detail-drawer" onClick={event=>event.stopPropagation()}><div className="resolution-detail-head"><div><span className="eyebrow">RECOMMENDATION DETAIL</span><h2>{caseDetail.data.case_ref}</h2></div><button aria-label="Close recommendation detail" onClick={()=>setDetailCase('')}><X/></button></div><RecommendationDetail item={caseDetail.data} ruleLabel={displayRule}/></aside></div>}
    {detailCase && caseDetail.isLoading && <div className="resolution-detail-loading"><PanelLoading/></div>}
  </div>
}

function Kpi({label,value,foot,filter,color='teal'}:{label:string;value?:string|number;foot?:string;filter?:()=>void;color?:string}) { return <button className={`resolution-kpi ${color}`} onClick={filter} disabled={!filter}><small>{label}</small><b>{value??'—'}</b><span>{foot??'Click to filter recommendations'}</span></button> }
function GroupEditor({name,setName,criteria,refs,target,selectedCount,assign,buildFiltered,remove,clear}:{name:string;setName:(name:string)=>void;criteria:string;refs:string[];target:'A'|'B';selectedCount:number;assign:(target:'A'|'B')=>void;buildFiltered:(target:'A'|'B')=>Promise<void>;remove:(target:'A'|'B',ref:string)=>void;clear:()=>void}) { return <section className="group-editor"><label>Group name<input aria-label={`Group ${target} name`} maxLength={40} value={name} onChange={event=>setName(event.target.value)}/></label><strong>{refs.length} cases</strong><small className="group-criteria">Criteria: {criteria}</small><div className="group-editor-actions"><button className="secondary" disabled={!selectedCount} onClick={()=>assign(target)}>Add selected to {target}</button><button className="secondary" onClick={()=>void buildFiltered(target)}>Build from filters</button><button className="text-btn" onClick={clear}><Trash2 size={13}/>Clear {target}</button></div><div className="group-members">{refs.map(ref=><span key={ref}>{ref}<button aria-label={`Remove ${ref} from group ${target}`} onClick={()=>remove(target,ref)}><X size={12}/></button></span>)}</div></section> }
function Panel({id,title,subtitle,minimized,setMinimized,maximized,toggleMaximize,children}:{id:PanelId;title:string;subtitle:string;minimized?:boolean;setMinimized:(value:boolean)=>void;maximized:boolean;toggleMaximize:()=>void;children:React.ReactNode}) { return <section data-panel-id={id} className={`resolution-panel ${minimized?'minimized':''} ${maximized?'maximized':''}`}><header><div><h3>{title}</h3><p>{subtitle}</p></div><div className="panel-actions"><button aria-label={minimized?'Expand panel':'Minimize panel'} onClick={()=>setMinimized(!minimized)}>{minimized?<ChevronDown size={14}/>:<Minimize2 size={14}/>}</button><button aria-label={maximized?'Restore panel':'Maximize panel'} onClick={toggleMaximize}>{maximized?<Minimize2 size={14}/>:<Maximize2 size={14}/>}</button></div></header>{!minimized&&<div className="resolution-panel-body">{children}</div>}</section> }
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
function RecommendationDetail({item,ruleLabel=(id:string)=>id}:{item:ResolutionRecommendation;ruleLabel?:(id:string)=>string}) { const metrics=recommendationMetrics(item); return <div className="recommendation-detail-content"><div className="detail-action-grid"><span>Original category<b>{item.operational_category}</b></span><span>Priority<b>{metrics.priority}</b></span><span title="Not a calibrated probability">Model score<b>{metrics.model==null?'Unavailable':Number(metrics.model).toFixed(3)}</b></span><span title="Not a calibrated probability">Rule score<b>{metrics.rule==null?'Unavailable':Number(metrics.rule).toFixed(3)}</b></span></div><ActionBadge action={item.action}/><div className="detail-section"><h3>Decision path</h3><p><b>Deterministic:</b> {item.deterministic_action??'Not available'} · {item.deterministic_rationale?.text??'No rationale recorded'}</p><p><b>Generative proposal:</b> {item.generative_proposed_action??'None'} · {item.proposal_validation_status}</p><p><b>Final recommendation:</b> {item.action} · <span title={item.recommendation_origin}>{originLabels[item.recommendation_origin]??item.recommendation_origin}</span></p><p>{item.rationale?.text??item.abstention_reason??'No final rationale recorded'}</p></div><EvidenceSection title="Favorable evidence" items={item.favorable_evidence}/><EvidenceSection title="Contradictory evidence" items={item.contradictory_evidence}/><div className="detail-section"><h3>Facts and inferences</h3>{[...item.facts.map(x=>({kind:'Fact',...x})),...item.inferences.map(x=>({kind:'Inference',...x}))].map((x,i)=><p key={i}><b>{x.kind}:</b> {x.text} <code>{x.evidence_refs.join(', ')}</code></p>)}</div><div className="detail-section"><h3>Residual risk & blockers</h3>{item.residual_risk_signals.map((x,i)=><p key={i}>{x.text} <code>{x.evidence_refs.join(', ')}</code></p>)}{item.proposal_rejection_reasons.map(x=><span className="blocker-tag" key={x}>{x}</span>)}{!item.residual_risk_signals.length&&!item.proposal_rejection_reasons.length&&<small>No residual risks or proposal blockers recorded.</small>}</div><div className="detail-section"><h3>Rules and source availability</h3><p>Rules: {metrics.rules.map(ruleLabel).join(', ')||'No rule IDs in available evidence'}</p><p>Available: {item.available_sources.join(', ')||'None recorded'}</p><p>Unavailable: {item.unavailable_sources.join(', ')||'None recorded'}</p><p>Limitations: {item.information_limitations.join(', ')||'None recorded'}</p><p>HITL remains required: <b>{item.human_review_still_required?'Yes':'No'}</b></p></div></div> }
function EvidenceSection({title,items}:{title:string;items:ResolutionRecommendation['favorable_evidence']}) { return <div className="detail-section"><h3>{title} · {items.length}</h3>{items.length?items.map(item=><article key={item.evidence_ref}><b>{item.source.replaceAll('_',' ')}</b><code>{item.evidence_ref}</code><p>{item.summary}</p><small>{item.limitations.join(' · ')}</small></article>):<small>No evidence in this category.</small>}</div> }
