import { useEffect, useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { BrainCircuit, FileDown, Maximize2, Minimize2, Search, Send, Sparkles } from 'lucide-react'
import { api, type Detail, type InvestigationAvailability, type InvestigationResponse, type Run } from './api'
import { buildInvestigatorHtml, downloadInvestigatorHtml, investigatorExportFilename, type ExportMessage, type InvestigatorExportAudit } from './investigatorHtmlExport'
import { explainLimitation, officialRuleLabel } from './explanations'
import { filterInvestigatorPopulation, investigatorRuleCounts, investigatorScore, investigatorScoreBins } from './investigatorAnalytics'
import './investigator.css'
import './investigator-c4.css'
import './investigator-export.css'

type Message = ExportMessage
type BudgetState = { session_budget_usd: number; session_spent_usd: number; session_reserved_usd: number; session_remaining_usd: number }
export type ResolutionInvestigationContext = { resolutionRunId: string; scopeKey: string; scopeLabel: string; caseRefs: string[]; allCases: boolean; groups?: { group_a: string[]; group_b: string[] } }
const localDate = (value?: string) => value ? new Date(value).toLocaleString() : 'Date unavailable'
const runLabel = (run: Run, duplicateNo: number, duplicateCount: number) =>
  `${run.dataset?.display_name ?? run.run_id} · ${run.archivo || 'unknown file'} · ${localDate(run.inicio)} · ${run.n_casos ?? 0} cases${duplicateCount > 1 ? ` · repeat ${duplicateNo}/${duplicateCount}` : ''}`

export function InvestigatorWorkspace({ selectedRun, onRun, embedded = false, resolutionContext }: {
  selectedRun: string; onRun: (id: string) => void; embedded?: boolean; resolutionContext?: ResolutionInvestigationContext
}) {
  const runs = useQuery({ queryKey: ['investigator-runs'], queryFn: () => api<Run[]>('/alertas?limite=100') })
  const ruleCatalog = useQuery({ queryKey: ['investigator-rule-catalog'], queryFn: () => api<{rules:Array<{rule_id:string;name:string}>}>('/resolution/rule-catalog') })
  const budget = useQuery({ queryKey: ['investigator-budget'], queryFn: () => api<BudgetState>('/investigations/budget'), refetchInterval: 30_000 })
  const [run, setRun] = useState(selectedRun)
  const [runSearch, setRunSearch] = useState('')
  const [selectionOpen, setSelectionOpen] = useState(true)
  const [selectedCases, setSelectedCases] = useState<string[]>(resolutionContext?.caseRefs ?? [])
  const [allCases, setAllCases] = useState(Boolean(resolutionContext?.allCases))
  const [excludedCases, setExcludedCases] = useState<string[]>([])
  const [caseSearch, setCaseSearch] = useState('')
  const [categoryFilter, setCategoryFilter] = useState('ALL')
  const [priorityFilter, setPriorityFilter] = useState('ALL')
  const [hitlFilter, setHitlFilter] = useState('ALL')
  const [scoreMin, setScoreMin] = useState('')
  const [scoreMax, setScoreMax] = useState('')
  const [ruleFilter, setRuleFilter] = useState('ALL')
  const [ruleCountFilter, setRuleCountFilter] = useState('ALL')
  const [amountMin, setAmountMin] = useState('')
  const [amountMax, setAmountMax] = useState('')
  const [filtersOpen, setFiltersOpen] = useState(true)
  const [caseOrder, setCaseOrder] = useState<'priority'|'score'|'amount'>('priority')
  const [workspaceTab, setWorkspaceTab] = useState<'overview'|'behavioral'|'network'|'evidence'>('overview')
  const [analyticsCollapsed, setAnalyticsCollapsed] = useState(false)
  const [chatOpen, setChatOpen] = useState(true)
  const [question, setQuestion] = useState('')
  const [sending, setSending] = useState(false)
  const [exporting, setExporting] = useState(false)
  const [exportError, setExportError] = useState('')
  const [fullscreen, setFullscreen] = useState(false)
  const [historyByScope, setHistoryByScope] = useState<Record<string, Message[]>>({})
  const chatRef = useRef<HTMLDivElement>(null)

  const resetPopulationFilters = () => {setCategoryFilter('ALL');setPriorityFilter('ALL');setHitlFilter('ALL');setScoreMin('');setScoreMax('');setRuleFilter('ALL');setRuleCountFilter('ALL');setAmountMin('');setAmountMax('');setCaseSearch('')}
  useEffect(() => { if (selectedRun && selectedRun !== run) { setRun(selectedRun); setSelectedCases([]); setAllCases(false); setExcludedCases([]); resetPopulationFilters(); setWorkspaceTab('overview') } }, [selectedRun, run])
  const detail = useQuery({ queryKey: ['investigator-detail', run], queryFn: () => api<Detail>(`/alertas/${run}`), enabled: Boolean(run) })
  const dnaSnapshots = useQuery({queryKey:['investigator-dna-snapshots'],queryFn:()=>api<{profiles:Array<{snapshot_id:string;as_of:string;source_id:string;source_version:string;state:string;window_days:number}>}>('/fraud-dna/profiles'),enabled:Boolean(run&&!embedded)})
  const networkSnapshots = useQuery({queryKey:['investigator-network-snapshots'],queryFn:()=>api<{snapshots:Array<{snapshot_id:string;as_of:string;source_id:string;source_version:string;window_days:number;node_count:number;edge_count:number}>}>('/fraud-network/snapshots'),enabled:Boolean(run&&!embedded)})
  const cases = detail.data?.casos ?? []
  const filteredRuns = useMemo(() => {
    const q = runSearch.trim().toLowerCase()
    return (runs.data ?? []).filter(item => item.estado === 'completado' &&
      (!q || [item.run_id, item.archivo, localDate(item.inicio)].some(value => String(value ?? '').toLowerCase().includes(q))))
  }, [runs.data, runSearch])
  const duplicateCount = (file?: string) => (runs.data ?? []).filter(item => item.archivo === file).length
  const duplicateIndex = (runItem: Run) => (runs.data ?? []).filter(item => item.archivo === runItem.archivo)
    .sort((a, b) => String(a.inicio).localeCompare(String(b.inicio))).findIndex(item => item.run_id === runItem.run_id) + 1
  const categories = [...new Set(cases.map(item => item.categoria).filter(Boolean))].sort()
  const priorities = [...new Set(cases.map(item => item.prioridad).filter(Boolean))].sort()
  const filteredCases = filterInvestigatorPopulation(cases, {search:caseSearch,category:categoryFilter,
    priority:priorityFilter,hitl:hitlFilter as 'ALL'|'YES'|'NO',scoreMin,scoreMax,rule:ruleFilter,
    ruleCount:ruleCountFilter,amountMin,amountMax})
  const orderedFilteredCases = [...filteredCases].sort((a,b)=>caseOrder==='score'?((b.score_modelo??b.score_reglas)-(a.score_modelo??a.score_reglas)):caseOrder==='amount'?b.monto_total-a.monto_total:({Alta:0,Media:1,Baja:2}[a.prioridad as 'Alta'|'Media'|'Baja']??3)-({Alta:0,Media:1,Baja:2}[b.prioridad as 'Alta'|'Media'|'Baja']??3))
  const activeAllCases = embedded ? Boolean(resolutionContext?.allCases) : allCases
  const chosenRefs = activeAllCases
    ? cases.filter(item => !excludedCases.includes(item.case_ref)).map(item => item.case_ref)
    : embedded ? (resolutionContext?.caseRefs ?? []) : selectedCases
  const selectedCount = chosenRefs.length
  const hiddenSelectedRefs = chosenRefs.filter(ref=>!filteredCases.some(item=>item.case_ref===ref))
  const clearHiddenSelection = () => {
    if (allCases) setExcludedCases(current=>[...new Set([...current,...hiddenSelectedRefs])])
    else setSelectedCases(current=>current.filter(ref=>!hiddenSelectedRefs.includes(ref)))
  }
  const ruleOptions = [...new Set(cases.flatMap(item=>item.reglas_activadas??[]))].sort()
  const filteredRuleFrequency = investigatorRuleCounts(filteredCases)
  const scoreBins = investigatorScoreBins(filteredCases)
  const scoreValues = filteredCases.map(investigatorScore).filter((value):value is number=>Number.isFinite(value))
  const categoryCounts = filteredCases.reduce<Record<string,number>>((counts,item)=>{counts[item.categoria]=(counts[item.categoria]??0)+1;return counts},{})
  const runLineage = detail.data?.dataset
  const compatibleDnaSnapshots = (dnaSnapshots.data?.profiles??[]).filter(item=>runLineage?.source_id&&item.source_id===runLineage.source_id&&item.source_version===runLineage.source_version&&(!runLineage.as_of||item.as_of===runLineage.as_of))
  const compatibleNetworkSnapshots = (networkSnapshots.data?.snapshots??[]).filter(item=>runLineage?.source_id&&item.source_id===runLineage.source_id&&item.source_version===runLineage.source_version&&(!runLineage.as_of||item.as_of===runLineage.as_of))
  const selectedRuleEvidence = useMemo(() => {
    const selected = new Set(chosenRefs)
    const byRule = new Map<string, Array<{case_ref:string;evidence:string}>>()
    for (const item of cases.filter(row => selected.has(row.case_ref))) for (const finding of item.hallazgos ?? []) {
      const entries = byRule.get(finding.regla_id) ?? []
      entries.push({case_ref:item.case_ref,evidence:finding.evidencia})
      byRule.set(finding.regla_id,entries)
    }
    return [...byRule.entries()].sort(([left],[right])=>left.localeCompare(right))
  }, [cases, chosenRefs.join(',')])
  const availabilityCase = chosenRefs[0]
  const availability = useQuery({ queryKey: ['investigator-availability', run, availabilityCase],
    queryFn: () => api<InvestigationAvailability>(`/investigations/availability?run_id=${encodeURIComponent(run)}&case_ref=${encodeURIComponent(availabilityCase)}`),
    enabled: Boolean(!embedded && run && availabilityCase) })
  const scopeKey = `${run}|${activeAllCases ? `ALL-${[...excludedCases].sort().join(',')}` : [...chosenRefs].sort().join(',')}|${resolutionContext?.resolutionRunId ?? ''}|${resolutionContext?.scopeKey ?? ''}`
  const history = historyByScope[scopeKey] ?? []
  const appendHistory = (update: (items: Message[]) => Message[]) => setHistoryByScope(previous => ({
    ...previous, [scopeKey]: update(previous[scopeKey] ?? []),
  }))
  useEffect(() => { if (chatRef.current && history.length) chatRef.current.scrollTop = chatRef.current.scrollHeight }, [history, sending])

  const changeRun = (id: string) => { setRun(id); onRun(id); setSelectedCases([]); setAllCases(false); setExcludedCases([]); resetPopulationFilters(); setWorkspaceTab('overview') }
  const isSelected = (ref: string) => allCases ? !excludedCases.includes(ref) : selectedCases.includes(ref)
  const toggleCase = (ref: string) => {
    if (allCases) {
      setExcludedCases(current => current.includes(ref) ? current.filter(item => item !== ref) : [...current, ref])
      return
    }
    setSelectedCases(current => current.includes(ref) ? current.filter(item => item !== ref)
      : current.length < 20 ? [...current, ref] : current)
  }
  const selectAllFiltered = () => {
    if (filteredCases.length === cases.length) {
      setAllCases(true); setSelectedCases([]); setExcludedCases([]); return
    }
    if (filteredCases.length > 20) return
    setAllCases(false); setExcludedCases([]); setSelectedCases(filteredCases.map(item => item.case_ref))
  }
  const clearSelection = () => { setSelectedCases([]); setAllCases(false); setExcludedCases([]) }

  useEffect(() => {
    if (!embedded || !resolutionContext) return
    setSelectedCases(resolutionContext.caseRefs)
    setAllCases(resolutionContext.allCases)
    setExcludedCases([])
  }, [embedded, resolutionContext?.scopeKey, resolutionContext?.allCases])

  const send = async () => {
    const text = question.trim()
    if (sending || !run || !text || !selectedCount || (!embedded && availability.data?.investigator_status !== 'READY')) return
    setSending(true)
    const pendingId = crypto.randomUUID()
    const sentAt = new Date().toISOString()
    appendHistory(items => [...items, { id: crypto.randomUUID(), role: 'analyst', question: text, timestamp: sentAt },
      { id: pendingId, role: 'investigator', pending: true, timestamp: sentAt }])
    setQuestion('')
    try {
      const previousPairs = history.flatMap((item, index) => {
        if (item.role !== 'analyst' || !item.question) return []
        const reply = history[index + 1]
        if (reply?.role !== 'investigator' || !reply.answer) return []
        return [
          { role: 'user' as const, content: item.question, evidence_refs: [] },
          { role: 'assistant' as const, content: reply.answer.response.slice(0, 1200),
            evidence_refs: reply.answer.findings.map(finding => finding.evidence_ref) },
        ]
      }).slice(-10)
      const lastAnswer = [...history].reverse().find(item => item.answer)
      const continuity = previousPairs.length && lastAnswer?.answer?.continuity_token
        ? { conversation_id: lastAnswer.answer.conversation_id,
            continuity_token: lastAnswer.answer.continuity_token, conversation: previousPairs }
        : {}
      const requestAllCases = embedded ? Boolean(resolutionContext?.allCases) : allCases
      const requestCaseRefs = embedded ? (resolutionContext?.caseRefs ?? []) : selectedCases
      const body = requestAllCases ? { run_id: run, case_refs: [], all_cases: true, question: text }
        : { run_id: run, case_refs: requestCaseRefs, all_cases: false, question: text }
      const answer = await api<InvestigationResponse>('/investigations/unified', { method: 'POST', body: JSON.stringify({ ...body,
        ...(resolutionContext ? { resolution_run_id: resolutionContext.resolutionRunId,
          ...(resolutionContext.groups ? { resolution_groups: resolutionContext.groups } : {}) } : {}), ...continuity }) })
      appendHistory(items => items.map(item => item.id === pendingId ? { ...item, answer, pending: false, timestamp: new Date().toISOString() } : item))
      void budget.refetch()
    } catch (error) {
      appendHistory(items => items.map(item => item.id === pendingId
        ? { ...item, pending: false, error: (error as Error).message || 'Investigation could not be completed.', timestamp: new Date().toISOString() } : item))
      void budget.refetch()
    } finally { setSending(false) }
  }

  const exportHtml = async () => {
    if (exporting) return
    setExporting(true)
    setExportError('')
    try {
      const answers = history.flatMap(item => item.answer ? [item.answer] : [])
      const investigationIds = [...new Set(answers.map(item => item.investigation_id))]
      const conversationId = [...answers].reverse().find(item => item.conversation_id)?.conversation_id ?? undefined
      const filters: Record<string, string | number | boolean | string[] | null> = embedded ? {} : {
        category: categoryFilter === 'ALL' ? null : categoryFilter,
        priority: priorityFilter === 'ALL' ? null : priorityFilter,
        hitl: hitlFilter === 'ALL' ? null : hitlFilter,
        score_min: scoreMin || null, score_max: scoreMax || null,
        rule: ruleFilter === 'ALL' ? null : ruleFilter,
        rule_count: ruleCountFilter === 'ALL' ? null : ruleCountFilter,
        amount_min: amountMin || null, amount_max: amountMax || null,
        search_alias: caseSearch || null,
      }
      const exportScope = {
        conversationId,
        operationalRunId: run || undefined,
        resolutionRunId: resolutionContext?.resolutionRunId,
        authorizedCaseRefs: chosenRefs,
        scopeLabel: embedded ? (resolutionContext?.scopeLabel ?? 'Resolution Copilot scope')
          : activeAllCases ? `Entire execution${excludedCases.length ? ` excluding ${excludedCases.length} alias(es)` : ''}`
            : `${chosenRefs.length} explicitly selected case(s)`,
        filters,
        groups: resolutionContext?.groups,
      }
      const auditParts: InvestigatorExportAudit[] = []
      const batches = investigationIds.length
        ? Array.from({ length: Math.ceil(investigationIds.length / 12) }, (_, index) => investigationIds.slice(index * 12, (index + 1) * 12))
        : [[]]
      for (const investigationBatch of batches) {
        auditParts.push(await api<InvestigatorExportAudit>('/investigations/export-records', {
          method: 'POST', body: JSON.stringify({ investigation_ids: investigationBatch, conversation_id: conversationId, format: 'html' }),
        }))
      }
      const audit: InvestigatorExportAudit = {
        records: auditParts.flatMap(item => item.records ?? []),
        tools: auditParts.flatMap(item => item.tools ?? []),
        http_requests: auditParts.flatMap(item => item.http_requests ?? []),
        findings: auditParts.flatMap(item => item.findings ?? []),
        context_events: auditParts.flatMap(item => item.context_events ?? []),
        analytical_context: [...auditParts].reverse().find(item => item.analytical_context)?.analytical_context ?? null,
        transcript_persisted: auditParts.every(item => item.transcript_persisted === true),
        export_audited: auditParts.every(item => item.export_audited === true),
      }
      const html = buildInvestigatorHtml(history, exportScope, audit)
      downloadInvestigatorHtml(html, investigatorExportFilename(exportScope))
    } catch (error) {
      setExportError((error as Error).message || 'HTML export could not be prepared. Retry after checking service health.')
    } finally { setExporting(false) }
  }

  const readiness = availability.data?.investigator_status
  const readinessLabel = readiness === 'READY' ? 'Investigator ready'
    : readiness === 'PROVIDER_UNCONFIGURED' ? 'Provider not configured'
      : readiness === 'DISABLED' ? 'Investigator disabled' : availability.isLoading ? 'Checking access…' : 'Select authorized cases'

  return <section className={`investigator-page unified-investigator ${embedded ? 'embedded-investigator' : ''} ${fullscreen ? 'investigator-fullscreen' : ''}`}>
    {!embedded && <header className="investigator-heading">
      <div><span className="eyebrow">ANALYST COPILOT</span><h1>Investigator</h1>
        <p>One evidence-first workspace for a case, a selection, or a complete execution.</p></div>
      <span className="investigator-readonly"><BrainCircuit size={15}/> READ ONLY</span>
    </header>}
    {!embedded && <div className="investigator-toolbar unified-toolbar">
      <label className="run-picker"><span>Execution</span><div className="run-search"><Search size={15}/>
        <input aria-label="Search executions by file, date, or run ID" value={runSearch} onChange={event => setRunSearch(event.target.value)} placeholder="Search file, date, or run ID"/></div>
        <select aria-label="Select execution" value={run} onChange={event => changeRun(event.target.value)}>
          <option value="">Select a completed execution</option>{filteredRuns.map(item => <option key={item.run_id} value={item.run_id}>
            {runLabel(item, duplicateIndex(item), duplicateCount(item.archivo))}</option>)}
        </select>
        {detail.data && <small>{detail.data.dataset?.display_name ? `${detail.data.dataset.display_name} · ${detail.data.dataset.source_id} · ${detail.data.dataset.source_version} · as of ${detail.data.dataset.as_of} · ` : ''}{localDate(detail.data.inicio)} · {detail.data.n_casos} cases · {detail.data.archivo}</small>}
      </label>
      <div className="budget-strip" aria-label="Investigator budget">
        <b>Investigator budget</b>
        <span>Available <strong>{budget.data ? `$${budget.data.session_remaining_usd.toFixed(3)}` : '—'}</strong></span>
        <span>Reserved <strong>{budget.data ? `$${budget.data.session_reserved_usd.toFixed(3)}` : '—'}</strong></span>
        <span>Consumed <strong>{budget.data ? `$${budget.data.session_spent_usd.toFixed(3)}` : '—'}</strong></span>
      </div>
    </div>}
    {!embedded && runs.error && <p className="inline-error">{(runs.error as Error).message}</p>}
    {!embedded && detail.error && <p className="inline-error">{(detail.error as Error).message}</p>}
    {!embedded && selectedRuleEvidence.length>0 && <details className="investigator-rule-reference"><summary>Official rule names and recorded evidence ({selectedRuleEvidence.length})</summary><p>Rule activations are risk signals and do not confirm fraud. Values below come from persisted selected cases.</p>{selectedRuleEvidence.map(([code,entries])=><article key={code}><b>{officialRuleLabel(code,ruleCatalog.data?.rules.find(item=>item.rule_id===code)?.name)}</b><small>{entries.map(item=>`${item.case_ref}: ${item.evidence||'finding detail unavailable'}`).join(' · ')}</small></article>)}</details>}
    <div className={`investigator-three-column ${embedded?'embedded':''}`}>
    {!embedded && <div className="investigator-filterbar">
      <div className="investigator-filter-heading"><b>Population filters</b><span>Total {cases.length} · filtered {filteredCases.length} · selected {selectedCount}</span><button className="subtle-button" onClick={()=>setFiltersOpen(value=>!value)}>{filtersOpen?'Collapse filters':'Expand filters'}</button><button className="subtle-button" onClick={()=>{setCategoryFilter('ALL');setPriorityFilter('ALL');setHitlFilter('ALL');setScoreMin('');setScoreMax('');setRuleFilter('ALL');setRuleCountFilter('ALL');setAmountMin('');setAmountMax('');setCaseSearch('')}}>Reset filters</button></div>
      {filtersOpen&&<div className="investigator-filter-controls">
        <select aria-label="Filter by category" value={categoryFilter} onChange={event=>setCategoryFilter(event.target.value)}><option value="ALL">All categories</option>{categories.map(item=><option key={item}>{item}</option>)}</select>
        <select aria-label="Filter by priority" value={priorityFilter} onChange={event=>setPriorityFilter(event.target.value)}><option value="ALL">All priorities</option>{priorities.map(item=><option key={item}>{item}</option>)}</select>
        <label>Score min<input type="number" min="0" max="1" step="0.01" value={scoreMin} onChange={event=>setScoreMin(event.target.value)}/></label><label>Score max<input type="number" min="0" max="1" step="0.01" value={scoreMax} onChange={event=>setScoreMax(event.target.value)}/></label>
        <select aria-label="Filter by activated rule" value={ruleFilter} onChange={event=>setRuleFilter(event.target.value)}><option value="ALL">All rules</option>{ruleOptions.map(item=><option key={item}>{item}</option>)}</select>
        <select aria-label="Filter by active rule count" value={ruleCountFilter} onChange={event=>setRuleCountFilter(event.target.value)}><option value="ALL">Any rule count</option>{['0','1','2','3+'].map(item=><option key={item} value={item}>{item} active rules</option>)}</select>
        <label>Amount min<input type="number" min="0" value={amountMin} onChange={event=>setAmountMin(event.target.value)}/></label><label>Amount max<input type="number" min="0" value={amountMax} onChange={event=>setAmountMax(event.target.value)}/></label>
        <select aria-label="Filter by HITL" value={hitlFilter} onChange={event=>setHitlFilter(event.target.value)}><option value="ALL">All HITL states</option><option value="YES">HITL review</option><option value="NO">No HITL</option></select>
      </div>}
      <small>Product, region, event time, Resolution action, DNA/network status, and evidence availability are not in this run-detail response; they are shown as unavailable rather than inferred. Filters only change this view and do not send requests to Investigator.</small>
      {hiddenSelectedRefs.length>0&&<div className="selection-note">{hiddenSelectedRefs.length} selected case(s) are hidden by filters. <button className="text-btn" onClick={clearHiddenSelection}>Clear hidden selections</button></div>}
    </div>}
    {!embedded && <aside className={`case-selection-panel ${selectionOpen ? 'open' : 'collapsed'}`}>
      <div className="multi-picker-head"><div><b>Case selection</b><small>{selectedCount} / {cases.length} selected{allCases ? ' · explicit full-run scope' : ''}</small></div><label className="all-cases-toggle"><input type="checkbox" checked={allCases} onChange={event=>{setAllCases(event.target.checked);setExcludedCases([]);setSelectedCases([])}}/><span>Select entire execution</span></label><button className="subtle-button" onClick={()=>setSelectionOpen(value=>!value)} aria-expanded={selectionOpen}>{selectionOpen?'Collapse':'Expand'}</button></div>
      {allCases&&excludedCases.length>0&&<p className="selection-note">Full-execution aggregate excluding {excludedCases.length} unchecked case(s).</p>}
      {!selectionOpen&&<div className="selected-case-aliases">{chosenRefs.slice(0,12).map(ref=><span key={ref}>{ref}</span>)}{selectedCount>12&&<span>+{selectedCount-12} more</span>}</div>}
      {selectionOpen&&<><div className="case-selection-actions"><label className="case-search"><Search size={14}/><input aria-label="Search case aliases" placeholder="Search case alias" value={caseSearch} onChange={event=>setCaseSearch(event.target.value)}/></label><select aria-label="Order cases" value={caseOrder} onChange={event=>setCaseOrder(event.target.value as typeof caseOrder)}><option value="priority">Priority</option><option value="score">Score</option><option value="amount">Amount</option></select><button className="subtle-button" onClick={selectAllFiltered} disabled={!filteredCases.length||filteredCases.length>20&&filteredCases.length!==cases.length}>Select all filtered</button><button className="subtle-button" onClick={clearSelection} disabled={!selectedCount}>Clear selection</button></div>
        {filteredCases.length>20&&filteredCases.length!==cases.length&&<p className="selection-note">Filtered selection exceeds the explicit 20-case request limit.</p>}
        <div className="case-checklist" aria-label="Select authorized cases">{orderedFilteredCases.map(item=><label key={item.case_ref}><input type="checkbox" checked={isSelected(item.case_ref)} disabled={allCases&&!isSelected(item.case_ref)&&excludedCases.length>=20||!allCases&&!isSelected(item.case_ref)&&selectedCases.length>=20} onChange={()=>toggleCase(item.case_ref)}/><b>{item.case_ref}</b><span>{item.categoria}</span><small>{item.prioridad} · score {((item.score_modelo??item.score_reglas)*100).toFixed(0)} · amount {item.monto_total?.toFixed(2)}</small></label>)}{!filteredCases.length&&<span className="empty-inline">No cases match these filters.</span>}</div></>}
    </aside>}
    <main className="investigator-main-column">
    {!embedded&&<section className="investigator-analytics">
      <div className="investigator-analytics-heading"><div><b>Analytical workspace</b><small>Persisted operational fields · no LLM requests from filtering or chart selection</small></div><button className="subtle-button" onClick={()=>setAnalyticsCollapsed(value=>!value)}>{analyticsCollapsed?'Expand analytics':'Collapse analytics'}</button></div>
      {!analyticsCollapsed&&<><nav className="investigator-analysis-tabs" aria-label="Analytical perspectives">{([['overview','Overview / EDA'],['behavioral','Behavioral Intelligence'],['network','Network Intelligence'],['evidence','Evidence Explorer']] as const).map(([key,label])=><button key={key} className={workspaceTab===key?'active':''} onClick={()=>setWorkspaceTab(key)}>{label}</button>)}</nav>
        {workspaceTab==='overview'&&<div className="investigator-eda-grid">
          <article><b>Score distribution</b><small>Rule/model scores are not calibrated fraud probabilities.</small>{scoreBins.map(bin=><button key={bin.label} onClick={()=>{setScoreMin(bin.min.toFixed(2));setScoreMax(bin.max===1?'1':(bin.max-.000001).toFixed(6))}}><span>{bin.label}</span><i><em style={{width:`${scoreValues.length?Math.max(3,bin.count/scoreValues.length*100):0}%`}}/></i><strong>{bin.count}</strong></button>)}</article>
          <article><b>Categories</b><small>{filteredCases.length} filtered cases</small>{Object.entries(categoryCounts).sort((a,b)=>b[1]-a[1]).map(([category,count])=><button key={category} onClick={()=>setCategoryFilter(category)}><span>{category}</span><i><em style={{width:`${filteredCases.length?count/filteredCases.length*100:0}%`}}/></i><strong>{count}</strong></button>)}</article>
          <article><b>Activated rules</b><small>Distinct cases with persisted rule hits</small>{Object.entries(filteredRuleFrequency).sort((a,b)=>b[1]-a[1]).map(([code,count])=><button key={code} onClick={()=>setRuleFilter(code)}><span>{officialRuleLabel(code,ruleCatalog.data?.rules.find(item=>item.rule_id===code)?.name)}</span><i><em style={{width:`${filteredCases.length?count/filteredCases.length*100:0}%`}}/></i><strong>{count}</strong></button>)}</article>
          <article><b>Population</b><small>Total, filtered, and explicit investigation scope</small><div className="investigator-population-stats"><span>Total<b>{cases.length}</b></span><span>Filtered<b>{filteredCases.length}</b></span><span>Selected<b>{selectedCount}</b></span><span>High score ≥0.70<b>{filteredCases.filter(item=>(item.score_modelo??item.score_reglas)>=.7).length}</b></span></div><small>High score is an exploration band, not a risk verdict.</small></article>
        </div>}
        {workspaceTab==='behavioral'&&<div className="investigator-perspective-state"><b>Behavioral Intelligence · Fraud DNA</b>{dnaSnapshots.isLoading?<p>Checking persisted snapshots…</p>:dnaSnapshots.error?<p className="inline-error">Snapshot list could not be retrieved; this is a tool/API error, not evidence absence.</p>:compatibleDnaSnapshots.length?<><p>{compatibleDnaSnapshots.length} snapshot(s) share this run’s dataset source, version, and evaluation date.</p><small>Current profile endpoint does not resolve these snapshots to the selected case aliases, so no case-level behavioral conclusion is shown.</small></>:<p>No snapshot with matching persisted source, version, and as-of metadata is available for this run.</p>}</div>}
        {workspaceTab==='network'&&<div className="investigator-perspective-state"><b>Network Intelligence</b>{networkSnapshots.isLoading?<p>Checking persisted snapshots…</p>:networkSnapshots.error?<p className="inline-error">Snapshot list could not be retrieved; this is a tool/API error, not evidence absence.</p>:compatibleNetworkSnapshots.length?<><p>{compatibleNetworkSnapshots.length} snapshot(s) share this run’s dataset source, version, and evaluation date.</p><small>Current snapshot endpoint does not resolve graph nodes to this run’s selected case aliases, so no case-level relationship conclusion is shown.</small></>:<p>No snapshot with matching persisted source, version, and as-of metadata is available for this run.</p>}</div>}
        {workspaceTab==='evidence'&&<div className="investigator-evidence-explorer">{!selectedCount?<p>Select cases explicitly to inspect their persisted evidence.</p>:cases.filter(item=>chosenRefs.includes(item.case_ref)).map(item=><article key={item.case_ref}><b>{item.case_ref} · {item.categoria}</b><small>Rule score {item.score_reglas?.toFixed(3)??'Unavailable'} · model score {item.score_modelo?.toFixed(3)??'Unavailable'} · amount {item.monto_total?.toFixed(2)??'Unavailable'}</small>{item.hallazgos?.length?item.hallazgos.map(finding=><p key={`${item.case_ref}-${finding.regla_id}`}><b>{officialRuleLabel(finding.regla_id,ruleCatalog.data?.rules.find(rule=>rule.rule_id===finding.regla_id)?.name)}</b><br/>{finding.evidencia||'Finding detail unavailable'} <code>{finding.transaction_ids.length?`transactions ${finding.transaction_ids.join(', ')}`:'No transaction references recorded'}</code><small>Rule signals do not confirm fraud.</small></p>):<p>No rule findings were persisted for this case. This is not proof of absence of fraud.</p>}</article>)}</div>}
      </>}
    </section>}
    <div className={`investigator-workspace ${fullscreen ? 'expanded' : ''} ${chatOpen?'':'chat-collapsed'}`}>
      <div className="workspace-title"><div><span className="workspace-spark"><Sparkles size={16}/></span><div><b>Investigation</b>
          <small>{selectedCount === cases.length && selectedCount > 0 ? 'Complete execution' : `${selectedCount} authorized case(s)`}</small></div></div>
        <button className="subtle-button" onClick={()=>setChatOpen(value=>!value)}>{chatOpen?'Collapse chat':'Expand chat'}</button>
        <button className="subtle-button export-html-button" onClick={() => void exportHtml()} disabled={exporting} aria-label="Export HTML" title="Download this conversation as a standalone HTML record">
          <FileDown size={15}/>{exporting ? 'Preparing…' : 'Export HTML'}
        </button>
        <button className="expand-chat" onClick={() => setFullscreen(value => !value)} aria-label={fullscreen ? 'Exit full screen chat' : 'Expand chat to full screen'} title={fullscreen ? 'Exit full screen' : 'Expand chat'}>
          {fullscreen ? <Minimize2 size={17}/> : <Maximize2 size={17}/>}<span>{fullscreen ? 'Exit full screen' : 'Expand chat'}</span></button>
      </div>
      {exportError && <div className="export-error" role="alert">{exportError}</div>}
      <div className="chat-history" ref={chatRef} aria-live="polite">
        {!history.length && <div className="chat-welcome"><div className="welcome-icon"><BrainCircuit size={21}/></div>
          <h2>What would you like to investigate?</h2>
          <p>{embedded ? 'Ask about the authorized Resolution snapshot. Recommendations remain experimental and cannot change operational decisions.' : 'Select one case, a group of cases, or the entire execution. The backend chooses an evidence path within that scope.'}</p>
          <div className="chat-suggestions">{['Which rules were activated and what do they mean?', 'What patterns are common across these cases?', 'Which rules occur most often and what is the human review load?']
            .map(value => <button key={value} onClick={() => setQuestion(value)} disabled={!selectedCount}>{value}</button>)}</div>
        </div>}
        {history.map(item => <article key={item.id} className={`chat-turn ${item.role}`}>
          {item.role === 'analyst' ? <><b>You</b><p>{item.question}</p></> : <><b>FRAUDGUARD INVESTIGATOR</b>
            {item.pending ? <p className="pending-answer">Reviewing authorized evidence…</p> : item.error ? <p className="inline-error">{item.error}</p> : item.answer && <>
              <div className="answer-status-row"><span className={`answer-status ${item.answer.status.toLowerCase()}`}>{item.answer.status}</span>
                <span>{item.answer.intent.replaceAll('_', ' ')}</span>
                <span>{item.answer.response_mode.replaceAll('_', ' ')}</span>
                <span>{((item.answer.budget.latency_ms ?? 0) / 1000).toFixed(1)} s</span></div>
              <p className="answer-text">{item.answer.response}</p>
              {item.answer.status === 'PARTIAL' && <p className="answer-partial-note" role="status">Partial investigation: review the evidence and limitations below before relying on this response.</p>}
              {item.answer.claims.length > 0 && <details className="answer-details"><summary>Analysis type <span>{item.answer.claims.length}</span></summary>
                {item.answer.claims.map((claim, index) => <div className="answer-finding" key={`${claim.kind}-${index}`}>
                  <div><b>{claim.kind.replaceAll('_', ' ')}</b><code>{claim.evidence_refs.join(', ')}</code></div><p>{claim.text}</p>
                </div>)}
              </details>}
              {item.answer.mode === 'FULL_RUN' && <p className="case-scope-note">Aggregated from the complete persisted execution. No raw case rows were sent to the model.</p>}
              <details className="answer-details"><summary>Evidence <span>{item.answer.findings.length}</span></summary>
                {item.answer.findings.map(finding => <div className="answer-finding" key={`${finding.evidence_ref}-${finding.source}`}>
                  <div><b>{finding.source.replaceAll('_', ' ')}</b><code>{finding.evidence_ref}</code></div><p>{finding.summary}</p>
                  {Object.keys(finding.facts).length > 0 && <dl>{Object.entries(finding.facts).map(([key, value]) => <div key={key}><dt>{key.replaceAll('_', ' ')}</dt><dd>{value == null ? 'Unavailable' : String(value)}</dd></div>)}</dl>}
                </div>)}
              </details>
              <details className="answer-details"><summary>Tools & limitations <span>{item.answer.tools_used.length}</span></summary>
                <div className="detail-pills">{item.answer.tools_used.map(tool => <code key={tool}>{tool}</code>)}</div>
                {item.answer.data_gaps.length > 0 && <div className="detail-note"><b>Evidence gaps; these are not negative findings</b><ul>{item.answer.data_gaps.map(code=><li key={code}>{explainLimitation(code)}</li>)}</ul></div>}
                {item.answer.limitations.length > 0 && <div className="detail-note"><b>Validation and evidence limitations</b><ul>{item.answer.limitations.map(code=><li key={code}>{explainLimitation(code)}</li>)}</ul></div>}
              </details>
              <details className="answer-details"><summary>Telemetry <span>{item.answer.budget.http_requests} HTTP</span></summary>
                <div className="telemetry-grid"><span>Logical calls<b>{item.answer.budget.logical_calls}</b></span><span>MCP tools<b>{item.answer.budget.tool_calls}</b></span>
                  <span>Tokens in / out / reasoning<b>{item.answer.budget.input_tokens ?? '—'} / {item.answer.budget.output_tokens ?? '—'} / {item.answer.budget.reasoning_tokens ?? '—'}</b></span>
                  <span>Cost reported<b>{item.answer.budget.cost_actual_usd == null ? 'Unavailable' : `$${item.answer.budget.cost_actual_usd.toFixed(5)}`}</b></span>
                  <span>Session available<b>{item.answer.budget.session_remaining_usd == null ? 'Unavailable' : `$${item.answer.budget.session_remaining_usd.toFixed(3)}`}</b></span>
                  <span>Investigation ID<b>{item.answer.investigation_id}</b></span></div>
              </details>
            </>}</>}
        </article>)}
      </div>
      <div className="chat-composer">
        <textarea aria-label="Investigation question" maxLength={3000} value={question} onChange={event => setQuestion(event.target.value)}
          onKeyDown={event => { if (event.key === 'Enter' && !event.shiftKey) { event.preventDefault(); void send() } }}
          placeholder={embedded ? 'Ask about this Resolution run…' : 'Ask about selected cases or the execution…'} disabled={sending || (!embedded && readiness !== 'READY') || !selectedCount}/>
        <button className="primary" onClick={() => void send()} disabled={sending || (!embedded && readiness !== 'READY') || question.trim().length < 3 || !selectedCount}>
          <Send size={16}/>{sending ? 'Investigating…' : 'Send'}</button>
          <small>{embedded ? 'The current Resolution ID and alias scope are included in the authenticated request.' : 'Per-turn safety cap: existing shared budget · provider call only after submission.'}</small>
      </div>
    </div>
    </main></div>
    {!embedded && <footer className={`investigator-status ${readiness === 'READY' ? 'ready' : ''}`}><span className="status-dot"/>
      <b>{readinessLabel}</b><span>{readiness === 'READY' ? 'Provider request occurs only after you submit a question.' : 'No request is sent until you submit a question.'}</span>
      <span className="selected-count">{selectedCount}/{cases.length} selected</span>
    </footer>}
  </section>
}
