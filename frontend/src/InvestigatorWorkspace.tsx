import { useEffect, useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { BrainCircuit, Maximize2, Minimize2, Search, Send, Sparkles } from 'lucide-react'
import { api, type Detail, type InvestigationAvailability, type InvestigationResponse, type Run } from './api'
import './investigator.css'
import './investigator-c4.css'

type Message = { id: string; role: 'analyst' | 'investigator'; question?: string; answer?: InvestigationResponse; error?: string; pending?: boolean }
type BudgetState = { session_budget_usd: number; session_spent_usd: number; session_reserved_usd: number; session_remaining_usd: number }
const localDate = (value?: string) => value ? new Date(value).toLocaleString() : 'Date unavailable'
const runLabel = (run: Run, duplicateNo: number, duplicateCount: number) =>
  `${run.run_id} · ${run.archivo || 'unknown file'} · ${localDate(run.inicio)} · ${run.n_casos ?? 0} cases${duplicateCount > 1 ? ` · repeat ${duplicateNo}/${duplicateCount}` : ''}`

export function InvestigatorWorkspace({ selectedRun, onRun }: { selectedRun: string; onRun: (id: string) => void }) {
  const runs = useQuery({ queryKey: ['investigator-runs'], queryFn: () => api<Run[]>('/alertas?limite=100') })
  const budget = useQuery({ queryKey: ['investigator-budget'], queryFn: () => api<BudgetState>('/investigations/budget'), refetchInterval: 30_000 })
  const [run, setRun] = useState(selectedRun)
  const [runSearch, setRunSearch] = useState('')
  const [selectionOpen, setSelectionOpen] = useState(true)
  const [selectedCases, setSelectedCases] = useState<string[]>([])
  const [allCases, setAllCases] = useState(false)
  const [excludedCases, setExcludedCases] = useState<string[]>([])
  const [caseSearch, setCaseSearch] = useState('')
  const [categoryFilter, setCategoryFilter] = useState('ALL')
  const [priorityFilter, setPriorityFilter] = useState('ALL')
  const [hitlFilter, setHitlFilter] = useState('ALL')
  const [question, setQuestion] = useState('')
  const [sending, setSending] = useState(false)
  const [fullscreen, setFullscreen] = useState(false)
  const [historyByScope, setHistoryByScope] = useState<Record<string, Message[]>>({})
  const chatRef = useRef<HTMLDivElement>(null)

  useEffect(() => { if (selectedRun && selectedRun !== run) { setRun(selectedRun); setSelectedCases([]); setAllCases(false); setExcludedCases([]) } }, [selectedRun, run])
  const detail = useQuery({ queryKey: ['investigator-detail', run], queryFn: () => api<Detail>(`/alertas/${run}`), enabled: Boolean(run) })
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
  const filteredCases = cases.filter(item =>
    (!caseSearch || item.case_ref.toLowerCase().includes(caseSearch.toLowerCase())) &&
    (categoryFilter === 'ALL' || item.categoria === categoryFilter) &&
    (priorityFilter === 'ALL' || item.prioridad === priorityFilter) &&
    (hitlFilter === 'ALL' || (hitlFilter === 'YES') === item.escalado_humano))
  const chosenRefs = allCases ? cases.filter(item => !excludedCases.includes(item.case_ref)).map(item => item.case_ref) : selectedCases
  const selectedCount = chosenRefs.length
  const availabilityCase = chosenRefs[0]
  const availability = useQuery({ queryKey: ['investigator-availability', run, availabilityCase],
    queryFn: () => api<InvestigationAvailability>(`/investigations/availability?run_id=${encodeURIComponent(run)}&case_ref=${encodeURIComponent(availabilityCase)}`),
    enabled: Boolean(run && availabilityCase) })
  const scopeKey = `${run}|${allCases ? `ALL-${[...excludedCases].sort().join(',')}` : [...selectedCases].sort().join(',')}`
  const history = historyByScope[scopeKey] ?? []
  const appendHistory = (update: (items: Message[]) => Message[]) => setHistoryByScope(previous => ({
    ...previous, [scopeKey]: update(previous[scopeKey] ?? []),
  }))
  useEffect(() => { if (chatRef.current) chatRef.current.scrollTop = chatRef.current.scrollHeight }, [history, sending])

  const changeRun = (id: string) => { setRun(id); onRun(id); setSelectedCases([]); setAllCases(false); setExcludedCases([]) }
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

  const send = async () => {
    const text = question.trim()
    if (sending || !run || !text || !selectedCount || availability.data?.investigator_status !== 'READY') return
    setSending(true)
    const pendingId = crypto.randomUUID()
    appendHistory(items => [...items, { id: crypto.randomUUID(), role: 'analyst', question: text },
      { id: pendingId, role: 'investigator', pending: true }])
    setQuestion('')
    try {
      const body = allCases ? { run_id: run, case_refs: [], all_cases: true, exclude_case_refs: excludedCases, question: text }
        : { run_id: run, case_refs: selectedCases, all_cases: false, question: text }
      const answer = await api<InvestigationResponse>('/investigations/unified', { method: 'POST', body: JSON.stringify(body) })
      appendHistory(items => items.map(item => item.id === pendingId ? { ...item, answer, pending: false } : item))
      void budget.refetch()
    } catch (error) {
      appendHistory(items => items.map(item => item.id === pendingId
        ? { ...item, pending: false, error: (error as Error).message || 'Investigation could not be completed.' } : item))
      void budget.refetch()
    } finally { setSending(false) }
  }

  const readiness = availability.data?.investigator_status
  const readinessLabel = readiness === 'READY' ? 'Investigator ready'
    : readiness === 'PROVIDER_UNCONFIGURED' ? 'Provider not configured'
      : readiness === 'DISABLED' ? 'Investigator disabled' : availability.isLoading ? 'Checking access…' : 'Select authorized cases'

  return <section className={`investigator-page unified-investigator ${fullscreen ? 'investigator-fullscreen' : ''}`}>
    <header className="investigator-heading">
      <div><span className="eyebrow">ANALYST COPILOT</span><h1>Investigator</h1>
        <p>One evidence-first workspace for a case, a selection, or a complete execution.</p></div>
      <span className="investigator-readonly"><BrainCircuit size={15}/> READ ONLY</span>
    </header>
    <div className="investigator-toolbar unified-toolbar">
      <label className="run-picker"><span>Execution</span><div className="run-search"><Search size={15}/>
        <input aria-label="Search executions by file, date, or run ID" value={runSearch} onChange={event => setRunSearch(event.target.value)} placeholder="Search file, date, or run ID"/></div>
        <select aria-label="Select execution" value={run} onChange={event => changeRun(event.target.value)}>
          <option value="">Select a completed execution</option>{filteredRuns.map(item => <option key={item.run_id} value={item.run_id}>
            {runLabel(item, duplicateIndex(item), duplicateCount(item.archivo))}</option>)}
        </select>
        {detail.data && <small>{localDate(detail.data.inicio)} · {detail.data.n_casos} cases · {detail.data.archivo}</small>}
      </label>
      <div className="budget-strip" aria-label="Investigator budget">
        <b>Investigator budget</b>
        <span>Available <strong>{budget.data ? `$${budget.data.session_remaining_usd.toFixed(3)}` : '—'}</strong></span>
        <span>Reserved <strong>{budget.data ? `$${budget.data.session_reserved_usd.toFixed(3)}` : '—'}</strong></span>
        <span>Consumed <strong>{budget.data ? `$${budget.data.session_spent_usd.toFixed(3)}` : '—'}</strong></span>
      </div>
    </div>
    {runs.error && <p className="inline-error">{(runs.error as Error).message}</p>}
    {detail.error && <p className="inline-error">{(detail.error as Error).message}</p>}
    <div className={`case-selection-panel ${selectionOpen ? 'open' : 'collapsed'}`}>
      <div className="multi-picker-head">
        <div><b>Case selection</b><small>{selectedCount} / {cases.length} selected{allCases ? ' · execution scope' : ''}</small></div>
        <label className="all-cases-toggle"><input type="checkbox" checked={allCases}
          onChange={event => { setAllCases(event.target.checked); setExcludedCases([]); setSelectedCases([]) }}/><span>Select entire execution</span></label>
        <button className="subtle-button" onClick={() => setSelectionOpen(value => !value)} aria-expanded={selectionOpen}>
          {selectionOpen ? 'Collapse selection' : 'Edit selection'}</button>
      </div>
      {allCases && excludedCases.length > 0 && <p className="selection-note">Full-execution aggregate excluding {excludedCases.length} unchecked case(s).</p>}
      {!selectionOpen && <div className="selected-case-aliases">{chosenRefs.slice(0, 12).map(ref => <span key={ref}>{ref}</span>)}{selectedCount > 12 && <span>+{selectedCount - 12} more</span>}</div>}
      {selectionOpen && <>
        <div className="multi-filters">
          <label className="case-search"><Search size={14}/><input aria-label="Search case aliases" placeholder="Search case alias" value={caseSearch} onChange={event => setCaseSearch(event.target.value)}/></label>
          <select aria-label="Filter by category" value={categoryFilter} onChange={event => setCategoryFilter(event.target.value)}><option value="ALL">All categories</option>{categories.map(item => <option key={item}>{item}</option>)}</select>
          <select aria-label="Filter by priority" value={priorityFilter} onChange={event => setPriorityFilter(event.target.value)}><option value="ALL">All priorities</option>{priorities.map(item => <option key={item}>{item}</option>)}</select>
          <select aria-label="Filter by HITL" value={hitlFilter} onChange={event => setHitlFilter(event.target.value)}><option value="ALL">All HITL states</option><option value="YES">HITL review</option><option value="NO">No HITL</option></select>
          <button className="subtle-button" onClick={selectAllFiltered} disabled={!filteredCases.length || (filteredCases.length > 20 && filteredCases.length !== cases.length)}>
            Select all filtered</button>
          <button className="subtle-button" onClick={clearSelection} disabled={!selectedCount}>Clear selection</button>
        </div>
        {filteredCases.length > 20 && filteredCases.length !== cases.length && <p className="selection-note">Filtered groups over 20 cases are not sent as raw selections. Select the entire execution for aggregate analysis.</p>}
        <div className="case-checklist" aria-label="Select authorized cases">{filteredCases.map(item => <label key={item.case_ref}>
          <input type="checkbox" checked={isSelected(item.case_ref)} disabled={allCases && !isSelected(item.case_ref) && excludedCases.length >= 20 || !allCases && !isSelected(item.case_ref) && selectedCases.length >= 20}
            onChange={() => toggleCase(item.case_ref)}/><b>{item.case_ref}</b><span>{item.categoria}</span><small>{item.prioridad} · {item.escalado_humano ? 'HITL' : 'No HITL'}</small></label>)}
          {!filteredCases.length && <span className="empty-inline">No cases match these filters.</span>}</div>
      </>}
    </div>
    <div className={`investigator-workspace ${fullscreen ? 'expanded' : ''}`}>
      <div className="workspace-title"><div><span className="workspace-spark"><Sparkles size={16}/></span><div><b>Investigation</b>
          <small>{selectedCount === cases.length && selectedCount > 0 ? 'Complete execution' : `${selectedCount} authorized case(s)`}</small></div></div>
        <button className="expand-chat" onClick={() => setFullscreen(value => !value)} aria-label={fullscreen ? 'Exit full screen chat' : 'Expand chat to full screen'} title={fullscreen ? 'Exit full screen' : 'Expand chat'}>
          {fullscreen ? <Minimize2 size={17}/> : <Maximize2 size={17}/>}<span>{fullscreen ? 'Exit full screen' : 'Expand chat'}</span></button>
      </div>
      <div className="chat-history" ref={chatRef} aria-live="polite">
        {!history.length && <div className="chat-welcome"><div className="welcome-icon"><BrainCircuit size={21}/></div>
          <h2>What would you like to investigate?</h2>
          <p>Select one case, a group of cases, or the entire execution. The backend chooses an evidence path within that scope.</p>
          <div className="chat-suggestions">{['Which rules were activated and what do they mean?', 'What patterns are common across these cases?', 'Which rules occur most often and what is the human review load?']
            .map(value => <button key={value} onClick={() => setQuestion(value)} disabled={!selectedCount}>{value}</button>)}</div>
        </div>}
        {history.map(item => <article key={item.id} className={`chat-turn ${item.role}`}>
          {item.role === 'analyst' ? <><b>You</b><p>{item.question}</p></> : <><b>FRAUDGUARD INVESTIGATOR</b>
            {item.pending ? <p className="pending-answer">Reviewing authorized evidence…</p> : item.error ? <p className="inline-error">{item.error}</p> : item.answer && <>
              <div className="answer-status-row"><span className={`answer-status ${item.answer.status.toLowerCase()}`}>{item.answer.status}</span>
                <span>{item.answer.response_mode.replaceAll('_', ' ')}</span><span>{Math.round(item.answer.budget.latency_ms ?? 0)} ms</span></div>
              <p className="answer-text">{item.answer.response}</p>
              {item.answer.mode === 'FULL_RUN' && <p className="case-scope-note">Aggregated from the complete persisted execution. No raw case rows were sent to the model.</p>}
              <details className="answer-details"><summary>Evidence <span>{item.answer.findings.length}</span></summary>
                {item.answer.findings.map(finding => <div className="answer-finding" key={`${finding.evidence_ref}-${finding.source}`}>
                  <div><b>{finding.source.replaceAll('_', ' ')}</b><code>{finding.evidence_ref}</code></div><p>{finding.summary}</p>
                  {Object.keys(finding.facts).length > 0 && <dl>{Object.entries(finding.facts).map(([key, value]) => <div key={key}><dt>{key.replaceAll('_', ' ')}</dt><dd>{value == null ? 'Unavailable' : String(value)}</dd></div>)}</dl>}
                </div>)}
              </details>
              <details className="answer-details"><summary>Tools & limitations <span>{item.answer.tools_used.length}</span></summary>
                <div className="detail-pills">{item.answer.tools_used.map(tool => <code key={tool}>{tool}</code>)}</div>
                {item.answer.data_gaps.length > 0 && <p className="detail-note">Unavailable sources: {item.answer.data_gaps.join(', ')}</p>}
                {item.answer.limitations.length > 0 && <p className="detail-note">Limitations: {item.answer.limitations.join(', ')}</p>}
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
          placeholder="Ask about selected cases or the execution…" disabled={sending || readiness !== 'READY' || !selectedCount}/>
        <button className="primary" onClick={() => void send()} disabled={sending || readiness !== 'READY' || question.trim().length < 3 || !selectedCount}>
          <Send size={16}/>{sending ? 'Investigating…' : 'Send'}</button>
        <small>High Capacity: 15 model requests · 12 MCP tools · 180 seconds · up to $0.25 per investigation.</small>
      </div>
    </div>
    <footer className={`investigator-status ${readiness === 'READY' ? 'ready' : ''}`}><span className="status-dot"/>
      <b>{readinessLabel}</b><span>{readiness === 'READY' ? 'Provider request occurs only after you submit a question.' : 'No request is sent until you submit a question.'}</span>
      <span className="selected-count">{selectedCount}/{cases.length} selected</span>
    </footer>
  </section>
}
