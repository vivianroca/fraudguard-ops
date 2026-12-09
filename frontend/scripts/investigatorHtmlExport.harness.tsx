import React from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { InvestigatorWorkspace, type ResolutionInvestigationContext } from '../src/InvestigatorWorkspace'

const operationalRunId = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
const resolutionContext: ResolutionInvestigationContext = {
  resolutionRunId: 'cccccccccccccccccccccccccccccccc',
  scopeKey: 'fixture-selection',
  scopeLabel: 'Selected Resolution cases',
  caseRefs: ['CASE-0001'], allCases: false,
  groups: { group_a: ['CASE-0001'], group_b: [] },
}
const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })

function Harness() {
  return <QueryClientProvider client={queryClient}>
    <div id="analyst"><InvestigatorWorkspace selectedRun={operationalRunId} onRun={() => undefined}/></div>
    <div id="resolution"><InvestigatorWorkspace selectedRun={operationalRunId} onRun={() => undefined}
      embedded resolutionContext={resolutionContext}/></div>
  </QueryClientProvider>
}

createRoot(document.getElementById('root')!).render(<Harness />)
