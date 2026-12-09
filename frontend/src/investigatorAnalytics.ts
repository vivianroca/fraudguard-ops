export type InvestigatorCaseRow = {
  case_ref: string; categoria: string; prioridad: string; score_modelo?: number | null;
  score_reglas: number; monto_total: number; reglas_activadas: string[]; escalado_humano: boolean
}
export type InvestigatorPopulationFilters = {
  search?: string; category?: string; priority?: string; hitl?: 'ALL'|'YES'|'NO';
  scoreMin?: number | string; scoreMax?: number | string; rule?: string; ruleCount?: string;
  amountMin?: number | string; amountMax?: number | string
}
export const investigatorScore = (item: InvestigatorCaseRow) => item.score_modelo ?? item.score_reglas

export function filterInvestigatorPopulation<T extends InvestigatorCaseRow>(rows: T[], filters: InvestigatorPopulationFilters): T[] {
  const search = filters.search?.trim().toLowerCase() ?? ''
  return rows.filter(item => {
    const score = investigatorScore(item)
    const rules = item.reglas_activadas ?? []
    return (!search || item.case_ref.toLowerCase().includes(search)) &&
      (!filters.category || filters.category === 'ALL' || item.categoria === filters.category) &&
      (!filters.priority || filters.priority === 'ALL' || item.prioridad === filters.priority) &&
      (!filters.hitl || filters.hitl === 'ALL' || (filters.hitl === 'YES') === item.escalado_humano) &&
      (filters.scoreMin === undefined || filters.scoreMin === '' || score >= Number(filters.scoreMin)) &&
      (filters.scoreMax === undefined || filters.scoreMax === '' || score <= Number(filters.scoreMax)) &&
      (!filters.rule || filters.rule === 'ALL' || rules.includes(filters.rule)) &&
      (!filters.ruleCount || filters.ruleCount === 'ALL' || (filters.ruleCount === '0' ? rules.length === 0 :
        filters.ruleCount === '3+' ? rules.length >= 3 : rules.length === Number(filters.ruleCount))) &&
      (filters.amountMin === undefined || filters.amountMin === '' || item.monto_total >= Number(filters.amountMin)) &&
      (filters.amountMax === undefined || filters.amountMax === '' || item.monto_total <= Number(filters.amountMax))
  })
}

export function investigatorScoreBins(rows: InvestigatorCaseRow[]) {
  const scores = rows.map(investigatorScore).filter((value): value is number => Number.isFinite(value))
  return Array.from({length:10},(_,index)=>({label:`${index*10}–${index*10+10}%`,min:index/10,max:(index+1)/10,
    count:scores.filter(value=>value>=index/10&&(index===9?value<=1:value<(index+1)/10)).length}))
}

export function investigatorRuleCounts(rows: InvestigatorCaseRow[]) {
  return rows.reduce<Record<string,number>>((counts,item)=>{
    for(const code of new Set(item.reglas_activadas??[])) counts[code]=(counts[code]??0)+1
    return counts
  },{})
}
