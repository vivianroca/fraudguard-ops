import test from 'node:test'
import assert from 'node:assert/strict'
import { filterInvestigatorPopulation, investigatorRuleCounts, investigatorScoreBins } from '../src/investigatorAnalytics.ts'

const cases = [
  {case_ref:'CASE-0001',categoria:'A',prioridad:'Alta',score_reglas:.2,score_modelo:.25,monto_total:100,reglas_activadas:['R05'],escalado_humano:true},
  {case_ref:'CASE-0002',categoria:'A',prioridad:'Media',score_reglas:.75,monto_total:300,reglas_activadas:['R05','R08'],escalado_humano:false},
  {case_ref:'CASE-0003',categoria:'B',prioridad:'Alta',score_reglas:.25,monto_total:80,reglas_activadas:[],escalado_humano:false},
]

test('combined filters operate on persisted fields and return only matching aliases',()=>{
  const result=filterInvestigatorPopulation(cases,{category:'A',priority:'Alta',hitl:'YES',scoreMin:.2,scoreMax:.3,rule:'R05',ruleCount:'1',amountMin:90,amountMax:120})
  assert.deepEqual(result.map(item=>item.case_ref),['CASE-0001'])
  assert.equal(cases.length,3)
})

test('score EDA and rule frequencies use the filtered population denominator',()=>{
  const filtered=filterInvestigatorPopulation(cases,{category:'A'})
  assert.deepEqual(investigatorRuleCounts(filtered),{R05:2,R08:1})
  const bins=investigatorScoreBins(filtered)
  assert.equal(bins.reduce((sum,item)=>sum+item.count,0),2)
  assert.equal(bins[2].count,1)
  assert.equal(bins[7].count,1)
})

test('filtering an existing selection never changes the explicit aliases',()=>{
  const selected=['CASE-0001','CASE-0003']
  const visible=filterInvestigatorPopulation(cases,{category:'A'}).map(item=>item.case_ref)
  const hidden=selected.filter(ref=>!visible.includes(ref))
  assert.deepEqual(hidden,['CASE-0003'])
  assert.deepEqual(selected,['CASE-0001','CASE-0003'])
})

for (const size of [27,95,200]) test(`filters and EDA preserve the ${size}-case population`,()=>{
  const population=Array.from({length:size},(_,index)=>({
    case_ref:`CASE-${String(index+1).padStart(4,'0')}`,categoria:index%2?'B':'A',
    prioridad:index%3?'Media':'Alta',score_reglas:(index%10)/10,
    monto_total:100+index,reglas_activadas:index%4?['R05']:[],escalado_humano:index%5===0,
  }))
  const filtered=filterInvestigatorPopulation(population,{})
  assert.equal(filtered.length,size)
  assert.equal(investigatorScoreBins(filtered).reduce((sum,bin)=>sum+bin.count,0),size)
  assert.equal(Object.values(investigatorRuleCounts(filtered)).reduce((sum,count)=>sum+count,0),Math.floor(size*.75))
})
