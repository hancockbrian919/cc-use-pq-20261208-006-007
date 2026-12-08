import {canonical,hash,object,requireThat,when} from '../ledger/codec.js';
import {configHash,configuration} from '../partners/policy.js';
import {verifiedBundle} from './adopt.js';
import {observation,decide} from './inspect.js';
import {verifyConsistency,emptyRoot} from '../ledger/merkle.js';

// The independently retained trust configuration is required for every verification.
export function verifyDecision(raw,expectedTrust,report) {
  const config=configuration(raw);
  requireThat(configHash(config)===expectedTrust,'config','外部信任摘要不符');
  object(report,['observation','result','material'],'历史核查文书');
  const obs=observation(report.observation);
  let checkpoint=null;
  let state=null;
  if(report.material!==null) {
    const verified=verifiedBundle(config,report.material);
    checkpoint=report.material.material.checkpoint;
    state=verified.states.get(obs.name)??null;
  }
  const outcome=decide(config,checkpoint,state,obs);
  requireThat(canonical(outcome)===canonical(report.result),'integrity','报告结论与所附认证材料不符');
  return {verified:true,result:outcome};
}

export function verifyGrowth(raw,expectedTrust,previous,latest,proof) {
  const config=configuration(raw);
  requireThat(configHash(config)===expectedTrust,'config','外部信任摘要不符');
  const old=verifiedBundle(config,previous).checkpoint;
  const current=verifiedBundle(config,latest).checkpoint;
  requireThat(current.size>=old.size&&current.issuedAt>=old.issuedAt,'rollback','目录前沿倒退');
  requireThat(proof.previousSize===old.size&&proof.size===current.size,'proof','增长证明范围不符');
  verifyConsistency(proof,old.root,current.root);
  return {verified:true,previousSize:old.size,size:current.size,root:current.root};
}
