import { canonical,hash,integer,list,object,requireThat } from './codec.js';
import { verifyCheckpoint } from './checkpoint.js';
import { rootOf,verifyConsistency,verifyInclusion,maximum } from './merkle.js';
import { replay } from '../partners/projection.js';
import { verifyChange } from '../partners/policy.js';

export function verifiedMaterial(config,material) {
  object(material,['checkpoint','entries','proof'],'目录材料');
  const checkpoint=verifyCheckpoint(config,material.checkpoint);
  list(material.entries,checkpoint.size,checkpoint.size,'原始授权');
  const state=replay(config,material.entries,checkpoint.issuedAt);
  requireThat(rootOf(state.digests)===checkpoint.root,'proof','目录原件未形成承诺根');
  return {...state,checkpoint,checkpointDigest:hash(material.checkpoint)};
}
export function compareAnchor(material,head,checked) {
  const {checkpoint,digests}=checked;
  requireThat(checkpoint.size>=head.size,'rollback','目录记录数倒退');
  requireThat(checkpoint.issuedAt>=head.issued,'rollback','检查点签署时间倒退');
  requireThat(material.proof.previousSize===head.size && material.proof.size===checkpoint.size,
    'proof','一致性证明未指向实际已认可锚点');
  verifyConsistency(material.proof,head.root,checkpoint.root);
  requireThat(rootOf(digests.slice(0,head.size))===head.root,'proof','原件未延续已认可锚点');
  if(head.size===checkpoint.size) requireThat(head.root===checkpoint.root,'proof','同大小检查点根不同');
}
export function verifiedEntry(config,record) {
  object(record,['checkpoint','entry','proof'],'条目取证');
  const checkpoint=verifyCheckpoint(config,record.checkpoint);
  const body=verifyChange(config,record.entry);
  requireThat(body.at<=checkpoint.issuedAt,'time','变更晚于检查点');
  requireThat(record.proof.size===checkpoint.size&&record.proof.leaf===hash(record.entry),'proof','包含证明未绑定原件');
  verifyInclusion(record.proof,checkpoint.root);
  return {checkpoint,entry:body,position:record.proof.index,digest:record.proof.leaf};
}
