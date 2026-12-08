import { digest, hash, integer, object, requireThat, when } from './codec.js';
import { seal, unseal } from './signing.js';
import { emptyRoot,maximum } from './merkle.js';
import { configHash } from '../partners/policy.js';

export function checkpointBody(config,size,root,issuedAt) {
  const value={catalog:config.catalog,trust:configHash(config),size,root,issuedAt};
  parseCheckpoint(value,config);
  return value;
}
function parseCheckpoint(body,config) {
  object(body,['catalog','trust','size','root','issuedAt'],'目录检查点');
  requireThat(body.catalog===config.catalog && body.trust===configHash(config),'config','检查点所属信任目录不符');
  integer(body.size,0,maximum,'记录数');
  digest(body.root,'树根');
  when(body.issuedAt);
  requireThat(body.size>0||body.root===emptyRoot,'proof','空目录根不符');
}
export function signCheckpoint(config,body,key) {
  parseCheckpoint(body,config);
  return seal('checkpoint',body,key,config.authority);
}
export function verifyCheckpoint(config,envelope) {
  const body=unseal('checkpoint',envelope,config.authority);
  parseCheckpoint(body,config);
  return body;
}
export function witnessBody(config,name,checkpoint) {
  const checked=verifyCheckpoint(config,checkpoint);
  return {catalog:config.catalog,trust:checked.trust,witness:name,checkpoint:hash(checkpoint)};
}
export function signWitness(config,name,checkpoint,key) {
  const match=config.witnesses.find(w=>w.id===name);
  requireThat(match,'identity','见证方没有被登记');
  return seal('witness',witnessBody(config,name,checkpoint),key,match.key);
}
export function verifyWitnesses(config,checkpoint,envelopes) {
  const body=verifyCheckpoint(config,checkpoint);
  requireThat(Array.isArray(envelopes)&&envelopes.length===config.witnesses.length,'witness','必须提供所有独立见证');
  const names=new Set();
  for(const envelope of envelopes) {
    object(envelope,['body','signature'],'见证信封');
    object(envelope.body,['catalog','trust','witness','checkpoint'],'见证内容');
    const witness=config.witnesses.find(w=>w.id===envelope.body.witness);
    requireThat(witness&&!names.has(witness.id),'witness','见证者无效或重复');
    unseal('witness',envelope,witness.key);
    requireThat(hash(envelope.body)===hash(witnessBody(config,witness.id,checkpoint)),'witness','见证不是对此检查点作出');
    names.add(witness.id);
  }
  return body;
}
