import {digest,hash,integer,canonical,object,requireThat,when} from '../ledger/codec.js';
import {atomic,binding} from '../ledger/store.js';
import {verifyCheckpoint,witnessBody} from '../ledger/checkpoint.js';
import {unseal} from '../ledger/signing.js';
import {verifiedMaterial} from '../ledger/material.js';
import {configHash,configuration} from '../partners/policy.js';

export function witnessRecord(db,checkpointDigest) {
  digest(checkpointDigest);
  return atomic(db,()=>{
    const {config}=binding(db);
    const row=db.prepare('SELECT * FROM signed WHERE digest=?').get(checkpointDigest);
    requireThat(row,'missing','没有此检查点的见证记录');
    const material=JSON.parse(row.material);
    const envelope=JSON.parse(row.document);
    const checked=verifiedMaterial(config,material);
    requireThat(checked.checkpointDigest===checkpointDigest,'integrity','见证原件不对应索引');
    const witness=config.witnesses.find(item=>item.id===envelope.body.witness);
    requireThat(witness,'integrity','见证身份没有登记');
    const body=unseal('witness',envelope,witness.key);
    requireThat(canonical(body)===canonical(witnessBody(config,witness.id,material.checkpoint)),
      'integrity','见证签名没有对应原件');
    return {material,witness:envelope,observedAt:row.observed};
  },true);
}
export function disagreementRecord(db,candidateDigest) {
  digest(candidateDigest);
  return atomic(db,()=>{
    binding(db);
    const row=db.prepare('SELECT * FROM disagreements WHERE digest=?').get(candidateDigest);
    requireThat(row,'missing','没有与此候选对应的已存分歧');
    const checkpoint=JSON.parse(row.document);
    const anchor=JSON.parse(row.anchor);
    const approval=db.prepare('SELECT document FROM signed WHERE digest=?').get(hash(anchor));
    requireThat(approval,'integrity','分歧缺见证原件');
    return {candidate:checkpoint,anchor,witness:JSON.parse(approval.document),observedAt:row.observed,reason:row.reason};
  },true);
}
export function verifyDisagreement(raw,trust,record) {
  const config=configuration(raw);
  requireThat(configHash(config)===trust,'config','外部信任不符');
  object(record,['candidate','anchor','witness','observedAt','reason'],'分歧取证');
  const cp=verifyCheckpoint(config,record.candidate);
  const base=verifyCheckpoint(config,record.anchor);
  const name=record.witness?.body?.witness;
  const identity=config.witnesses.find(w=>w.id===name);
  requireThat(identity,'identity','见证身份不符');
  const body=unseal('witness',record.witness,identity.key);
  requireThat(canonical(body)===canonical(witnessBody(config,name,record.anchor)),
    'integrity','见证签名并非旧检查点');
  when(record.observedAt);
  requireThat(record.observedAt>=cp.issuedAt && record.observedAt>=base.issuedAt,'time','记录早于声明');
  const conflict=cp.size===base.size&&cp.root!==base.root;
  const rollback=cp.size<base.size||cp.issuedAt<base.issuedAt;
  const supported=record.reason==='rollback'?rollback:record.reason==='same-size-conflict'&&conflict;
  requireThat(supported,'proof','两份声明未支持所称分歧');
  return {verified:true,reason:record.reason,candidate:hash(record.candidate),anchor:hash(record.anchor),witness:name};
}
export function witnessedHistory(db,after=0,limit=50) {
  integer(after,0,Number.MAX_SAFE_INTEGER,'见证游标');
  integer(limit,1,100,'见证条数');
  return atomic(db,()=>{
    binding(db);
    const rows=db.prepare('SELECT rowid ordinal,digest,size,issued,observed,document FROM signed WHERE rowid>? ORDER BY rowid LIMIT ?')
      .all(after,limit+1);
    const page=rows.slice(0,limit);
    return {entries:page.map(r=>({ordinal:r.ordinal,digest:r.digest,size:r.size,
      issuedAt:r.issued,observedAt:r.observed,witness:JSON.parse(r.document)})),next:rows.length>limit?page.at(-1).ordinal:null};
  },true);
}
