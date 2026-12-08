import {hash,requireThat,object} from '../ledger/codec.js';
import {atomic,binding} from '../ledger/store.js';
import {verifyCheckpoint,witnessBody} from '../ledger/checkpoint.js';
import {unseal} from '../ledger/signing.js';
import {compareAnchor,verifiedMaterial} from '../ledger/material.js';
import {emptyRoot} from '../ledger/merkle.js';

export function auditWitness(db) {
  return atomic(db,()=>{
    const {config}=binding(db);
    const head=db.prepare('SELECT * FROM head WHERE singleton=1').get();
    requireThat(head,'unbound','见证尚未初始化');
    const identity=config.witnesses.find(w=>w.id===head.witness);
    const issues=[];
    if(!identity) return {ok:false,issues:[{reason:'identity'}]};
    const records=db.prepare('SELECT * FROM signed ORDER BY observed,ROWID').all();
    let prior={size:0,root:emptyRoot,issued:0};
    let lastObserved=0;
    for(const record of records) {
      try {
        const signed=JSON.parse(record.document);
        const body=unseal('witness',signed,identity.key);
        const material=JSON.parse(record.material);
        const checked=verifiedMaterial(config,material);
        const cp=checked.checkpoint;
        compareAnchor(material,prior,checked);
        requireThat(checked.checkpointDigest===record.digest&&record.size===cp.size&&record.issued===cp.issuedAt&&
          record.observed>=lastObserved&&record.observed>=cp.issuedAt&&record.observed-cp.issuedAt<=config.maxAge,
          'integrity','见证原件与登记时点不符');
        prior={size:cp.size,root:cp.root,issued:cp.issuedAt};
        lastObserved=record.observed;
        object(body,['catalog','trust','witness','checkpoint'],'见证内容');
        requireThat(body.catalog===config.catalog&&body.trust===binding(db).trust&&
          body.witness===head.witness&&body.checkpoint===record.digest&&record.size<=head.size,
          'integrity','见证签署索引与身份或大小不符');
      } catch(error) {
        issues.push({digest:record.digest,reason:error.code??'unreadable'});
      }
    }
    if(head.document) {
      try {
        const checkpoint=JSON.parse(head.document);
        const body=verifyCheckpoint(config,checkpoint);
        const approval=records.find(r=>r.digest===hash(checkpoint));
        requireThat(body.size===head.size&&body.root===head.root&&body.issuedAt===head.issued&&approval&&
          prior.size===head.size&&prior.root===head.root&&prior.issued===head.issued,
          'integrity','见证前沿无签署依据');
      } catch(error) {
        issues.push({reason:error.code??'unreadable',scope:'head'});
      }
    } else if(head.size||head.root!==emptyRoot||head.issued||records.length) {
      issues.push({reason:'head_integrity'});
    }
    for(const row of db.prepare('SELECT * FROM disagreements').all()) {
      try {
        const checkpoint=JSON.parse(row.document);
        const cp=verifyCheckpoint(config,checkpoint);
        const old=verifyCheckpoint(config,JSON.parse(row.anchor));
        requireThat(records.some(record=>record.digest===hash(JSON.parse(row.anchor))) &&
          row.observed>=cp.issuedAt&&(row.reason==='rollback'
            ? cp.size<old.size||cp.issuedAt<old.issuedAt : cp.size===old.size&&cp.root!==old.root),
          'integrity','分歧未获已见证前沿支持');
        requireThat(hash(checkpoint)===row.digest&&['rollback','same-size-conflict'].includes(row.reason),
          'integrity','分歧索引不符');
      } catch(error) {
        issues.push({reason:error.code??'unreadable',scope:'disagreement'});
      }
    }
    return {ok:issues.length===0,issues};
  },true);
}
