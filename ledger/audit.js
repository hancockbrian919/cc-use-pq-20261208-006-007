import {canonical,hash,requireThat,when} from './codec.js';
import {atomic,binding} from './store.js';
import {verifyCheckpoint} from './checkpoint.js';
import {rootOf} from './merkle.js';
import {entries} from './log.js';
import {compareProjection,replay} from '../partners/projection.js';

export function auditLedger(db) {
  return atomic(db,()=>{
    const {config,trust}=binding(db);
    const issues=[];
    const rows=entries(db);
    const documents=[];
    let arrived=0;
    for(const [position,row] of rows.entries()) {
      try {
        when(row.arrived,'归档时刻');
        const material=JSON.parse(row.document);
        requireThat(row.position===position&&hash(material)===row.digest,'integrity','目录位置或材料摘要不符');
        requireThat(row.arrived>=arrived&&row.arrived>=material.body.at,'time','入账记录异常');
        arrived=row.arrived;
        documents.push(material);
      } catch(error) {
        issues.push({position,reason:error.code??'unreadable'});
      }
    }
    try {
      const projected=replay(config,documents,arrived);
      if(!compareProjection(db,projected.states)) issues.push({reason:'service_projection'});
    } catch(error) {
      issues.push({reason:error.code??'unreadable'});
    }
    let previousSize=0;
    for(const row of db.prepare('SELECT * FROM checkpoints ORDER BY issued,size').all()) {
      try {
        const checkpoint=JSON.parse(row.document);
        const body=verifyCheckpoint(config,checkpoint);
        requireThat(hash(checkpoint)===row.digest&&body.size===row.size&&body.issuedAt===row.issued,
          'integrity','检查点索引不符');
        requireThat(body.size>=previousSize&&body.size<=documents.length,'integrity','检查点前沿倒序或超限');
        const prefix=documents.slice(0,body.size);
        const checked=replay(config,prefix,body.issuedAt);
        requireThat(!body.size||rows[body.size-1].arrived<=body.issuedAt,'time','检查点早于入账');
        requireThat(rootOf(checked.digests)===body.root,'integrity','目录原件不能重建检查点树根');
        previousSize=body.size;
      } catch(error) {
        issues.push({checkpoint:row.digest,reason:error.code??'unreadable'});
      }
    }
    return {trust,ok:issues.length===0,issues};
  },true);
}
