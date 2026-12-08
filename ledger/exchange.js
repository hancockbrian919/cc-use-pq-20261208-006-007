import {digest,integer,object,list,requireThat,hash} from './codec.js';
import {atomic,binding} from './store.js';
import {verifyCheckpoint} from './checkpoint.js';
import {consistency,maximum,rootOf} from './merkle.js';
import {entries} from './log.js';
import {replay} from '../partners/projection.js';

function checkpoints(db,digest) {
  const row=db.prepare('SELECT document FROM checkpoints WHERE digest=?').get(digest);
  requireThat(row,'unknown_checkpoint','指定检查点未在此台生成');
  return JSON.parse(row.document);
}
export function growthProof(db,request) {
  object(request,['previous','latest'],'增长申请');
  digest(request.previous);
  digest(request.latest);
  return atomic(db,()=>{
    const {config}=binding(db);
    const previous=checkpoints(db,request.previous);
    const latest=checkpoints(db,request.latest);
    const a=verifyCheckpoint(config,previous);
    const b=verifyCheckpoint(config,latest);
    requireThat(a.size<=b.size&&a.issuedAt<=b.issuedAt,'rollback','指定检查点前沿倒序');
    const docs=entries(db,b.size);
    requireThat(docs.length===b.size,'integrity','缺目标检查点原件');
    const materials=docs.map((row,index)=>{
      const env=JSON.parse(row.document);
      requireThat(index===row.position&&hash(env)===row.digest,'integrity','目录原件位置不一致');
      return env;
    });
    const {digests}=replay(config,materials,b.issuedAt);
    requireThat(rootOf(digests)===b.root&&rootOf(digests.slice(0,a.size))===a.root,
      'proof','两个检查点不共用一个连续前缀');
    return {previous,latest,proof:consistency(digests,a.size)};
  },true);
}
export function checkpointHistory(db,after=0,limit=50) {
  integer(after,0,Number.MAX_SAFE_INTEGER,'检查点游标');
  integer(limit,1,100,'每页数量');
  return atomic(db,()=>{
    binding(db);
    const rows=db.prepare('SELECT rowid ordinal,* FROM checkpoints WHERE rowid>? ORDER BY rowid LIMIT ?').all(after,limit+1);
    const page=rows.slice(0,limit);
    return {entries:page.map(row=>({ordinal:row.ordinal,digest:row.digest,size:row.size,
      issuedAt:row.issued,checkpoint:JSON.parse(row.document)})),next:rows.length>limit?page.at(-1).ordinal:null};
  },true);
}
