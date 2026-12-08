import {canonical,hash,identifier,integer,requireThat} from '../ledger/codec.js';
import {atomic,binding} from '../ledger/store.js';
import {verifiedBundle,clientHead} from './adopt.js';
import {observation,decide} from './inspect.js';
import {rootOf,emptyRoot} from '../ledger/merkle.js';
import {compareProjection} from '../partners/projection.js';
import {compareAnchor} from '../ledger/material.js';

export function explain(db,request) {
  identifier(request,'观察请求');
  return atomic(db,()=>{
    const {config}=binding(db);
    const row=db.prepare('SELECT * FROM checks WHERE request=?').get(request);
    requireThat(row,'unknown_request','没有此历史观察');
    const obs=observation(JSON.parse(row.observation));
    let checkpoint=null, material=null, prior=null;
    if(row.checkpoint) {
      const view=db.prepare('SELECT * FROM views WHERE digest=?').get(row.checkpoint);
      requireThat(view,'integrity','历史决定缺少原目录');
      material=JSON.parse(view.document);
      const checked=verifiedBundle(config,material);
      checkpoint=material.material.checkpoint;
      requireThat(hash(checkpoint)===row.checkpoint&&view.accepted<=obs.observedAt,'integrity','历史采用元数据不符');
      prior=checked.states.get(obs.name)??null;
    }
    const actual=decide(config,checkpoint,prior,obs);
    requireThat(canonical(actual)===row.result,'integrity','历史决定与原目录证据不符');
    return {observation:obs,result:actual,material};
  },true);
}
export function history(db,{after='',limit=50}={}) {
  requireThat(typeof after==='string'&&after.length<=48,'format','异常请求游标');
  integer(limit,1,100,'每页数量');
  return atomic(db,()=>{
    binding(db);
    const rows=db.prepare('SELECT request,observed,result FROM checks WHERE request>? ORDER BY request LIMIT ?')
      .all(after,limit+1);
    const page=rows.slice(0,limit);
    return {entries:page.map(r=>({request:r.request,observedAt:r.observed,result:JSON.parse(r.result)})),
      next:rows.length>limit?page.at(-1).request:null};
  },true);
}
export function auditClient(db) {
  return atomic(db,()=>{
    const {config}=binding(db);
    let horizon={size:0,root:emptyRoot,issued:0};
    let checked=null;
    const issues=[];
    const snapshots=new Map();
    const views=db.prepare('SELECT * FROM views ORDER BY accepted,ROWID').all();
    let accepted=0;
    for(const row of views) {
      try {
        const bundle=JSON.parse(row.document);
        checked=verifiedBundle(config,bundle);
        compareAnchor(bundle.material,horizon,checked);
        const {checkpoint:c,checkpointDigest}=checked;
        requireThat(row.digest===checkpointDigest&&row.size===c.size&&row.issued===c.issuedAt&&
          row.accepted>=accepted&&row.accepted>=c.issuedAt&&row.accepted-c.issuedAt<=config.maxAge,
          'integrity','目录采用记录不一致');
        horizon={size:c.size,root:c.root,issued:c.issuedAt};
        accepted=row.accepted;
        snapshots.set(row.digest,{...checked,bundle,accepted});
      } catch(error) {
        issues.push({reason:error.code??'unreadable',view:row.digest});
      }
    }
    const top=clientHead(db);
    for(const field of ['size','root','issued']) if(horizon[field]!==top[field]) issues.push({reason:'head_'+field});
    if(top.accepted!==accepted) issues.push({reason:'head_accepted'});
    const stored=db.prepare('SELECT position,digest,document FROM local_entries ORDER BY position').all();
    if(!checked) {
      if(stored.length||!compareProjection(db,new Map())) issues.push({reason:'unbound_projection'});
    } else {
      if(stored.length!==checked.digests.length || stored.some((r,i)=>r.position!==i||
        r.digest!==checked.digests[i]||hash(JSON.parse(r.document))!==r.digest)) issues.push({reason:'entry_projection'});
      if(!compareProjection(db,checked.states)) issues.push({reason:'service_projection'});
    }
    for(const row of db.prepare('SELECT * FROM checks ORDER BY observed,request').all()) {
      try {
        const obs=observation(JSON.parse(row.observation));
        const view=snapshots.get(row.checkpoint);
        requireThat((!row.checkpoint||view)&&(!view||view.accepted<=row.observed)&&obs.observedAt===row.observed,
          'integrity','历史决定缺有效材料');
        const expected=decide(config,view?.bundle.material.checkpoint??null,view?.states.get(obs.name)??null,obs);
        requireThat(canonical(expected)===row.result,'integrity','历史决定不能复算');
      } catch(error) {
        issues.push({reason:error.code??'unreadable',request:row.request});
      }
    }
    return {ok:issues.length===0,issues};
  },true);
}
