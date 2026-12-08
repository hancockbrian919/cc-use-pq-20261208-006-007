import {choice,identifier,integer,requireThat,when,canonical} from '../ledger/codec.js';
import {atomic,binding} from '../ledger/store.js';
import {currentAt,uses} from '../partners/policy.js';
import {projection} from '../partners/projection.js';
import {clientHead} from './adopt.js';

export function readiness(db,options) {
  const {now}=options;
  when(now);
  const after=options.after??'';
  const limit=integer(options.limit??50,1,100,'每页数量');
  if(options.organization!==undefined) identifier(options.organization,'合作单位');
  if(options.use!==undefined) choice(options.use,uses,'用途');
  requireThat(typeof after==='string'&&after.length<=95,'format','游标格式不符');
  return atomic(db,()=>{
    const {config}=binding(db);
    const head=clientHead(db);
    requireThat(now>=head.accepted,'time','查询时刻早于采用时刻');
    const freshness=head.document
      ? now-head.issued<=config.maxAge?'current':'expired'
      : 'missing';
    const all=projection(db).filter(state=>state.name>after&&
      (options.organization===undefined||state.organization===options.organization)&&
      (options.use===undefined||state.details.use===options.use||state.state==='withdrawn'));
    const selected=all.slice(0,limit);
    const entries=selected.map(state=>{
      const status=currentAt(state,now);
      const ready=status==='active'&&freshness==='current';
      return {name:state.name,organization:state.organization,serial:state.serial,digest:state.digest,
        use:state.details.use??null,until:state.details.until??null,state:status,ready,
        reason:ready?'current':freshness!=='current'?freshness:status};
    });
    return {catalog:config.catalog,asOf:now,freshness,checkpoint:head.document?JSON.parse(head.document):null,
      entries,next:all.length>limit?selected.at(-1).name:null};
  },true);
}
