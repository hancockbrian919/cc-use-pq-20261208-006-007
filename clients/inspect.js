import {canonical,choice,digest,hash,identifier,object,requireThat,when} from '../ledger/codec.js';
import {atomic,binding} from '../ledger/store.js';
import {uses,currentAt} from '../partners/policy.js';
import {getService} from '../partners/projection.js';
import {clientHead,latestObservation} from './adopt.js';

export function observation(raw) {
  object(raw,['request','name','use','pin','observedAt'],'合成通信观察');
  identifier(raw.request,'观察请求号');
  requireThat(typeof raw.name==='string'&&/^[a-z0-9-]+\.[a-z0-9-]+\.invalid$/.test(raw.name)
    && raw.name.length<=95,'format','仅接收合成 .invalid 服务名');
  choice(raw.use,uses,'观察用途');
  digest(raw.pin,'观察证书指纹');
  when(raw.observedAt);
  return raw;
}
export function decide(config,checkpoint,current,obs) {
  const report={name:obs.name,request:obs.request,use:obs.use,observedAt:obs.observedAt,
    checkpoint,service:current?{organization:current.organization,serial:current.serial,digest:current.digest}:null};
  if(!checkpoint) return {...report,eligible:false,reason:'no_checkpoint'};
  if(obs.observedAt<checkpoint.body.issuedAt) return {...report,eligible:false,reason:'observation_before_checkpoint'};
  if(obs.observedAt-checkpoint.body.issuedAt>config.maxAge) return {...report,eligible:false,reason:'stale_checkpoint'};
  const status=currentAt(current,obs.observedAt);
  if(status!=='active') return {...report,eligible:false,reason:status};
  if(current.details.use!==obs.use) return {...report,eligible:false,reason:'purpose_mismatch'};
  if(current.details.pin!==obs.pin) return {...report,eligible:false,reason:'pin_mismatch'};
  return {...report,eligible:true,reason:'matched'};
}
export function inspect(db,input) {
  const obs=observation(input);
  return atomic(db,()=>{
    const {config}=binding(db);
    const current=clientHead(db);
    const prior=db.prepare('SELECT observation,result FROM checks WHERE request=?').get(obs.request);
    if(prior) {
      requireThat(prior.observation===canonical(obs),'request_conflict','请求号已用于其他观察');
      return {...JSON.parse(prior.result),replayed:true};
    }
    requireThat(obs.observedAt>=current.accepted && obs.observedAt>=latestObservation(db),'time','新观察早于已采用状态或上一观察');
    const checkpoint=current.document?JSON.parse(current.document):null;
    const state=getService(db,obs.name);
    const result=decide(config,checkpoint,state,obs);
    db.prepare('INSERT INTO checks VALUES(?,?,?,?,?)')
      .run(obs.request,obs.observedAt,checkpoint?hash(checkpoint):'',canonical(obs),canonical(result));
    return {...result,replayed:false};
  });
}
