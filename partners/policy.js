import { canonical, choice, digest, hash, identifier, integer, list, object, requireThat, when } from '../ledger/codec.js';
import { publicKey, seal, unseal } from '../ledger/signing.js';

export const uses = ['research','exhibition','catalog'];
export function configuration(raw) {
  object(raw,['catalog','authority','witnesses','organizations','maxAge'],'固定信任目录');
  identifier(raw.catalog,'目录');
  publicKey(raw.authority);
  integer(raw.maxAge,60000,86400000,'检查点有效毫秒');
  list(raw.witnesses,2,2,'见证方');
  list(raw.organizations,1,32,'合作单位');
  const ids=new Set();
  const keys=new Set([raw.authority]);
  for(const group of [raw.witnesses,raw.organizations]) {
    for(const item of group) {
      object(item,['id','key'],'可信身份');
      identifier(item.id,'身份');
      publicKey(item.key);
      requireThat(!ids.has(item.id)&&!keys.has(item.key),'identity','身份或公钥重复');
      ids.add(item.id);
      keys.add(item.key);
    }
  }
  const sort=group=>[...group].sort((a,b)=>a.id.localeCompare(b.id,'en'));
  return {...raw,witnesses:sort(raw.witnesses),organizations:sort(raw.organizations)};
}
export function configHash(config) {
  return hash(configuration(config));
}
function serviceName(name) {
  requireThat(typeof name==='string' && /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?\.[a-z0-9-]+\.invalid$/.test(name)
    && name.length<=95,'format','仅接收合成 .invalid 服务名');
  return name;
}
export function parseChange(body) {
  object(body,['catalog','organization','name','serial','previous','operation','at','details'],'授权变更');
  identifier(body.catalog,'目录');
  identifier(body.organization,'单位');
  serviceName(body.name);
  integer(body.serial,1,1024,'条目版次');
  digest(body.previous,'上一条目的摘要');
  choice(body.operation,['activate','replace','withdraw'],'授权动作');
  when(body.at);
  if(body.operation==='withdraw') {
    object(body.details,['reason'],'撤回');
    choice(body.details.reason,['retired','misconfigured','expired'],'撤回原因');
  } else {
    object(body.details,['pin','use','until'],'服务许可');
    digest(body.details.pin,'合成证书指纹');
    choice(body.details.use,uses,'服务用途');
    when(body.details.until,'许可截止');
    requireThat(body.details.until>body.at && body.details.until-body.at<=2592000000,'window','许可期限须在 30 天内');
  }
  requireThat(body.name.endsWith('.'+body.organization+'.invalid'),'owner','服务名超出单位名空间');
  return body;
}
export const initialPrevious='0'.repeat(64);
function organization(config,id) {
  const found=config.organizations.find(o=>o.id===id);
  requireThat(found,'owner','未登记的合作单位');
  return found;
}
export function signChange(config,body,key) {
  parseChange(body);
  requireThat(body.catalog===config.catalog,'catalog','目录不符合');
  return seal('change',body,key,organization(config,body.organization).key);
}
export function verifyChange(config,envelope) {
  object(envelope,['body','signature'],'变更信封');
  const body=parseChange(envelope.body);
  requireThat(body.catalog===config.catalog,'catalog','目录不符合');
  unseal('change',envelope,organization(config,body.organization).key);
  return body;
}
export function transition(previous,body,entryDigest) {
  if(!previous) {
    requireThat(body.operation==='activate'&&body.serial===1&&body.previous===initialPrevious,
      'continuity','首版须为激活且使用初始摘要');
  } else {
    requireThat(previous.organization===body.organization&&previous.serial+1===body.serial&&previous.digest===body.previous,
      'continuity','授权版次或前一摘要不连续');
    requireThat(body.at>=previous.at,'time','条目事件时间倒序');
    requireThat(previous.state==='withdrawn'?body.operation==='activate':body.operation!=='activate',
      'transition','当前状态不允许该授权动作');
  }
  const withdrawn=body.operation==='withdraw';
  return {
    name:body.name,organization:body.organization,serial:body.serial,digest:entryDigest,at:body.at,
    state:withdrawn?'withdrawn':'active',details:body.details
  };
}
export function currentAt(value,now) {
  when(now);
  if(!value) return 'unknown_service';
  if(value.state==='withdrawn') return 'withdrawn';
  if(now<value.at) return 'not_effective';
  if(now>=value.details.until) return 'expired';
  return 'active';
}
