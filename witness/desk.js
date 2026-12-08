import { canonical, hash, identifier, object, requireThat, TrustError, when } from '../ledger/codec.js';
import { atomic,bindInside,binding } from '../ledger/store.js';
import { signWitness,verifyCheckpoint } from '../ledger/checkpoint.js';
import { emptyRoot } from '../ledger/merkle.js';
import { compareAnchor,verifiedMaterial } from '../ledger/material.js';

function head(db) {
  const row=db.prepare('SELECT * FROM head WHERE singleton=1').get();
  requireThat(row,'unbound','见证台尚未绑定身份');
  return row;
}
export function bindWitness(db,raw,expectedTrust,name) {
  identifier(name,'见证者');
  return atomic(db,()=>{
    const {config,trust,replayed}=bindInside(db,raw,expectedTrust);
    requireThat(config.witnesses.some(w=>w.id===name),'identity','登记中没有此见证方');
    if(!replayed) db.prepare('INSERT INTO head VALUES(1,?,0,?,0,NULL)').run(name,emptyRoot);
    else requireThat(head(db).witness===name,'identity','此数据库已绑定其他见证身份');
    return {trust,witness:name,replayed};
  });
}
function disagree(db,checkpoint,reason,current,now) {
  const digest=hash(checkpoint);
  const found=db.prepare('SELECT 1 FROM disagreements WHERE digest=?').get(digest);
  if(!found) {
    const {n}=db.prepare('SELECT count(*) n FROM disagreements').get();
    requireThat(n<1024,'capacity','见证分歧存储已达到上限');
    db.prepare('INSERT INTO disagreements VALUES(?,?,?,?,?)').run(digest,canonical(checkpoint),reason,
      current.document,now);
  }
  return {state:'refused',digest,reason,replayed:Boolean(found)};
}
export function endorse(db,material,key,now) {
  when(now,'见证时刻');
  return atomic(db,()=>{
    const {config}=binding(db);
    const current=head(db);
    object(material,['checkpoint','entries','proof'],'候选材料');
    const checkpoint=verifyCheckpoint(config,material.checkpoint);
    requireThat(checkpoint.issuedAt<=now&&now-checkpoint.issuedAt<=config.maxAge,'stale','见证只接受当前有效检查点');
    const id=hash(material.checkpoint);
    const signed=db.prepare('SELECT document FROM signed WHERE digest=?').get(id);
    const newest=db.prepare('SELECT max(observed) observed FROM signed').get().observed??0;
    requireThat(now>=newest,'time','见证时刻不得倒序');
    if(signed) return {state:'endorsed',digest:id,witness:JSON.parse(signed.document),replayed:true};
    let checked;
    try {
      checked=verifiedMaterial(config,material);
      if(checkpoint.size<current.size || checkpoint.issuedAt<current.issued)
        return disagree(db,material.checkpoint,'rollback',current,now);
      if(checkpoint.size===current.size && checkpoint.root!==current.root)
        return disagree(db,material.checkpoint,'same-size-conflict',current,now);
      compareAnchor(material,current,checked);
    } catch(error) {
      if (!(error instanceof TrustError)) throw error;
      return {state:'waiting',digest:id,reason:error.code};
    }
    const witness=signWitness(config,current.witness,material.checkpoint,key);
    db.prepare('INSERT INTO signed VALUES(?,?,?,?,?,?)').run(id,checkpoint.size,checkpoint.issuedAt,now,canonical(witness),canonical(material));
    db.prepare('UPDATE head SET size=?,root=?,issued=?,document=? WHERE singleton=1')
      .run(checkpoint.size,checkpoint.root,checkpoint.issuedAt,canonical(material.checkpoint));
    return {state:'endorsed',digest:id,witness,replayed:false};
  });
}
export function witnessStatus(db) {
  return atomic(db,()=>{
    const {trust}=binding(db);
    const current=head(db);
    const disagreements=db.prepare('SELECT digest,document,reason,anchor,observed FROM disagreements ORDER BY digest')
      .all().map(r=>({digest:r.digest,checkpoint:JSON.parse(r.document),reason:r.reason,anchor:JSON.parse(r.anchor),observedAt:r.observed}));
    return {trust,witness:current.witness,size:current.size,root:current.root,issued:current.issued,
      checkpoint:current.document?JSON.parse(current.document):null,disagreements};
  },true);
}
