import { canonical,hash,object,requireThat,when } from '../ledger/codec.js';
import { atomic,bindInside,binding } from '../ledger/store.js';
import { verifyWitnesses } from '../ledger/checkpoint.js';
import { emptyRoot } from '../ledger/merkle.js';
import { compareAnchor,verifiedMaterial } from '../ledger/material.js';
import { remember } from '../partners/projection.js';

export function clientHead(db) {
  const row=db.prepare('SELECT * FROM view_head WHERE singleton=1').get();
  requireThat(row,'unbound','核验台尚未绑定固定信任');
  return row;
}
export function bindClient(db,raw,trust) {
  return atomic(db,()=>{
    const registered=bindInside(db,raw,trust);
    if(!registered.replayed) db.prepare('INSERT INTO view_head VALUES(1,0,?,0,0,NULL)').run(emptyRoot);
    return {trust,replayed:registered.replayed};
  });
}
export function latestObservation(db) {
  const row=db.prepare('SELECT max(observed) at FROM checks').get();
  return row.at??0;
}
export function verifiedBundle(config,bundle) {
  object(bundle,['material','witnesses'],'双见证目录包');
  const checked=verifiedMaterial(config,bundle.material);
  verifyWitnesses(config,bundle.material.checkpoint,bundle.witnesses);
  return checked;
}
export function adopt(db,bundle,now) {
  when(now,'目录采用时刻');
  return atomic(db,()=>{
    const {config}=binding(db);
    const current=clientHead(db);
    const checked=verifiedBundle(config,bundle);
    const {checkpoint,checkpointDigest}=checked;
    requireThat(checkpoint.issuedAt<=now && now-checkpoint.issuedAt<=config.maxAge,'stale','检查点无当前凭证资格');
    requireThat(now>=current.accepted&&now>=latestObservation(db),'time','核验台时间倒序');
    const known=db.prepare('SELECT accepted FROM views WHERE digest=?').get(checkpointDigest);
    if(known) {
      requireThat(current.size===checkpoint.size&&current.root===checkpoint.root&&current.issued===checkpoint.issuedAt,
        'rollback','旧检查点不可重新成为当前状态');
      return {state:'adopted',digest:checkpointDigest,size:checkpoint.size,replayed:true};
    }
    compareAnchor(bundle.material,current,checked);
    const old=db.prepare('SELECT position,digest,document FROM local_entries ORDER BY position').all();
    requireThat(old.length===current.size,'integrity','旧目录材料索引缺失');
    for(const row of old) requireThat(checked.digests[row.position]===row.digest &&
      hash(JSON.parse(row.document))===row.digest,'integrity','本地旧材料未延续');
    const insert=db.prepare('INSERT INTO local_entries VALUES(?,?,?)');
    for(let pos=current.size;pos<checkpoint.size;pos++)
      insert.run(pos,checked.digests[pos],canonical(bundle.material.entries[pos]));
    db.exec('DELETE FROM services');
    for(const state of checked.states.values()) remember(db,state);
    db.prepare('INSERT INTO views VALUES(?,?,?,?,?)')
      .run(checkpointDigest,checkpoint.size,checkpoint.issuedAt,now,canonical(bundle));
    db.prepare('UPDATE view_head SET size=?,root=?,issued=?,accepted=?,document=? WHERE singleton=1')
      .run(checkpoint.size,checkpoint.root,checkpoint.issuedAt,now,canonical(bundle.material.checkpoint));
    return {state:'adopted',digest:checkpointDigest,size:checkpoint.size,replayed:false};
  });
}
export function clientStatus(db) {
  return atomic(db,()=>{
    const {trust}=binding(db);
    const head=clientHead(db);
    return {trust,size:head.size,root:head.root,issuedAt:head.issued||null,acceptedAt:head.accepted||null,
      checkpoint:head.document?JSON.parse(head.document):null};
  },true);
}
