import { canonical, hash, integer, list, object, requireThat, when } from './codec.js';
import { atomic,binding } from './store.js';
import { rootOf,consistency,inclusion,maximum } from './merkle.js';
import { checkpointBody,signCheckpoint,verifyCheckpoint } from './checkpoint.js';
import { verifyChange,transition } from '../partners/policy.js';
import { getService,remember,replay,compareProjection } from '../partners/projection.js';

export function entries(db,size=maximum) {
  return db.prepare('SELECT position,digest,document,arrived FROM entries WHERE position<? ORDER BY position').all(size);
}
function appendOne(db,config,envelope,arrived) {
    const body=verifyChange(config,envelope);
    requireThat(body.at<=arrived,'time','入账早于签发');
    const digest=hash(envelope);
    const prior=db.prepare('SELECT position FROM entries WHERE digest=?').get(digest);
    if(prior) return {position:prior.position,digest,replayed:true};
    const last=db.prepare('SELECT position,document,arrived FROM entries ORDER BY position DESC LIMIT 1').get();
    const head=db.prepare('SELECT issued FROM checkpoints ORDER BY issued DESC LIMIT 1').get();
    const position=last?last.position+1:0;
    requireThat(position<maximum,'capacity','日志已经达到记录上限');
    requireThat(!last||(body.at>=JSON.parse(last.document).body.at&&arrived>=last.arrived),
      'time','目录变更或入账时间倒序');
    requireThat(!head||body.at>=head.issued,'time','不能把新变更追加到已经出具的时间之前');
    const state=transition(getService(db,body.name),body,digest);
    db.prepare('INSERT INTO entries VALUES(?,?,?,?)').run(position,digest,canonical(envelope),arrived);
    remember(db,state);
    return {position,digest,state,replayed:false};
}
export function append(db,envelope,arrived) {
  when(arrived,'入账时刻');
  return atomic(db,()=>appendOne(db,binding(db).config,envelope,arrived));
}
export function appendBatch(db,input,arrived) {
  when(arrived,'入账时刻');
  object(input,['entries'],'批次授权');
  list(input.entries,1,64,'批次记录');
  return atomic(db,()=>{
    const {config}=binding(db);
    const handled=[];
    for(const envelope of input.entries) handled.push(appendOne(db,config,envelope,arrived));
    return {entries:handled,newCount:handled.filter(item=>!item.replayed).length};
  });
}

function retained(db,envelope) {
  const row=db.prepare('SELECT document FROM checkpoints WHERE digest=?').get(hash(envelope));
  requireThat(row&&canonical(envelope)===row.document,'unknown_checkpoint','本库未曾生成此检查点');
}
function materials(db,size) {
  const rows=entries(db,size);
  requireThat(rows.length===size,'integrity','目录缺少记录');
  const documents=rows.map((row,index)=>{
    const envelope=JSON.parse(row.document);
    requireThat(row.position===index&&row.digest===hash(envelope),'integrity','原件与位置索引不符');
    return envelope;
  });
  return documents;
}
export function publish(db,issuedAt,key) {
  when(issuedAt);
  return atomic(db,()=>{
    const {config}=binding(db);
    const rows=entries(db);
    const previous=db.prepare('SELECT issued FROM checkpoints ORDER BY issued DESC LIMIT 1').get();
    requireThat(!previous||issuedAt>=previous.issued,'time','检查点时间倒序');
    const size=rows.length;
    requireThat(!size||issuedAt>=rows.at(-1).arrived,'time','检查点早于收件');
    const documents=materials(db,size);
    const projected=replay(config,documents,issuedAt);
    requireThat(compareProjection(db,projected.states),'integrity','当前服务索引不符合原始记录');
    const checkpoint=signCheckpoint(config,checkpointBody(config,size,rootOf(projected.digests),issuedAt),key);
    const digest=hash(checkpoint);
    const prior=db.prepare('SELECT 1 FROM checkpoints WHERE digest=?').get(digest);
    if(!prior) db.prepare('INSERT INTO checkpoints VALUES(?,?,?,?)').run(digest,size,issuedAt,canonical(checkpoint));
    return {checkpoint,digest,replayed:Boolean(prior)};
  });
}
export function snapshot(db,checkpoint,previousSize) {
  return atomic(db,()=>{
    const {config}=binding(db);
    const body=verifyCheckpoint(config,checkpoint);
    retained(db,checkpoint);
    integer(previousSize,0,body.size,'旧树大小');
    const documents=materials(db,body.size);
    const {digests}=replay(config,documents,body.issuedAt);
    requireThat(rootOf(digests)===body.root,'integrity','检查点与原始材料不符');
    return {checkpoint,entries:documents,proof:consistency(digests,previousSize)};
  },true);
}
export function proveEntry(db,checkpoint,position) {
  return atomic(db,()=>{
    const {config}=binding(db);
    const body=verifyCheckpoint(config,checkpoint);
    retained(db,checkpoint);
    integer(position,0,body.size-1,'目录位置');
    const docs=materials(db,body.size);
    const {digests}=replay(config,docs,body.issuedAt);
    requireThat(rootOf(digests)===body.root,'integrity','检查点与原始材料不符');
    return {checkpoint,entry:docs[position],proof:inclusion(digests,position)};
  },true);
}
export function ledgerStatus(db) {
  return atomic(db,()=>{
    const {trust,config}=binding(db);
    const {n}=db.prepare('SELECT count(*) n FROM entries').get();
    const last=db.prepare('SELECT * FROM checkpoints ORDER BY issued DESC,size DESC LIMIT 1').get();
    return {catalog:config.catalog,trust,size:n,checkpoint:last?JSON.parse(last.document):null};
  },true);
}
