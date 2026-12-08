import {digest,hash,integer,requireThat,when} from '../ledger/codec.js';
import {atomic,binding} from '../ledger/store.js';
import {clientHead} from './adopt.js';
import {verifyChange,currentAt} from '../partners/policy.js';
import {inclusion,rootOf} from '../ledger/merkle.js';
import {replay} from '../partners/projection.js';
import {verifiedBundle} from './adopt.js';

export function acceptedProof(db,position) {
  return atomic(db,()=>{
    const {config}=binding(db);
    const head=clientHead(db);
    requireThat(head.document,'missing','核验台尚未采用目录');
    integer(position,0,head.size-1,'条目位置');
    const checkpoint=JSON.parse(head.document);
    const rows=db.prepare('SELECT * FROM local_entries ORDER BY position').all();
    requireThat(rows.length===head.size,'integrity','已采用原件不完整');
    const docs=rows.map((row,index)=>{
      const env=JSON.parse(row.document);
      requireThat(row.position===index&&row.digest===hash(env),'integrity','原件与索引不符');
      return env;
    });
    const checked=replay(config,docs,head.issued);
    requireThat(rootOf(checked.digests)===head.root,'integrity','本台记录不对应已采用树根');
    const view=db.prepare('SELECT document FROM views WHERE digest=?').get(hash(checkpoint));
    requireThat(view,'integrity','当前目录缺见证文书');
    const bundle=JSON.parse(view.document);
    requireThat(verifiedBundle(config,bundle).checkpointDigest===hash(checkpoint),
      'integrity','双见证与采用根不符');
    const proof=inclusion(checked.digests,position);
    const entry=docs[position];
    const body=verifyChange(config,entry);
    const current=checked.states.get(body.name);
    return {checkpoint,witnesses:bundle.witnesses,entry,proof,
      currentDigest:current?.digest??null,superseded:current?.digest!==proof.leaf};
  },true);
}
export function viewHistory(db,after=0,limit=50) {
  integer(after,0,Number.MAX_SAFE_INTEGER,'采用游标');
  integer(limit,1,100,'每页数量');
  return atomic(db,()=>{
    binding(db);
    const rows=db.prepare('SELECT rowid ordinal,digest,size,issued,accepted FROM views WHERE rowid>? ORDER BY rowid LIMIT ?')
      .all(after,limit+1);
    const page=rows.slice(0,limit);
    return {entries:page.map(row=>({...row})),next:rows.length>limit?page.at(-1).ordinal:null};
  },true);
}
