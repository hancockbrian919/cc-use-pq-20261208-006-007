import { canonical, hash, requireThat } from '../ledger/codec.js';
import { transition,verifyChange } from './policy.js';

export function getService(db,name) {
  const row=db.prepare('SELECT state FROM services WHERE name=?').get(name);
  return row?JSON.parse(row.state):null;
}
export function remember(db,state) {
  db.prepare('INSERT INTO services VALUES(?,?) ON CONFLICT(name) DO UPDATE SET state=excluded.state')
    .run(state.name,canonical(state));
}
export function replay(config,entries,issuedAt) {
  const states=new Map();
  const digests=[];
  const seen=new Set();
  let previousAt=0;
  for(const env of entries) {
    const body=verifyChange(config,env);
    requireThat(body.at<=issuedAt && body.at>=previousAt,'time','变更时间越过检查点或倒序');
    previousAt=body.at;
    const digest=hash(env);
    requireThat(!seen.has(digest),'duplicate','目录重复签署材料');
    seen.add(digest);
    states.set(body.name,transition(states.get(body.name),body,digest));
    digests.push(digest);
  }
  return {states,digests};
}
export function projection(db) {
  return db.prepare('SELECT state FROM services ORDER BY name').all().map(r=>JSON.parse(r.state));
}
export function compareProjection(db,states) {
  const expected=[...states.values()].sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
  return canonical(projection(db))===canonical(expected);
}
