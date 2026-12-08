import { DatabaseSync } from 'node:sqlite';
import { canonical, requireThat } from './codec.js';
import { configuration,configHash } from '../partners/policy.js';

export function atomic(db,work,reading=false) {
  db.exec(reading?'BEGIN':'BEGIN IMMEDIATE');
  try {
    const output=work();
    db.exec('COMMIT');
    return output;
  } catch(error) {
    if(db.isTransaction) db.exec('ROLLBACK');
    throw error;
  }
}
const common=`
 CREATE TABLE binding(singleton INTEGER PRIMARY KEY CHECK(singleton=1),config TEXT NOT NULL, trust TEXT NOT NULL) STRICT;
`;
const schemas={
  710:common+`
  CREATE TABLE entries(position INTEGER PRIMARY KEY,digest TEXT UNIQUE NOT NULL,document TEXT NOT NULL,arrived INTEGER NOT NULL) STRICT;
  CREATE TABLE services(name TEXT PRIMARY KEY,state TEXT NOT NULL) STRICT;
  CREATE TABLE checkpoints(digest TEXT PRIMARY KEY,size INTEGER NOT NULL,issued INTEGER NOT NULL,document TEXT NOT NULL) STRICT;
  CREATE INDEX checkpoints_time ON checkpoints(issued);
  `,
  711:common+`
  CREATE TABLE head(singleton INTEGER PRIMARY KEY CHECK(singleton=1),witness TEXT NOT NULL,size INTEGER NOT NULL,root TEXT NOT NULL,issued INTEGER NOT NULL,document TEXT) STRICT;
  CREATE TABLE signed(digest TEXT PRIMARY KEY,size INTEGER NOT NULL,issued INTEGER NOT NULL,observed INTEGER NOT NULL,document TEXT NOT NULL,material TEXT NOT NULL) STRICT;
  CREATE TABLE disagreements(digest TEXT PRIMARY KEY,document TEXT NOT NULL,reason TEXT NOT NULL,anchor TEXT NOT NULL,observed INTEGER NOT NULL) STRICT;
  `,
  712:common+`
  CREATE TABLE view_head(singleton INTEGER PRIMARY KEY CHECK(singleton=1),size INTEGER NOT NULL,root TEXT NOT NULL,issued INTEGER NOT NULL,accepted INTEGER NOT NULL,document TEXT) STRICT;
  CREATE TABLE local_entries(position INTEGER PRIMARY KEY,digest TEXT NOT NULL UNIQUE,document TEXT NOT NULL) STRICT;
  CREATE TABLE services(name TEXT PRIMARY KEY,state TEXT NOT NULL) STRICT;
  CREATE TABLE views(digest TEXT PRIMARY KEY,size INTEGER NOT NULL,issued INTEGER NOT NULL,accepted INTEGER NOT NULL,document TEXT NOT NULL) STRICT;
  CREATE TABLE checks(request TEXT PRIMARY KEY,observed INTEGER NOT NULL,checkpoint TEXT NOT NULL,observation TEXT NOT NULL,result TEXT NOT NULL) STRICT;
  CREATE INDEX check_time ON checks(observed,request);
  `
};
export function openDatabase(path,role) {
  requireThat(Object.hasOwn(schemas,role),'database','未知数据库职责');
  const db=new DatabaseSync(path);
  try {
    db.exec('PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON');
    atomic(db,()=>{
      const {user_version:version}=db.prepare('PRAGMA user_version').get();
      requireThat(version===0||version===role,'database','文件不属于指定职责');
      if(!version) {
        const {n}=db.prepare("SELECT count(*) n FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").get();
        requireThat(n===0,'database','不能覆盖其他数据库');
        db.exec(schemas[role]);
        db.exec('PRAGMA user_version='+role);
      }
    });
    return db;
  } catch(error) {
    db.close();
    throw error;
  }
}
export function binding(db) {
  const row=db.prepare('SELECT config,trust FROM binding WHERE singleton=1').get();
  requireThat(row,'unbound','数据库尚未绑定固定信任目录');
  const config=configuration(JSON.parse(row.config));
  requireThat(configHash(config)===row.trust,'integrity','本地登记摘要不符');
  return {config,trust:row.trust};
}
export function bindInside(db,raw,expectedTrust) {
  const config=configuration(raw);
  const trust=configHash(config);
  requireThat(trust===expectedTrust,'config','固定信任摘要不符');
  const prior=db.prepare('SELECT trust FROM binding WHERE singleton=1').get();
  if(prior) {
    requireThat(prior.trust===trust,'config','已绑定不同目录');
    return {config,trust,replayed:true};
  }
  db.prepare('INSERT INTO binding VALUES(1,?,?)').run(canonical(config),trust);
  return {config,trust,replayed:false};
}
export function bindLedger(db,raw,trust) {
  return atomic(db,()=>bindInside(db,raw,trust));
}
