import {parseArgs} from 'node:util';
import {mkdirSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {readJson,requireThat} from './ledger/codec.js';
import {identity} from './ledger/signing.js';
import {configuration,configHash,signChange} from './partners/policy.js';
import {bindLedger,binding,openDatabase} from './ledger/store.js';
import {append,appendBatch,publish,snapshot,proveEntry,ledgerStatus} from './ledger/log.js';
import {verifiedEntry} from './ledger/material.js';
import {growthProof,checkpointHistory} from './ledger/exchange.js';
import {witnessRecord,disagreementRecord,verifyDisagreement,witnessedHistory} from './witness/evidence.js';
import {acceptedProof,viewHistory} from './clients/entry-review.js';
import {readiness} from './clients/readiness.js';
import {auditLedger} from './ledger/audit.js';
import {bindWitness,endorse,witnessStatus} from './witness/desk.js';
import {auditWitness} from './witness/audit.js';
import {bindClient,adopt,clientStatus} from './clients/adopt.js';
import {inspect} from './clients/inspect.js';
import {explain,history,auditClient} from './clients/history.js';
import {verifyDecision,verifyGrowth} from './clients/portable.js';

function keygen(path) {
  mkdirSync(path,{mode:0o700});
  const {publicKey,privateKey}=identity();
  const pub=join(path,'public.json'), priv=join(path,'private.json');
  writeFileSync(priv,JSON.stringify({privateKey}),{mode:0o600,flag:'wx'});
  writeFileSync(pub,JSON.stringify({key:publicKey}),{mode:0o644,flag:'wx'});
  return {public:pub,private:priv};
}
const jsonFields=new Set(['input','config','material','checkpoint','previous','latest','proof','key']);
const numberFields=new Set(['now','size','position','limit','offset']);
const actions={
  keygen:[0,['path'],[],a=>keygen(a.path)],
  trust:[0,['config'],[],a=>({trust:configHash(configuration(a.config))})],
  'ledger-bind':[710,['config','trust'],[],(a,db)=>bindLedger(db,a.config,a.trust)],
  'partner-sign':[0,['config','input','key'],[],a=>signChange(configuration(a.config),a.input,a.key.privateKey)],
  'ledger-append':[710,['input'],['now'],(a,db)=>append(db,a.input,a.now)],
  'ledger-append-batch':[710,['input'],['now'],(a,db)=>appendBatch(db,a.input,a.now)],
  'ledger-publish':[710,['key'],['now'],(a,db)=>publish(db,a.now,a.key.privateKey)],
  'ledger-snapshot':[710,['checkpoint','size'],[],(a,db)=>snapshot(db,a.checkpoint,a.size)],
  'ledger-proof':[710,['checkpoint','position'],[],(a,db)=>proveEntry(db,a.checkpoint,a.position)],
  'ledger-status':[710,[],[],(a,db)=>ledgerStatus(db)],
  'ledger-growth':[710,['input'],[],(a,db)=>growthProof(db,a.input)],
  'ledger-history':[710,[],['offset','limit'],(a,db)=>checkpointHistory(db,a.offset,a.limit)],
  'ledger-audit':[710,[],[],(a,db)=>auditLedger(db)],
  'witness-bind':[711,['config','trust','name'],[],(a,db)=>bindWitness(db,a.config,a.trust,a.name)],
  'witness-endorse':[711,['material','key'],['now'],(a,db)=>endorse(db,a.material,a.key.privateKey,a.now)],
  'witness-status':[711,[],[],(a,db)=>witnessStatus(db)],
  'witness-history':[711,[],['offset','limit'],(a,db)=>witnessedHistory(db,a.offset,a.limit)],
  'witness-record':[711,['digest'],[],(a,db)=>witnessRecord(db,a.digest)],
  'witness-disagreement':[711,['digest'],[],(a,db)=>disagreementRecord(db,a.digest)],
  'verify-disagreement':[0,['input','config','trust'],[],a=>verifyDisagreement(a.config,a.trust,a.input)],
  'witness-audit':[711,[],[],(a,db)=>auditWitness(db)],
  'client-bind':[712,['config','trust'],[],(a,db)=>bindClient(db,a.config,a.trust)],
  'client-adopt':[712,['input'],['now'],(a,db)=>adopt(db,a.input,a.now)],
  'client-readiness':[712,[],['now','organization','use','after','limit'],(a,db)=>readiness(db,a)],
  'client-proof':[712,['position'],[],(a,db)=>acceptedProof(db,a.position)],
  'client-views':[712,[],['offset','limit'],(a,db)=>viewHistory(db,a.offset,a.limit)],
  'client-status':[712,[],[],(a,db)=>clientStatus(db)],
  'client-inspect':[712,['input'],[],(a,db)=>inspect(db,a.input)],
  'client-history':[712,[],['after','limit'],(a,db)=>history(db,a)],
  'client-explain':[712,['request'],[],(a,db)=>explain(db,a.request)],
  'client-audit':[712,[],[],(a,db)=>auditClient(db)],
  'verify-entry':[0,['config','trust','input'],[],a=>{
    const config=configuration(a.config);
    requireThat(configHash(config)===a.trust,'config','信任摘要不符');
    return verifiedEntry(config,a.input);
  }],
  'verify-decision':[0,['config','trust','input'],[],a=>verifyDecision(a.config,a.trust,a.input)],
  'verify-growth':[0,['config','trust','previous','latest','proof'],[],a=>
    verifyGrowth(a.config,a.trust,a.previous,a.latest,a.proof)]
};
function argsFor(spec) {
  return spec[0]?['db',...spec[1]]:spec[1];
}
function help() {
  for(const [action,spec] of Object.entries(actions)) {
    const required=argsFor(spec).map(key=>'--'+key+' <值>');
    const optional=spec[2].map(key=>'[--'+key+' <值>]');
    console.log([action,...required,...optional].join(' '));
  }
}
function run(argv) {
  const [action,...args]=argv;
  if(!action||action==='--help') return help();
  requireThat(Object.hasOwn(actions,action),'usage','未知操作');
  const spec=actions[action];
  const required=argsFor(spec);
  const fields=[...required,...spec[2]];
  const {values}=parseArgs({args,options:Object.fromEntries(fields.map(field=>[
    field,{type:'string',multiple:true}
  ]))});
  const a={};
  for(const field of required) requireThat(values[field]?.length===1,'usage','参数缺失或重复 '+field);
  for(const [field,value] of Object.entries(values)) {
    requireThat(value.length===1,'usage','参数重复 '+field);
    const raw=value[0];
    if(jsonFields.has(field)) a[field]=readJson(raw);
    else if(numberFields.has(field)) {
      requireThat(/^\d+$/.test(raw),'usage','必须为十进制整数');
      a[field]=Number(raw);
    } else a[field]=raw;
  }
  if(fields.includes('now')) a.now??=Date.now();
  const db=spec[0]?openDatabase(a.db,spec[0]):null;
  try {
    const output=spec[3](a,db);
    console.log(JSON.stringify(output));
    if(action.endsWith('-audit')&&!output.ok) process.exitCode=2;
  } finally {
    db?.close();
  }
}
try {
  run(process.argv.slice(2));
} catch(error) {
  console.error(JSON.stringify({error:error.code??'failure',message:error.message}));
  process.exitCode=1;
}
