import test from 'node:test';
import assert from 'node:assert/strict';
import {join} from 'node:path';
import {writeFileSync} from 'node:fs';
import {spawn} from 'node:child_process';
import {hash,readJson} from '../ledger/codec.js';
import {seal,identity} from '../ledger/signing.js';
import {configuration,configHash,signChange,verifyChange} from '../partners/policy.js';
import {append,appendBatch,ledgerStatus,proveEntry,snapshot,publish} from '../ledger/log.js';
import {openDatabase,bindLedger} from '../ledger/store.js';
import {getService} from '../partners/projection.js';
import {auditLedger} from '../ledger/audit.js';
import {verifiedEntry} from '../ledger/material.js';
import {checkpointHistory,growthProof} from '../ledger/exchange.js';
import {verifyConsistency} from '../ledger/merkle.js';
import {scenario,start,pin1,pin2} from './scenario.js';

test('bootstrap chooses a canonical trust order and requires independent participant keys', t=>{
  const s=scenario(t);
  const raw={...s.config,witnesses:[...s.config.witnesses].reverse(),organizations:[...s.config.organizations].reverse()};
  assert.equal(configHash(raw),s.trust);
  const duplicated=structuredClone(raw);
  duplicated.witnesses[0].key=duplicated.authority;
  assert.throws(()=>configuration(duplicated),{code:'identity'});
  const wrong={...raw,maxAge:120000};
  assert.throws(()=>bindLedger(s.ledger,wrong,s.trust),{code:'config'});
  assert.throws(()=>bindLedger(s.ledger,wrong,configHash(wrong)),{code:'config'});
  assert.throws(()=>openDatabase(join(s.root,'ledger.sqlite'),712),{code:'database'});
  assert.equal(bindLedger(s.ledger,raw,s.trust).replayed,true);
});
test('owner, namespace and signature purpose are independently enforced', t=>{
  const s=scenario(t);
  const signed=s.change();
  const where={...signed.body,name:'research.library.invalid'};
  assert.throws(()=>signChange(s.config,where,s.keys.museum.privateKey),{code:'owner'});
  assert.throws(()=>signChange(s.config,signed.body,s.keys.library.privateKey),{code:'key'});
  const forged=seal('checkpoint',signed.body,s.keys.museum.privateKey,s.keys.museum.publicKey);
  assert.throws(()=>s.add(forged),{code:'signature'});
  const realDomain={...signed.body,name:'research.museum.example'};
  assert.throws(()=>signChange(s.config,realDomain,s.keys.museum.privateKey),{code:'format'});
  assert.equal(ledgerStatus(s.ledger).size,0);
  assert.equal(s.add(signed).position,0);
});
test('per-service version and prior digest bound replacement and distinguish actual authorization',t=>{
  const s=scenario(t);
  const old=s.change();
  const first=s.add(old);
  const second=s.change({serial:2,previous:first.digest,operation:'replace',at:start+5,
    details:{pin:pin2,use:'research',until:start+60000}});
  const discontinuous=s.change({serial:3,previous:first.digest,operation:'replace',at:start+5});
  assert.throws(()=>s.add(discontinuous),{code:'continuity'});
  assert.equal(s.add(old,start+10).replayed,true);
  const result=s.add(second);
  assert.equal(result.state.serial,2);
  assert.equal(getService(s.ledger,old.body.name).details.pin,pin2);
  const another=s.change({org:'library',at:start+6});
  s.add(another);
  assert.equal(getService(s.ledger,another.body.name).details.pin,pin1);
  assert.equal(auditLedger(s.ledger).ok,true);
});
test('a known withdrawal is retained, reactivation must advance the withdrawn entry',t=>{
  const s=scenario(t);
  const first=s.change();
  s.add(first);
  const revoked=s.change({serial:2,previous:hash(first),operation:'withdraw',at:start+4,details:{reason:'retired'}});
  s.add(revoked);
  const replace=s.change({serial:3,previous:hash(revoked),operation:'replace',at:start+5});
  assert.throws(()=>s.add(replace),{code:'transition'});
  const reactivation=s.change({serial:3,previous:hash(revoked),operation:'activate',at:start+5});
  const result=s.add(reactivation);
  assert.equal(result.state.state,'active');
  assert.equal(result.state.serial,3);
  assert.equal(ledgerStatus(s.ledger).size,3);
});
test('a batch of valid changes and duplicate signed material commits together',t=>{
  const s=scenario(t);
  const first=s.change();
  const second=s.change({serial:2,previous:hash(first),operation:'replace',at:start+2});
  const different=s.change({org:'library',at:start+3});
  const outcome=appendBatch(s.ledger,{entries:[first,first,second,different]},start+4);
  assert.equal(outcome.newCount,3);
  assert.deepEqual(outcome.entries.map(row=>row.position),[0,0,1,2]);
  assert.equal(outcome.entries[1].replayed,true);
  assert.equal(getService(s.ledger,first.body.name).serial,2);
  assert.equal(ledgerStatus(s.ledger).size,3);
});
test('partial batch failure rolls back both journal and service indexes, and can be retried',t=>{
  const s=scenario(t);
  const first=s.change();
  const second=s.change({serial:2,previous:hash(first),operation:'replace',at:start+3});
  const outOfOrder=s.change({org:'library',at:start+2});
  assert.throws(()=>appendBatch(s.ledger,{entries:[first,second,outOfOrder]},start+5),{code:'time'});
  assert.equal(ledgerStatus(s.ledger).size,0);
  assert.equal(getService(s.ledger,first.body.name),null);
  assert.equal(appendBatch(s.ledger,{entries:[first,outOfOrder,second]},start+5).newCount,3);
  assert.equal(auditLedger(s.ledger).ok,true);
});
test('publication and admission enforce event and arrival chronology separately',t=>{
  const s=scenario(t);
  const old=s.change({at:start+1});
  assert.throws(()=>append(s.ledger,old,start),{code:'time'});
  s.add(old,start+10);
  assert.throws(()=>s.checkpoint(start+9),{code:'time'});
  const cp=s.checkpoint(start+11);
  const earlier=s.change({org:'library',at:start+10});
  assert.throws(()=>s.add(earlier,start+20),{code:'time'});
  assert.equal(s.add(old,start+2).replayed,true);
  const latest=s.change({org:'library',at:start+11});
  assert.equal(s.add(latest,start+20).position,1);
  const next=s.checkpoint(start+21);
  assert.equal(next.checkpoint.body.size,2);
  assert.throws(()=>s.checkpoint(start+15),{code:'time'});
  assert.equal(cp.checkpoint.body.size,1);
});
test('checkpoint history and portable entry evidence preserve the original prefix after later changes',t=>{
  const s=scenario(t);
  const {envelope,cp}=s.first();
  const second=s.replace(envelope,start+10);
  const newCp=s.checkpoint(start+12);
  const earlierProof=proveEntry(s.ledger,cp.checkpoint,0);
  const newerProof=proveEntry(s.ledger,newCp.checkpoint,1);
  assert.equal(verifiedEntry(s.config,earlierProof).entry.serial,1);
  assert.equal(verifiedEntry(s.config,newerProof).digest,hash(second));
  assert.throws(()=>proveEntry(s.ledger,cp.checkpoint,1),{code:'format'});
  const page=checkpointHistory(s.ledger,0,1);
  assert.equal(page.entries[0].digest,cp.digest);
  const next=checkpointHistory(s.ledger,page.next,1);
  assert.equal(next.entries[0].digest,newCp.digest);
  const proof=growthProof(s.ledger,{previous:cp.digest,latest:newCp.digest});
  assert.equal(verifyConsistency(proof.proof,cp.checkpoint.body.root,newCp.checkpoint.body.root),true);
});
test('reopened ledger audits original material, root and projection independently',t=>{
  const s=scenario(t);
  const {envelope,cp}=s.first();
  s.replace(envelope,start+10);
  s.checkpoint(start+12);
  s.reopen('ledger');
  assert.equal(auditLedger(s.ledger).ok,true);
  s.ledger.prepare('DELETE FROM services').run();
  const result=auditLedger(s.ledger);
  assert.equal(result.ok,false);
  assert.ok(result.issues.some(issue=>issue.reason==='service_projection'));
  assert.throws(()=>publish(s.ledger,start+14,s.keys.authority.privateKey),{code:'integrity'});
  assert.equal(snapshot(s.ledger,cp.checkpoint,0).entries.length,1);
});
test('file parser refuses duplicate decoded keys and invalid UTF-8 before processing',t=>{
  const s=scenario(t);
  const path=join(s.root,'bad.json');
  writeFileSync(path,'{"record":{"key":1,"k\\u0065y":2}}');
  assert.throws(()=>readJson(path),{code:'format'});
  writeFileSync(path,Buffer.from([0x22,0xff,0x22]));
  assert.throws(()=>readJson(path),{code:'format'});
  writeFileSync(path,'{"a":1,"b":{"a":2}}');
  assert.deepEqual(readJson(path),{a:1,b:{a:2}});
});
function importProcess(db,input,now) {
  return new Promise((resolve,reject)=>{
    const p=spawn(process.execPath,['cli.js','ledger-append','--db',db,'--input',input,'--now',String(now)]);
    let output='',error='';
    p.stdout.on('data',chunk=>{output+=chunk;});
    p.stderr.on('data',chunk=>{error+=chunk;});
    p.on('error',reject);
    p.on('close',code=>{
      resolve({code,body:JSON.parse(code?error.split('\n')[0]:output)});
    });
  });
}
test('concurrent independently signed first versions cannot both occupy the same service history',async t=>{
  const s=scenario(t);
  const a=s.change();
  const b=s.change({details:{pin:pin2,use:'research',until:start+50000}});
  const files=[a,b].map((doc,i)=>{
    const path=join(s.root,'candidate-'+i+'.json');
    writeFileSync(path,JSON.stringify(doc));
    return path;
  });
  const output=await Promise.all(files.map(file=>importProcess(join(s.root,'ledger.sqlite'),file,start+5)));
  assert.deepEqual(output.map(item=>item.code).sort(),[0,1]);
  assert.equal(output.find(item=>item.code===1).body.error,'continuity');
  const advanced=output.find(item=>item.code===0).body;
  assert.equal(getService(s.ledger,a.body.name).digest,advanced.digest);
  assert.equal(ledgerStatus(s.ledger).size,1);
  assert.equal(auditLedger(s.ledger).ok,true);
});
