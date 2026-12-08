import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {identity} from '../ledger/signing.js';
import {configuration,configHash,signChange,initialPrevious} from '../partners/policy.js';
import {openDatabase,bindLedger} from '../ledger/store.js';
import {bindWitness,endorse} from '../witness/desk.js';
import {bindClient,adopt} from '../clients/adopt.js';
import {append,publish,snapshot} from '../ledger/log.js';
import {hash} from '../ledger/codec.js';

export const start=1796688000000;
export const pin1='1'.repeat(64);
export const pin2='2'.repeat(64);
export const pin3='3'.repeat(64);

export function scenario(t) {
  const root=mkdtempSync(join(tmpdir(),'partner-index-test-'));
  const keys=Object.fromEntries(['authority','museum','library','observer-a','observer-b'].map(name=>[name,identity()]));
  const config=configuration({
    catalog:'heritage-demo',authority:keys.authority.publicKey,
    witnesses:['observer-a','observer-b'].map(id=>({id,key:keys[id].publicKey})),
    organizations:['museum','library'].map(id=>({id,key:keys[id].publicKey})),maxAge:60000
  });
  const trust=configHash(config);
  const databases=new Map();
  const clean=()=>{
    for(const item of databases.values()) item.db.close();
    rmSync(root,{recursive:true,force:true});
  };
  t.after(clean);
  function make(name,role) {
    const path=join(root,name+'.sqlite');
    const db=openDatabase(path,role);
    databases.set(name,{path,role,db});
    return db;
  }
  function get(name) {
    return databases.get(name).db;
  }
  function reopen(name) {
    const item=databases.get(name);
    item.db.close();
    item.db=openDatabase(item.path,item.role);
    return item.db;
  }
  bindLedger(make('ledger',710),config,trust);
  bindClient(make('client',712),config,trust);
  for(const name of ['observer-a','observer-b']) bindWitness(make(name,711),config,trust,name);
  function change({
    org='museum',service='research',serial=1,previous=initialPrevious,operation='activate',at=start+1,
    details={pin:pin1,use:'research',until:start+50000}
  }={}) {
    return signChange(config,{catalog:config.catalog,organization:org,name:service+'.'+org+'.invalid',
      serial,previous,operation,at,details},keys[org].privateKey);
  }
  function add(doc,now=doc.body.at+1) {return append(get('ledger'),doc,now);}
  function checkpoint(now) {return publish(get('ledger'),now,keys.authority.privateKey);}
  function bundle(cp,previousSize,now) {
    const material=snapshot(get('ledger'),cp.checkpoint,previousSize);
    const approvals=['observer-a','observer-b'].map(w=>endorse(get(w),material,keys[w].privateKey,now));
    return {material,witnesses:approvals.map(a=>a.witness)};
  }
  function first() {
    const envelope=change();
    add(envelope);
    const cp=checkpoint(start+3);
    const approved=bundle(cp,0,start+4);
    const state=adopt(get('client'),approved,start+5);
    return {envelope,cp,approved,state};
  }
  function replace(prior,at=start+10) {
    const envelope=change({serial:prior.body.serial+1,previous:hash(prior),operation:'replace',at,
      details:{pin:pin2,use:'research',until:start+70000}});
    add(envelope);
    return envelope;
  }
  return {root,keys,config,trust,change,add,checkpoint,bundle,first,replace,get,reopen,make,
    get ledger(){return get('ledger');},get client(){return get('client');}};
}

export function obs(request,at=start+10,pin=pin1,use='research',name='research.museum.invalid') {
  return {request,name,pin,use,observedAt:at};
}
