import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';

const root=mkdtempSync(join(tmpdir(),'heritage-demo-'));
const sample=JSON.parse(readFileSync(new URL('../fixtures/partners.json',import.meta.url)));
const start=sample.start;
function invoke(action,args) {
  const command=Object.entries(args).flatMap(([k,v])=>['--'+k,String(v)]);
  const result=spawnSync(process.execPath,['cli.js',action,...command],{encoding:'utf8'});
  if(result.error) throw result.error;
  assert.equal(result.status,0,action+': '+result.stderr);
  return JSON.parse(result.stdout);
}
function document(name,data) {
  const path=join(root,name+'.json');
  writeFileSync(path,JSON.stringify(data));
  return path;
}
function demo() {
  const keys={};
  for(const name of ['authority','museum','observer-a','observer-b']) {
    const paths=invoke('keygen',{path:join(root,name)});
    keys[name]={publicKey:JSON.parse(readFileSync(paths.public)).key,privatePath:paths.private};
  }
  const config=document('config',{
    catalog:sample.catalog,authority:keys.authority.publicKey,maxAge:60000,
    witnesses:['observer-a','observer-b'].map(id=>({id,key:keys[id].publicKey})),
    organizations:[{id:sample.organization,key:keys.museum.publicKey}]
  });
  const {trust}=invoke('trust',{config});
  const ledger=join(root,'ledger.sqlite');
  const client=join(root,'client.sqlite');
  const witness=['observer-a','observer-b'].map(id=>({id,db:join(root,id+'.sqlite')}));
  invoke('ledger-bind',{db:ledger,config,trust});
  invoke('client-bind',{db:client,config,trust});
  for(const item of witness) invoke('witness-bind',{db:item.db,config,trust,name:item.id});
  let previous='0'.repeat(64);
  function change(serial,operation,at,details) {
    const body={catalog:sample.catalog,organization:sample.organization,name:sample.name,
      serial,previous,operation,at,details};
    const envelope=invoke('partner-sign',{config,input:document('body-'+serial,body),key:keys.museum.privatePath});
    const receipt=invoke('ledger-append',{db:ledger,input:document('change-'+serial,envelope),now:at+1});
    previous=receipt.digest;
    assert.equal(receipt.position,serial-1);
  }
  function view(serial,oldSize,at) {
    const result=invoke('ledger-publish',{db:ledger,key:keys.authority.privatePath,now:at});
    const cp=document('checkpoint-'+serial,result.checkpoint);
    const material=invoke('ledger-snapshot',{db:ledger,checkpoint:cp,size:oldSize});
    const packet=document('material-'+serial,material);
    const approvals=witness.map(item=>invoke('witness-endorse',
      {db:item.db,material:packet,key:keys[item.id].privatePath,now:at+1}));
    assert.ok(approvals.every(a=>a.state==='endorsed'));
    const bundle={material,witnesses:approvals.map(a=>a.witness)};
    assert.equal(invoke('client-adopt',{db:client,input:document('view-'+serial,bundle),now:at+2}).size,serial);
    return {bundle,cp,result};
  }
  function check(request,pin,observedAt) {
    return invoke('client-inspect',{db:client,input:document(request,{
      request,name:sample.name,use:sample.use,pin,observedAt
    })});
  }
  const [one,two]=sample.pins;
  change(1,'activate',start+1,{pin:one,use:sample.use,until:start+50000});
  const first=view(1,0,start+5);
  assert.equal(check('first',one,start+10).eligible,true);
  change(2,'replace',start+20,{pin:two,use:sample.use,until:start+50000});
  const second=view(2,1,start+22);
  assert.equal(check('stale-pin',one,start+30).reason,'pin_mismatch');
  assert.equal(check('new-pin',two,start+31).eligible,true);
  const old=invoke('client-explain',{db:client,request:'first'});
  assert.equal(invoke('verify-decision',{config,trust,input:document('historical',old)}).result.eligible,true);
  const grow=invoke('ledger-growth',{db:ledger,input:document('growth',{previous:first.result.digest,latest:second.result.digest})});
  assert.equal(invoke('verify-growth',{config,trust,previous:document('prior-bundle',first.bundle),
    latest:document('new-bundle',second.bundle),proof:document('growth-proof',grow.proof)}).size,2);
  change(3,'withdraw',start+40,{reason:'retired'});
  const final=view(3,2,start+42);
  assert.equal(check('revoked',two,start+44).reason,'withdrawn');
  const entry=invoke('ledger-proof',{db:ledger,checkpoint:final.cp,position:1});
  assert.equal(invoke('verify-entry',{config,trust,input:document('entry-proof',entry)}).entry.serial,2);
  assert.equal(invoke('ledger-audit',{db:ledger}).ok,true);
  assert.equal(invoke('client-audit',{db:client}).ok,true);
  for(const item of witness) assert.equal(invoke('witness-audit',{db:item.db}).ok,true);
  console.log(JSON.stringify({catalog:sample.catalog,checkpoints:3,oldDecision:'verified',
    replaced:'pin_mismatch',withdrawn:'withdrawn',witnesses:2,audit:'ok'}));
}
try {
  demo();
} finally {
  rmSync(root,{recursive:true,force:true});
}
