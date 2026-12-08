import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {consistency,inclusion,rootOf,emptyRoot,verifyConsistency,verifyInclusion,maximum} from '../ledger/merkle.js';
import {hash} from '../ledger/codec.js';

function independentRoot(values) {
  const h=parts=>createHash('sha256').update(Buffer.concat(parts)).digest();
  if(!values.length) return h([]).toString('hex');
  function walk(lo,hi) {
    if(hi-lo===1) return h([Buffer.from([0]),Buffer.from(values[lo],'hex')]);
    let pivot=lo+1;
    while((pivot-lo)*2<hi-lo) pivot=lo+(pivot-lo)*2;
    return h([Buffer.from([1]),walk(lo,pivot),walk(pivot,hi)]);
  }
  return walk(0,values.length).toString('hex');
}

test('all non-power-of-two tree shapes agree with a separate recursive implementation',()=>{
  const leaves=Array.from({length:39},(_,i)=>hash({number:i}));
  for(let n=0;n<=leaves.length;n++) {
    const current=leaves.slice(0,n);
    assert.equal(rootOf(current),independentRoot(current),'size '+n);
    for(let index=0;index<n;index++) {
      const proof=inclusion(current,index);
      assert.equal(proof.leaf,current[index]);
      assert.equal(proof.index,index);
      assert.equal(verifyInclusion(proof,rootOf(current)),true);
    }
  }
});
test('consistency proofs combine independently aligned contiguous peaks for every prefix',()=>{
  const leaves=Array.from({length:30},(_,i)=>hash(['record',i]));
  for(let n=0;n<=leaves.length;n++) {
    const current=leaves.slice(0,n);
    for(let prior=0;prior<=n;prior++) {
      const proof=consistency(current,prior);
      assert.equal(verifyConsistency(proof,independentRoot(current.slice(0,prior)),independentRoot(current)),true,
        'prefix '+prior+' size '+n);
      assert.ok(proof.before.length+proof.added.length<=12);
    }
  }
});
test('inclusion will not certify an altered digest or a claimed slot on a differently shaped path',()=>{
  const leaves=Array.from({length:7},(_,i)=>hash(i));
  const root=rootOf(leaves);
  const proof=inclusion(leaves,4);
  const changed=structuredClone(proof);
  changed.leaf=hash('different');
  assert.throws(()=>verifyInclusion(changed,root),{code:'proof'});
  const wrongIndex={...proof,index:6};
  assert.throws(()=>verifyInclusion(wrongIndex,root));
  const wrongDirection=structuredClone(proof);
  wrongDirection.steps[0].side=wrongDirection.steps[0].side==='left'?'right':'left';
  assert.throws(()=>verifyInclusion(wrongDirection,root),{code:'proof'});
  assert.throws(()=>verifyInclusion({...proof,steps:[...proof.steps,{side:'left',hash:root}]},root));
});
test('unchanged old root and changed tail prove growth, modified already accepted prefix does not',()=>{
  const old=[hash(1),hash(2),hash(3)];
  const latest=[...old,hash(4),hash(5)];
  const proof=consistency(latest,old.length);
  assert.equal(verifyConsistency(proof,rootOf(old),rootOf(latest)),true);
  const rewritten=[hash('different'),...latest.slice(1)];
  const different=consistency(rewritten,old.length);
  assert.throws(()=>verifyConsistency(different,rootOf(old),rootOf(rewritten)),{code:'proof'});
  const corrupt=structuredClone(proof);
  corrupt.added[0].hash=hash('fake');
  assert.throws(()=>verifyConsistency(corrupt,rootOf(old),rootOf(latest)),{code:'proof'});
  const repeated=structuredClone(proof);
  repeated.added.unshift(repeated.added[0]);
  assert.throws(()=>verifyConsistency(repeated,rootOf(old),rootOf(latest)),{code:'proof'});
});
test('proof positions and total range are bounded independently of claimed tree roots',()=>{
  const leaves=Array.from({length:maximum},(_,i)=>hash(i));
  const digest=rootOf(leaves);
  assert.equal(verifyInclusion(inclusion(leaves,maximum-1),digest),true);
  const previous=leaves.slice(0,777);
  const proof=consistency(leaves,previous.length);
  assert.equal(verifyConsistency(proof,rootOf(previous),digest),true);
  assert.throws(()=>rootOf([...leaves,hash('extra')]),{code:'format'});
  assert.throws(()=>inclusion(leaves,maximum),{code:'format'});
  const offset=structuredClone(proof);
  offset.added[0].start++;
  assert.throws(()=>verifyConsistency(offset,rootOf(previous),digest),{code:'proof'});
  assert.equal(verifyConsistency(consistency([],0),emptyRoot,emptyRoot),true);
});
