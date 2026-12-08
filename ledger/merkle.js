import { createHash } from 'node:crypto';
import { digest, integer, list, object, requireThat } from './codec.js';

export const maximum = 1024;
function hashed(...buffers) {
  const h = createHash('sha256');
  for (const buffer of buffers) h.update(buffer);
  return h.digest('hex');
}
export const emptyRoot = hashed(Buffer.alloc(0));
export function leafHash(value) {
  return hashed(Buffer.from([0]),Buffer.from(digest(value),'hex'));
}
function node(left,right) {
  return hashed(Buffer.from([1]),Buffer.from(left,'hex'),Buffer.from(right,'hex'));
}
function split(size) {
  let result = 1;
  while (2*result < size) result *= 2;
  return result;
}
function tree(leaves) {
  if (leaves.length === 1) return leafHash(leaves[0]);
  return node(tree(leaves.slice(0,split(leaves.length))),tree(leaves.slice(split(leaves.length))));
}
export function rootOf(leaves) {
  list(leaves,0,maximum,'目录记录');
  return leaves.length ? tree(leaves) : emptyRoot;
}
function trail(leaves,index,steps) {
  if (leaves.length === 1) return;
  const pivot = split(leaves.length);
  if (index < pivot) {
    trail(leaves.slice(0,pivot),index,steps);
    steps.push({side:'right',hash:tree(leaves.slice(pivot))});
  } else {
    trail(leaves.slice(pivot),index-pivot,steps);
    steps.push({side:'left',hash:tree(leaves.slice(0,pivot))});
  }
}
export function inclusion(leaves,index) {
  list(leaves,1,maximum,'目录记录');
  integer(index,0,leaves.length-1,'记录位置');
  const steps = [];
  trail(leaves,index,steps);
  return {size:leaves.length,index,leaf:leaves[index],steps};
}
function shape(size,index) {
  if (size === 1) return [];
  const pivot=split(size);
  return index < pivot
    ? [...shape(pivot,index),'right'] : [...shape(size-pivot,index-pivot),'left'];
}
export function verifyInclusion(proof,root) {
  object(proof,['size','index','leaf','steps'],'包含证明');
  const size=integer(proof.size,1,maximum,'记录数');
  const index=integer(proof.index,0,size-1,'记录位置');
  const sides=shape(size,index);
  list(proof.steps,sides.length,sides.length,'证明路径');
  let found=leafHash(proof.leaf);
  for (const [i,step] of proof.steps.entries()) {
    object(step,['side','hash'],'证明节点');
    requireThat(step.side===sides[i],'proof','节点方向与树位置不符');
    digest(step.hash);
    found=step.side==='left'?node(step.hash,found):node(found,step.hash);
  }
  requireThat(found===digest(root),'proof','包含路径与承诺根不符');
  return true;
}
function cover(leaves,offset,size,frontier) {
  if (!size) return;
  if ((size & (size-1)) === 0 && offset % size === 0) {
    frontier.push({start:offset,size,hash:tree(leaves.slice(offset,offset+size))});
  } else {
    let candidate=1;
    while(candidate*2<=size && offset%(candidate*2)===0) candidate*=2;
    cover(leaves,offset,candidate,frontier);
    cover(leaves,offset+candidate,size-candidate,frontier);
  }
}
export function consistency(leaves,previousSize) {
  list(leaves,0,maximum,'目录记录');
  integer(previousSize,0,leaves.length,'旧树大小');
  const before=[], added=[];
  cover(leaves,0,previousSize,before);
  cover(leaves,previousSize,leaves.length-previousSize,added);
  return {previousSize,size:leaves.length,before,added};
}
function appendPeak(stack,part,start) {
  requireThat(part.start===start && part.size>0 && (part.size&(part.size-1))===0 &&
    start%part.size===0,'proof','连续树区段不匹配');
  const next={...part};
  while(stack.length && stack.at(-1).size===next.size) {
    const left=stack.pop();
    next.hash=node(left.hash,next.hash);
    next.start=left.start;
    next.size*=2;
  }
  stack.push(next);
}
function fold(stack) {
  if (!stack.length) return emptyRoot;
  let found=stack.at(-1).hash;
  for(let i=stack.length-2;i>=0;i--) found=node(stack[i].hash,found);
  return found;
}
function addParts(parts, stack, offset, end) {
  list(parts,0,32,'一致性区段');
  let position=offset;
  for(const part of parts) {
    object(part,['start','size','hash'],'一致性区段');
    integer(part.start,0,maximum,'区段起点');
    integer(part.size,1,maximum,'区段大小');
    digest(part.hash);
    requireThat(position+part.size<=end,'proof','区段越过目标范围');
    appendPeak(stack,part,position);
    position+=part.size;
  }
  requireThat(position===end,'proof','区段没有完整覆盖目标');
}
export function verifyConsistency(proof,previousRoot,nextRoot) {
  object(proof,['previousSize','size','before','added'],'一致性证明');
  const size=integer(proof.size,0,maximum,'记录数');
  const previousSize=integer(proof.previousSize,0,size,'旧记录数');
  const stack=[];
  addParts(proof.before,stack,0,previousSize);
  requireThat(fold(stack)===digest(previousRoot),'proof','旧树根无法重建');
  addParts(proof.added,stack,previousSize,size);
  requireThat(fold(stack)===digest(nextRoot),'proof','新树根无法重建');
  return true;
}
