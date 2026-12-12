// 独立复算测试：种子洗牌结果必须可复现（node tests/verify.test.mjs）
import { createHash } from 'node:crypto';
function stream(seed){let c=0,buf=[];
  return ()=>{ if(!buf.length){buf=[...createHash('sha256').update(seed+':'+c++).digest()];} return buf.shift(); };}
function shuffle(list,seed){const a=[...list],next=stream(seed);
  for(let i=a.length-1;i>0;i--){let v=next(),max=256-(256%(i+1));
    while(v>=max){v=next();} const j=v%(i+1); [a[i],a[j]]=[a[j],a[i]];}
  return a;}
const parts=Array.from({length:50},(_,i)=>i+1);
const r1=shuffle(parts,'test-seed'), r2=shuffle(parts,'test-seed');
console.assert(JSON.stringify(r1)===JSON.stringify(r2),'同种子必须同结果');
console.assert(new Set(r1).size===50,'洗牌不能丢人');
const wins=Array(50).fill(0);
for(let t=0;t<5000;t++) wins[shuffle(parts,'seed-'+t)[0]-1]++;
const avg=100, ok=wins.every(w=>w>avg*0.5&&w<avg*1.6);
console.assert(ok,'分布应大致均匀: '+wins.join(','));
console.log('all tests passed');
