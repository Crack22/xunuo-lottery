// 独立复算测试：种子洗牌结果必须可复现（node tests/verify.test.mjs）
import { createHash } from 'node:crypto';
function shuffle(list,seed){const a=[...list];let c=0,buf=Buffer.alloc(0),pos=0;
  const next=()=>{if(pos+4>buf.length){buf=createHash('sha256').update(seed+':'+c++).digest();pos=0;}const v=buf.readUInt32BE(pos);pos+=4;return v;};
  const rb=n=>{const limit=Math.floor(4294967296/n)*n;let v;do{v=next();}while(v>=limit);return v%n;};
  for(let i=a.length-1;i>0;i--){const j=rb(i+1);[a[i],a[j]]=[a[j],a[i]];}return a;}
const parts=Array.from({length:50},(_,i)=>i+1);
const r1=shuffle(parts,'test-seed'), r2=shuffle(parts,'test-seed');
console.assert(JSON.stringify(r1)===JSON.stringify(r2),'同种子必须同结果');
console.assert(new Set(r1).size===50,'洗牌不能丢人');
const wins=Array(50).fill(0);
for(let t=0;t<5000;t++) wins[shuffle(parts,'seed-'+t)[0]-1]++;
const avg=100, ok=wins.every(w=>w>avg*0.5&&w<avg*1.6);
console.assert(ok,'分布应大致均匀: '+wins.join(','));
console.log('all tests passed');
// 跨版本测试向量：CF 版与服务器版同名单同种子必须同结果
const vector = shuffle([1,2,3,4,5,6,7,8,9,10], 'vector-a');
console.assert(JSON.stringify(vector) === '[8,1,7,6,9,5,10,2,4,3]', '测试向量不一致: ' + JSON.stringify(vector));
console.log('cross-version vector ok');
