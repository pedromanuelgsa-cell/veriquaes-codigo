/* VeriQuaes Sello de tiempo: prueba que un archivo existía en una fecha, sin subirlo a ningún lado.
   1) Se calcula la huella SHA-256 del archivo en este dispositivo.
   2) Solo esa huella (mezclada con un número al azar) se envía a los calendarios públicos y gratuitos de OpenTimestamps,
      que la agrupan con otras y la anotan en la cadena de bloques de Bitcoin (registro público que nadie puede borrar ni cambiar).
   3) Queda un comprobante .ots (formato abierto OpenTimestamps) que cualquiera puede verificar, acá o con otras herramientas.
   Implementación propia del formato .ots (lectura, escritura, mejora y verificación), sin bibliotecas de terceros. */
(function(){
'use strict';
const T=JSON.parse(document.getElementById('vqt').textContent);
const L=document.documentElement.lang||'es';
const $=id=>document.getElementById(id);
const te=new TextEncoder(),S=crypto.subtle;
const rnd=n=>crypto.getRandomValues(new Uint8Array(n));
const hex=u=>Array.from(u,b=>b.toString(16).padStart(2,'0')).join('');
const unhex=s=>new Uint8Array((s.match(/../g)||[]).map(x=>parseInt(x,16)));
const cat=(...a)=>{let n=0;for(const x of a)n+=x.length;const o=new Uint8Array(n);let i=0;for(const x of a){o.set(x,i);i+=x.length;}return o;};
const eq=(a,b)=>{if(!a||!b)return a===b;if(a.length!==b.length)return false;for(let i=0;i<a.length;i++)if(a[i]!==b[i])return false;return true;};
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const b64=u=>{let s='';for(const b of u)s+=String.fromCharCode(b);return btoa(s);};
const ub64=s=>{const b=atob(s),u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;};
const fmtB=n=>{const u=T.units;let i=0;while(n>=1024&&i<u.length-1){n/=1024;i++;}return (i?n.toFixed(n<10?1:0):n)+' '+u[i];};
const fmtD=ms=>new Intl.DateTimeFormat(L,{dateStyle:'long',timeStyle:'short'}).format(new Date(ms));
function msg(el,t,cls){const e=$(el);e.textContent=t||'';e.className='ok'+(cls?' '+cls:'');}

const CALS=['https://a.pool.opentimestamps.org','https://b.pool.opentimestamps.org','https://a.pool.eternitywall.com','https://ots.btc.catallaxy.com'];
const CAL_OK=/^https:\/\/([a-z0-9-]+\.)*(opentimestamps\.org|eternitywall\.com|catallaxy\.com)$/;
const EXPLORERS=['https://mempool.space/api','https://blockstream.info/api'];
const ACC={Accept:'application/vnd.opentimestamps.v1'};

/* ---------- SHA-256 por partes (para archivos grandes) ---------- */
const K=new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
function Sha(){this.h=new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);this.buf=new Uint8Array(64);this.bl=0;this.len=0;this.w=new Uint32Array(64);}
Sha.prototype.block=function(b,o){const w=this.w,h=this.h;for(let i=0;i<16;i++)w[i]=(b[o+i*4]<<24)|(b[o+i*4+1]<<16)|(b[o+i*4+2]<<8)|b[o+i*4+3];
  for(let i=16;i<64;i++){const x=w[i-15],y=w[i-2];w[i]=(((x>>>7|x<<25)^(x>>>18|x<<14)^(x>>>3))+w[i-7]+((y>>>17|y<<15)^(y>>>19|y<<13)^(y>>>10))+w[i-16])|0;}
  let a=h[0],bb=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
  for(let i=0;i<64;i++){const t1=(hh+((e>>>6|e<<26)^(e>>>11|e<<21)^(e>>>25|e<<7))+((e&f)^(~e&g))+K[i]+w[i])|0,t2=(((a>>>2|a<<30)^(a>>>13|a<<19)^(a>>>22|a<<10))+((a&bb)^(a&c)^(bb&c)))|0;hh=g;g=f;f=e;e=(d+t1)|0;d=c;c=bb;bb=a;a=(t1+t2)|0;}
  h[0]+=a;h[1]+=bb;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;};
Sha.prototype.update=function(u){let i=0;this.len+=u.length;if(this.bl){while(this.bl<64&&i<u.length)this.buf[this.bl++]=u[i++];if(this.bl===64){this.block(this.buf,0);this.bl=0;}}
  for(;i+64<=u.length;i+=64)this.block(u,i);while(i<u.length)this.buf[this.bl++]=u[i++];};
Sha.prototype.digest=function(){const l=this.len*8;this.update(new Uint8Array([0x80]));while(this.bl!==56)this.update(new Uint8Array([0]));
  const t=new Uint8Array(8),dv=new DataView(t.buffer);dv.setUint32(0,Math.floor(l/4294967296));dv.setUint32(4,l>>>0);this.update(t);
  const o=new Uint8Array(32),od=new DataView(o.buffer);for(let i=0;i<8;i++)od.setUint32(i*4,this.h[i]);return o;};
const sha256=async u=>new Uint8Array(await S.digest('SHA-256',u));
async function hashFile(f,onp){
  if(f.size<=256*1024*1024){const d=await sha256(new Uint8Array(await f.arrayBuffer()));onp&&onp(1);return d;}
  const s=new Sha(),CH=8*1024*1024;for(let o=0;o<f.size;o+=CH){s.update(new Uint8Array(await f.slice(o,o+CH).arrayBuffer()));onp&&onp(Math.min(1,(o+CH)/f.size));await new Promise(r=>setTimeout(r,0));}
  return s.digest();
}

/* ---------- RIPEMD-160 (lo usan algunos comprobantes viejos) ---------- */
function ripemd160(m){
  const rl=[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13],
  rr=[5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11],
  sl=[11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6],
  sr=[8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11],
  KL=[0,0x5a827999,0x6ed9eba1,0x8f1bbcdc,0xa953fd4e],KR=[0x50a28be6,0x5c4dd124,0x6d703ef3,0x7a6d76e9,0];
  const f=(j,x,y,z)=>j<16?x^y^z:j<32?(x&y)|(~x&z):j<48?(x|~y)^z:j<64?(x&z)|(y&~z):x^(y|~z);
  const rot=(x,n)=>(x<<n)|(x>>>(32-n));
  const l=m.length,p=new Uint8Array(((l+8)>>6)*64+64);p.set(m);p[l]=0x80;const dv=new DataView(p.buffer);dv.setUint32(p.length-8,(l*8)>>>0,true);dv.setUint32(p.length-4,Math.floor(l/536870912),true);
  let h0=0x67452301,h1=0xefcdab89,h2=0x98badcfe,h3=0x10325476,h4=0xc3d2e1f0;
  for(let o=0;o<p.length;o+=64){const X=[];for(let i=0;i<16;i++)X.push(dv.getUint32(o+i*4,true));
    let al=h0,bl=h1,cl=h2,dl=h3,el=h4,ar=h0,br=h1,cr=h2,dr=h3,er=h4;
    for(let j=0;j<80;j++){const r=j>>4;let t=(rot((al+f(j,bl,cl,dl)+X[rl[j]]+KL[r])|0,sl[j])+el)|0;al=el;el=dl;dl=rot(cl,10);cl=bl;bl=t;
      t=(rot((ar+f(79-j,br,cr,dr)+X[rr[j]]+KR[r])|0,sr[j])+er)|0;ar=er;er=dr;dr=rot(cr,10);cr=br;br=t;}
    const t=(h1+cl+dr)|0;h1=(h2+dl+er)|0;h2=(h3+el+ar)|0;h3=(h4+al+br)|0;h4=(h0+bl+cr)|0;h0=t;}
  const o=new Uint8Array(20),od=new DataView(o.buffer);[h0,h1,h2,h3,h4].forEach((v,i)=>od.setUint32(i*4,v,true));return o;
}

/* ---------- formato .ots ---------- */
const MAGIC=unhex('004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294');
const AT_PEND='83dfe30d2ef90c8e',AT_BTC='0588960d73d71901',AT_LTC='06869a0d73d71b45';
const HASHLEN={2:20,3:20,8:32,0x67:32};
function R(u){let p=0;return{u8(){if(p>=u.length)throw new Error('eof');return u[p++];},bytes(n){if(p+n>u.length)throw new Error('eof');const b=u.slice(p,p+n);p+=n;return b;},
  vu(){let v=0,m=1,b;do{b=this.u8();v+=(b&127)*m;m*=128;}while(b&128);return v;},vb(){return this.bytes(this.vu());},end(){return p>=u.length;}};}
function W(){const a=[];return{u8(b){a.push(b);},bytes(b){for(const x of b)a.push(x);},vu(v){do{let b=v%128;v=Math.floor(v/128);if(v)b|=128;a.push(b);}while(v);},vb(b){this.vu(b.length);this.bytes(b);},out(){return new Uint8Array(a);}};}
function parseTs(r,d){if(d>256)throw new Error('deep');const n={atts:[],ops:[]};
  const item=t=>{if(t===0){n.atts.push({tag:r.bytes(8),payload:r.vb()});}
    else{const op={tag:t,arg:null};if(t===0xf0||t===0xf1)op.arg=r.vb();else if(!(t in HASHLEN)&&t!==0xf2&&t!==0xf3)throw new Error('op');op.child=parseTs(r,(d||0)+1);n.ops.push(op);}};
  let t=r.u8();while(t===0xff){item(r.u8());t=r.u8();}item(t);return n;}
function serTs(n,w){const it=[...n.atts.map(a=>[0,a]),...n.ops.map(o=>[1,o])];
  it.forEach(([k,x],i)=>{if(i<it.length-1)w.u8(0xff);if(!k){w.u8(0);w.bytes(x.tag);w.vb(x.payload);}else{w.u8(x.tag);if(x.arg)w.vb(x.arg);serTs(x.child,w);}});}
function merge(a,b){for(const at of b.atts)if(!a.atts.some(x=>eq(x.tag,at.tag)&&eq(x.payload,at.payload)))a.atts.push(at);
  for(const op of b.ops){const m=a.ops.find(x=>x.tag===op.tag&&eq(x.arg,op.arg));if(m)merge(m.child,op.child);else a.ops.push(op);}}
function parseOts(u){const r=R(u);if(!eq(r.bytes(31),MAGIC))throw new Error('magic');if(r.vu()!==1)throw new Error('ver');
  const ht=r.u8();if(!(ht in HASHLEN))throw new Error('hash');const digest=r.bytes(HASHLEN[ht]);const ts=parseTs(r,0);return {ht,digest,ts};}
function serOts(o){const w=W();w.bytes(MAGIC);w.vu(1);w.u8(o.ht);w.bytes(o.digest);serTs(o.ts,w);return w.out();}
async function apply(op,m){switch(op.tag){
  case 0xf0:return cat(m,op.arg);case 0xf1:return cat(op.arg,m);case 0xf2:return m.slice().reverse();case 0xf3:return te.encode(hex(m));
  case 8:return sha256(m);case 2:return new Uint8Array(await S.digest('SHA-1',m));case 3:return ripemd160(m);default:throw new Error('unsupported');}}
async function walk(n,m,out){for(const a of n.atts)out.push({node:n,msg:m,att:a});for(const op of n.ops){let c;try{c=await apply(op,m);}catch(_){continue;}await walk(op.child,c,out);}return out;}
function attInfo(a){const t=hex(a.tag),r=R(a.payload);
  try{if(t===AT_PEND)return{kind:'pending',uri:new TextDecoder().decode(r.vb())};if(t===AT_BTC)return{kind:'btc',height:r.vu()};if(t===AT_LTC)return{kind:'ltc',height:r.vu()};}catch(_){}
  return{kind:'unknown'};}

/* ---------- red ---------- */
function tfetch(u,o,ms){const c=new AbortController(),t=setTimeout(()=>c.abort(),ms||12000);return fetch(u,Object.assign({},o,{signal:c.signal,credentials:'omit',referrerPolicy:'no-referrer',cache:'no-store'})).finally(()=>clearTimeout(t));}
async function stamp(digest){
  const nonce=rnd(16),m=await sha256(cat(digest,nonce));const cal={atts:[],ops:[]};const ok=[];
  await Promise.all(CALS.map(async c=>{try{const r=await tfetch(c+'/digest',{method:'POST',headers:ACC,body:m});if(!r.ok)return;
    const ts=parseTs(R(new Uint8Array(await r.arrayBuffer())),0);merge(cal,ts);ok.push(c);}catch(_){}}));
  if(!ok.length)throw new Error('cal');
  return {ots:{ht:8,digest,ts:{atts:[],ops:[{tag:0xf0,arg:nonce,child:{atts:[],ops:[{tag:8,arg:null,child:cal}]}}]}},cals:ok};
}
async function upgrade(o){
  let changed=false;const items=await walk(o.ts,o.digest,[]);
  await Promise.all(items.map(async it=>{const ai=attInfo(it.att);if(ai.kind!=='pending'||!CAL_OK.test(ai.uri))return;
    try{const r=await tfetch(ai.uri+'/timestamp/'+hex(it.msg),{headers:ACC});if(r.status!==200)return;
      const ts=parseTs(R(new Uint8Array(await r.arrayBuffer())),0);const before=JSON.stringify(serTsHex(it.node));merge(it.node,ts);if(JSON.stringify(serTsHex(it.node))!==before)changed=true;}catch(_){}}));
  return changed;
}
function serTsHex(n){const w=W();serTs(n,w);return hex(w.out());}
async function btcCheck(height,m){
  for(const ex of EXPLORERS){try{
    const hr=await tfetch(ex+'/block-height/'+height);if(!hr.ok)continue;const bh=(await hr.text()).trim();if(!/^[0-9a-f]{64}$/.test(bh))continue;
    const br=await tfetch(ex+'/block/'+bh);if(!br.ok)continue;const b=await br.json();
    return {ok:String(b.merkle_root).toLowerCase()===hex(m.slice().reverse()),time:b.timestamp*1000,hash:bh,src:ex.replace(/^https:\/\/([^/]+).*/,'$1')};
  }catch(_){}}
  return null;
}
async function evaluate(o){
  const items=await walk(o.ts,o.digest,[]);let best=null,pend=0;const btc=[];
  for(const it of items){const ai=attInfo(it.att);if(ai.kind==='pending')pend++;else if(ai.kind==='btc')btc.push({h:ai.height,msg:it.msg});}
  btc.sort((a,b)=>a.h-b.h);
  for(const b of btc){const r=await btcCheck(b.h,b.msg);if(r&&r.ok){best={height:b.h,time:r.time,hash:r.hash,src:r.src};break;}if(r&&!r.ok)return {bad:true};if(!r)best={height:b.h,offline:true};}
  return {best,pend,btc:btc.length};
}

/* ---------- mis sellos (guardados solo en este navegador) ---------- */
const KEY='vq-sellos-v1';
const list=()=>{try{return JSON.parse(localStorage.getItem(KEY)||'[]');}catch(_){return [];}};
const saveList=l=>{try{localStorage.setItem(KEY,JSON.stringify(l.slice(0,300)));}catch(_){}};
function dl(name,bytes){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([bytes],{type:'application/octet-stream'}));a.download=name;document.body.append(a);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},2000);}
function renderList(){
  const l=list();$('mine').hidden=!l.length;
  $('mlist').innerHTML=l.map((s,i)=>`<li><div><b>${esc(s.name)}</b><span class="note">${esc(fmtD(s.at))} · ${s.btc?esc(T.st_btc.replace('{d}',fmtD(s.btc))):esc(T.st_pend)}</span><span class="mono note" dir="ltr">${s.hash}</span></div><div class="row"><button class="btn" data-dl="${i}" type="button">${esc(T.dl_ots)}</button><button class="btn" data-cert="${i}" type="button">${esc(T.cert)}</button><button class="btn" data-rm="${i}" type="button" aria-label="${esc(T.remove)}">✕</button></div></li>`).join('');
}
async function refreshAll(){
  const l=list();if(!l.length)return;msg('mm',T.checking);let n=0;
  for(const s of l){if(s.btc)continue;try{const o=parseOts(ub64(s.ots));if(await upgrade(o)){s.ots=b64(serOts(o));}const ev=await evaluate(o);if(ev.best&&ev.best.time){s.btc=ev.best.time;s.height=ev.best.height;n++;}}catch(_){}}
  saveList(l);renderList();msg('mm',n?T.upgraded.replace('{n}',n):T.still_pending);
}

/* ---------- certificado imprimible ---------- */
function cert(s){
  $('cert').innerHTML=`<div class="cbox"><p class="ck">VERIQUAES · ${esc(T.cert_k)}</p><h2>${esc(T.cert_h)}</h2>
  <dl><dt>${esc(T.c_file)}</dt><dd>${esc(s.name)}</dd><dt>${esc(T.c_hash)}</dt><dd class="mono">${s.hash}</dd><dt>${esc(T.c_req)}</dt><dd>${esc(fmtD(s.at))}</dd>
  <dt>${esc(T.c_state)}</dt><dd>${s.btc?esc(T.st_btc.replace('{d}',fmtD(s.btc)))+(s.height?' · '+esc(T.block)+' '+s.height:''):esc(T.st_pend)}</dd></dl>
  <p class="note">${esc(T.cert_note)}</p><p class="note">veriquaes.com · OpenTimestamps</p></div>`;
  $('cert').hidden=false;window.print();setTimeout(()=>{$('cert').hidden=true;},500);
}

/* ---------- sellar ---------- */
let cur=null;
async function pickStamp(f){
  if(!f)return;cur=null;$('sres').hidden=true;$('sgo').disabled=true;$('sinfo').hidden=false;
  $('sname').textContent=f.name+' · '+fmtB(f.size);$('shash').textContent=T.hashing;
  const d=await hashFile(f,p=>{$('shash').textContent=T.hashing+' '+Math.round(p*100)+'%';});
  cur={name:f.name,digest:d};$('shash').textContent=hex(d);$('sgo').disabled=false;
  const dup=list().find(s=>s.hash===hex(d));msg('sm',dup?T.dup.replace('{d}',fmtD(dup.at)):'');
}
async function doStamp(){
  if(!cur)return;$('sgo').disabled=true;msg('sm',T.sending);
  try{const r=await stamp(cur.digest);const bytes=serOts(r.ots);
    const s={name:cur.name,hash:hex(cur.digest),at:Date.now(),ots:b64(bytes)};const l=list();l.unshift(s);saveList(l);renderList();
    dl(cur.name+'.ots',bytes);msg('sm','');$('sres').hidden=false;$('scals').textContent=r.cals.map(c=>c.replace('https://','')).join(', ');
    $('scert').onclick=()=>cert(s);$('sdl').onclick=()=>dl(s.name+'.ots',bytes);
  }catch(_){msg('sm',T.cal_fail,'bad');}
  $('sgo').disabled=false;
}

/* ---------- verificar ---------- */
let vOts=null,vName='',vFileHash=null;
async function pickOts(f){if(!f)return;vName=f.name;try{vOts=parseOts(new Uint8Array(await f.arrayBuffer()));msg('vm',T.ots_ok.replace('{n}',f.name));}catch(_){vOts=null;msg('vm',T.ots_bad,'bad');}}
async function pickOrig(f){if(!f)return;vFileHash=null;msg('vm2',T.hashing);vFileHash=await hashFile(f,p=>msg('vm2',T.hashing+' '+Math.round(p*100)+'%'));msg('vm2',f.name+' · '+hex(vFileHash));}
async function doVerify(){
  const out=$('vres');out.innerHTML='';if(!vOts)return msg('vm',T.need_ots,'bad');
  if(vOts.ht!==8)return msg('vm',T.hash_unsup,'bad');
  if(vFileHash&&!eq(vFileHash,vOts.digest)){out.innerHTML=`<div class="warnb">${esc(T.v_mismatch)}</div>`;return;}
  msg('vm',T.checking);$('vgo').disabled=true;
  let changed=false;try{changed=await upgrade(vOts);}catch(_){}
  let ev;try{ev=await evaluate(vOts);}catch(_){ev={};}
  $('vgo').disabled=false;msg('vm','');
  let h='';
  if(ev.bad)h=`<div class="warnb">${esc(T.v_bad)}</div>`;
  else if(ev.best&&ev.best.time)h=`<div class="okb"><b>${esc(T.v_ok.replace('{d}',fmtD(ev.best.time)))}</b><p>${esc(T.v_ok2.replace('{h}',ev.best.height).replace('{s}',ev.best.src))}</p>${vFileHash?'':`<p class="note">${esc(T.v_nofile)}</p>`}</div>`;
  else if(ev.best&&ev.best.offline)h=`<div class="warnb">${esc(T.v_offline.replace('{h}',ev.best.height))}</div>`;
  else if(ev.pend)h=`<div class="warnb">${esc(T.v_pending)}</div>`;
  else h=`<div class="warnb">${esc(T.v_none)}</div>`;
  h+=`<p class="note">${esc(T.c_hash)}: <span class="mono" dir="ltr">${hex(vOts.digest)}</span></p>`;
  if(changed){h+=`<div class="row"><button class="btn gold" id="vdl" type="button">${esc(T.dl_new)}</button></div>`;}
  out.innerHTML=h;
  if(changed)$('vdl').onclick=()=>dl(vName.replace(/(\.ots)?$/,'.ots'),serOts(vOts));
  const l=list(),s=l.find(x=>x.hash===hex(vOts.digest));if(s&&ev.best&&ev.best.time&&!s.btc){s.btc=ev.best.time;s.height=ev.best.height;s.ots=b64(serOts(vOts));saveList(l);renderList();}
}

/* ---------- eventos ---------- */
function tab(name){for(const b of document.querySelectorAll('#tabs button')){const on=b.dataset.t===name;b.setAttribute('aria-selected',on);$('t-'+b.dataset.t).hidden=!on;}}
for(const b of document.querySelectorAll('#tabs button'))b.onclick=()=>tab(b.dataset.t);
$('sf').onchange=e=>{pickStamp(e.target.files[0]);e.target.value='';};
const dz=$('zona');
dz.addEventListener('dragover',e=>{e.preventDefault();dz.classList.add('over');});
dz.addEventListener('dragleave',()=>dz.classList.remove('over'));
dz.addEventListener('drop',e=>{e.preventDefault();dz.classList.remove('over');const f=e.dataTransfer&&e.dataTransfer.files[0];if(f)/\.ots$/i.test(f.name)?(tab('ve'),pickOts(f)):pickStamp(f);});
$('sgo').onclick=doStamp;
$('vots').onchange=e=>{pickOts(e.target.files[0]);e.target.value='';};
$('vorig').onchange=e=>{pickOrig(e.target.files[0]);e.target.value='';};
$('vgo').onclick=doVerify;
$('mref').onclick=refreshAll;
$('mlist').onclick=e=>{const b=e.target.closest('button');if(!b)return;const l=list();
  if(b.dataset.dl){const s=l[+b.dataset.dl];if(s)dl(s.name+'.ots',ub64(s.ots));}
  else if(b.dataset.cert){const s=l[+b.dataset.cert];if(s)cert(s);}
  else if(b.dataset.rm&&confirm(T.rm_q)){l.splice(+b.dataset.rm,1);saveList(l);renderList();}};
renderList();
// tesis que llega desde Mercados: se toma una sola vez y se borra de la memoria del navegador
if(location.hash==='#tesis'){try{const t=JSON.parse(localStorage.getItem('vq-tesis'));localStorage.removeItem('vq-tesis');if(t&&t.txt){history.replaceState(null,'',location.pathname);pickStamp(new File([t.txt],String(t.name)));$('t-se').scrollIntoView({block:'start'});}}catch(_){}}
window.VQOTS={parseOts,serOts,walk,attInfo,hex,unhex,ripemd160,Sha,merge,parseTs,R}; // para pruebas
})();
