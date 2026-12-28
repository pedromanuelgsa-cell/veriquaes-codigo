/* VeriQuaes base compartida de Confianza y Comunidad (Contratos, Herencia, Votaciones, Familia).
   - Abre tu Identidad VQ guardada en este navegador (pide la contraseña si la protegiste) y deriva llaves
     separadas para cada servicio (HKDF): nunca se usa la misma llave para dos cosas.
   - Firma y verifica con Ed25519 (la firma de tu Identidad VQ).
   - Habla con relés públicos de Nostr (eventos firmados con secp256k1/BIP-340) para guardar datos cifrados sin servidor propio.
   Nada de esto se envía a VeriQuaes. */
(function(G){
'use strict';
const T=JSON.parse(document.getElementById('vqt').textContent);
const $=id=>document.getElementById(id);
const te=new TextEncoder(),td=new TextDecoder(),S=crypto.subtle;
const rnd=n=>crypto.getRandomValues(new Uint8Array(n));
const hex=u=>Array.from(u,b=>b.toString(16).padStart(2,'0')).join('');
const unhex=s=>new Uint8Array((String(s).match(/../g)||[]).map(x=>parseInt(x,16)));
const b64u=u=>{let s='';for(let i=0;i<u.length;i+=0x8000)s+=String.fromCharCode.apply(null,u.subarray(i,i+0x8000));return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');};
const ub64=s=>{s=String(s||'').replace(/-/g,'+').replace(/_/g,'/').replace(/\s+/g,'');while(s.length%4)s+='=';const b=atob(s),u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;};
const cat=(...a)=>{let n=0;for(const x of a)n+=x.length;const o=new Uint8Array(n);let i=0;for(const x of a){o.set(x,i);i+=x.length;}return o;};
const sha=async u=>new Uint8Array(await S.digest('SHA-256',typeof u==='string'?te.encode(u):u));
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const now=()=>Math.floor(Date.now()/1000);
const lang=document.documentElement.lang||'es';
const B32='ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function b32(u,n){let v=0,bits=0,o='';for(const b of u){v=((v<<8)|b)>>>0;bits+=8;while(bits>=5&&o.length<n){o+=B32[(v>>>(bits-5))&31];bits-=5;}v&=(1<<bits)-1;if(o.length>=n)break;}return o;}
async function idOf(pub){const h=await sha(cat(te.encode('vq-id'),pub));return 'VQ-'+b32(h,16).match(/..../g).join('-');}
const ID_RE=/VQ-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}/;
const normId=s=>{const m=ID_RE.exec(String(s||'').toUpperCase().replace(/\s+/g,''));return m?m[0]:null;};
const fmtDate=(t,o)=>{try{return new Date(t).toLocaleString(lang,o||{dateStyle:'long',timeStyle:'short'});}catch(_){return String(t);}};
const fmtDay=t=>fmtDate(t,{dateStyle:'full'});
function msg(el,t,cls){const e=typeof el==='string'?$(el):el;if(!e)return;e.textContent=t||'';e.className='ok'+(cls?' '+cls:'');}
async function copy(b,txt){try{await navigator.clipboard.writeText(txt);const o=b.textContent;b.textContent=T.b_copied||'✓';setTimeout(()=>b.textContent=o,1500);}catch(_){}}
function dl(name,data,type){const a=document.createElement('a');a.href=URL.createObjectURL(data instanceof Blob?data:new Blob([data],{type:type||'application/octet-stream'}));a.download=name;document.body.append(a);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},2000);}
function qr(el,text,ecc){try{el.innerHTML=G.VQR.svg(G.VQR.encode(text,ecc||'L'),4);el.hidden=false;return true;}catch(_){el.innerHTML='';el.hidden=true;return false;}}
const fileName=s=>String(s||'veriquaes').normalize('NFKD').replace(/[^\w\- ]+/g,'').trim().replace(/\s+/g,'-').slice(0,60)||'veriquaes';
function tabs(box,onchange){const bs=[...box.querySelectorAll('button[data-t]')];const go=n=>{for(const b of bs){const on=b.dataset.t===n;b.setAttribute('aria-selected',on);const p=$('t-'+b.dataset.t);if(p)p.hidden=!on;}onchange&&onchange(n);};
  for(const b of bs)b.onclick=()=>go(b.dataset.t);return go;}

/* ---------- emblema (el mismo de Identidad VQ) ---------- */
const emCache=new Map();
async function emblem(pub){
  const k=b64u(pub);if(emCache.has(k))return emCache.get(k);
  const h=await sha(cat(te.encode('vq-emblem'),pub));const P=[];
  const hue=Math.round(h[0]/255*360),acc=`hsl(${hue} 60% 58%)`;
  P.push('<circle cx="50" cy="50" r="48" fill="none" stroke="currentColor" stroke-width="1.6"/>');
  for(let i=0;i<40;i++){const on=(h[1+(i>>3)]>>(i&7))&1,a=i/40*Math.PI*2-Math.PI/2,r1=39,r2=on?46:42.5;
    P.push(`<line x1="${(50+r1*Math.cos(a)).toFixed(2)}" y1="${(50+r1*Math.sin(a)).toFixed(2)}" x2="${(50+r2*Math.cos(a)).toFixed(2)}" y2="${(50+r2*Math.sin(a)).toFixed(2)}" stroke="currentColor" stroke-width="${on?2.2:1.2}" stroke-linecap="round"/>`);}
  const n=5+(h[7]%5),ro=33,ri=10+(h[8]%14),rot=h[9]/255*Math.PI;let pts=[];
  for(let i=0;i<n*2;i++){const r=i%2?ri:ro,a=rot+i*Math.PI/n;pts.push((50+r*Math.cos(a)).toFixed(2)+','+(50+r*Math.sin(a)).toFixed(2));}
  P.push(`<polygon points="${pts.join(' ')}" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>`);
  const m=3+(h[10]%4),rr=ri*0.62;pts=[];for(let i=0;i<m;i++){const a=-rot+i*2*Math.PI/m;pts.push((50+rr*Math.cos(a)).toFixed(2)+','+(50+rr*Math.sin(a)).toFixed(2));}
  P.push(`<polygon points="${pts.join(' ')}" fill="${acc}" opacity=".9"/>`);
  for(let i=0;i<6;i++){if(!((h[11]>>i)&1))continue;const a=i*Math.PI/3+rot/2;P.push(`<circle cx="${(50+24*Math.cos(a)).toFixed(2)}" cy="${(50+24*Math.sin(a)).toFixed(2)}" r="2.2" fill="${acc}"/>`);}
  const svg=`<svg viewBox="0 0 100 100" aria-hidden="true">${P.join('')}</svg>`;emCache.set(k,svg);return svg;
}

/* ---------- Identidad VQ ---------- */
const IDKEY='vq-id-v1',PK8E=unhex('302e020100300506032b657004220420');
function loadRec(){try{const r=JSON.parse(localStorage.getItem(IDKEY)||'null');return r&&r.pub?r:null;}catch(_){return null;}}
async function pwKey(pw,salt,it){const b=await S.importKey('raw',te.encode(pw),'PBKDF2',false,['deriveKey']);return S.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:it},b,{name:'AES-GCM',length:256},false,['decrypt']);}
function askPw(err){return new Promise(res=>{const d=$('vqdlg');$('vqpw').value='';$('vqdlg-m').textContent=err||'';d.showModal();$('vqpw').focus();
  $('vqdlg-f').onsubmit=e=>{e.preventDefault();d.close();res($('vqpw').value);};$('vqdlg-x').onclick=()=>{d.close();res(null);};d.oncancel=()=>res(null);});}
async function getE(rec){
  if(!rec.locked)return ub64(rec.e);
  let err='';for(;;){const pw=await askPw(err);if(pw===null)return null;
    try{const k=await pwKey(pw,ub64(rec.salt),+rec.it||600000);return new Uint8Array(await S.decrypt({name:'AES-GCM',iv:ub64(rec.iv)},k,ub64(rec.ct)));}catch(_){err=T.pw_wrong;}}
}
async function supported(nostr){
  if(!window.crypto||!crypto.subtle)return false;if(nostr&&(!G.VQSchnorr||!window.WebSocket))return false;
  try{await S.generateKey({name:'Ed25519'},false,['sign']);return true;}catch(_){return false;}
}
/* Devuelve ME = {id, ed (pública), alias, hk(info) -> 32 bytes, sign(u), aes(info) -> llave AES local, nostr(info) -> {sk,pk}} */
async function openMe(){
  const rec=loadRec();if(!rec)return {err:'noid'};
  const E=await getE(rec);if(!E)return {err:'locked'};
  const base=await S.importKey('raw',E,'HKDF',false,['deriveBits']);E.fill(0);
  const hk=async info=>new Uint8Array(await S.deriveBits({name:'HKDF',hash:'SHA-256',salt:te.encode('veriquaes-id-v1'),info:te.encode(info)},base,256));
  const s1=await hk('ed25519-sign');const edPriv=await S.importKey('pkcs8',cat(PK8E,s1),{name:'Ed25519'},true,['sign']);s1.fill(0);
  const ed=ub64((await S.exportKey('jwk',edPriv)).x);
  const ME={id:await idOf(ed),ed,alias:String(rec.alias||'').slice(0,60),hk};
  ME.sign=async u=>b64u(new Uint8Array(await S.sign({name:'Ed25519'},edPriv,u)));
  ME.aes=async info=>S.importKey('raw',await hk(info),{name:'AES-GCM'},false,['encrypt','decrypt']);
  ME.nostr=async info=>{let sk=await hk(info);for(let i=0;;i++){try{return {sk,pk:hex(G.VQSchnorr.getPublicKey(sk))};}catch(_){sk=await sha(cat(sk,[i]));}}};
  return ME;
}
async function edVerify(pubB64,sigB64,u){try{const pk=await S.importKey('raw',ub64(pubB64),{name:'Ed25519'},false,['verify']);return await S.verify({name:'Ed25519'},pk,ub64(sigB64),u);}catch(_){return false;}}
/* Pantallas comunes: sin soporte / sin identidad / bloqueada. Llama a ready(ME) cuando hay identidad. */
async function gate(ready,opts){
  opts=opts||{};
  if(!await supported(opts.nostr)){$('nosup').hidden=false;return;}
  const run=async()=>{$('v-locked').hidden=true;const ME=await openMe();
    if(ME.err==='noid'){$('v-noid').hidden=false;return;}
    if(ME.err==='locked'){$('v-locked').hidden=false;return;}
    const em=$('myem');if(em)em.innerHTML=await emblem(ME.ed);const mw=$('mew');if(mw)mw.hidden=false;const mi=$('myid');if(mi)mi.textContent=ME.id;const ma=$('myalias');if(ma)ma.textContent=ME.alias?'· '+ME.alias:'';
    ready(ME);};
  $('retry').onclick=run;
  if(opts.lazy)return run;
  run();return run;
}

/* ---------- AES-GCM con relleno ---------- */
function pad(u){let n=256;while(n<u.length+4)n*=2;const o=rnd(n);new DataView(o.buffer).setUint32(0,u.length);o.set(u,4);return o;}
function unpad(u){const l=new DataView(u.buffer,u.byteOffset).getUint32(0);if(l>u.length-4)throw new Error('pad');return u.subarray(4,4+l);}
async function aesKey(raw){return S.importKey('raw',raw,{name:'AES-GCM'},false,['encrypt','decrypt']);}
async function encJ(key,obj){const iv=rnd(12);const ct=new Uint8Array(await S.encrypt({name:'AES-GCM',iv},key,pad(te.encode(JSON.stringify(obj)))));return b64u(cat(iv,ct));}
async function decJ(key,s){const u=ub64(s);return JSON.parse(td.decode(unpad(new Uint8Array(await S.decrypt({name:'AES-GCM',iv:u.subarray(0,12)},key,u.subarray(12))))));}
/* Guardado local cifrado con una llave que sale de la identidad */
function store(key,aes){return {
  async get(def){const raw=localStorage.getItem(key);if(!raw)return def;try{return Object.assign(def,await decJ(aes,raw));}catch(_){return def;}},
  async set(obj){try{localStorage.setItem(key,await encJ(aes,obj));return true;}catch(_){return false;}}};}

/* ---------- Nostr ---------- */
const DEF_RELAYS=['wss://nos.lol','wss://relay.primal.net','wss://offchain.pub'];
const MALO=/^wss:\/\/(relay\.damus\.io|nostr\.mom)(?=[:\/]|$)/i; /* relés que los antivirus bloquean: no se usan aunque hayan quedado guardados */
function relaysCfg(){try{const c=JSON.parse(localStorage.getItem('vq-correo-cfg-v1')||'{}');const l=(Array.isArray(c.relays)?c.relays:[]).filter(u=>/^wss:\/\//.test(u)&&!MALO.test(u));if(l.length)return l.slice(0,12);}catch(_){}return DEF_RELAYS.slice();}
function randSk(){for(;;){const k=rnd(32);try{G.VQSchnorr.getPublicKey(k);return k;}catch(_){}}}
const lastRep=new Map(); /* reemplazables: dos cambios en el mismo segundo tienen que quedar en orden */
async function mkEvent(sk,kind,tags,content,created){
  const pk=hex(G.VQSchnorr.getPublicKey(sk));let ca=created||now();
  if(!created&&(kind===0||kind===3||(kind>=10000&&kind<20000)||(kind>=30000&&kind<40000))){
    const k=pk+':'+kind+':'+((tags.find(t=>t[0]==='d')||[])[1]||'');ca=Math.max(ca,(lastRep.get(k)||0)+1);lastRep.set(k,ca);}
  const idb=await sha(te.encode(JSON.stringify([0,pk,ca,kind,tags,content])));
  return {id:hex(idb),pubkey:pk,created_at:ca,kind,tags,content,sig:hex(G.VQSchnorr.sign(idb,sk))};
}
async function evOk(e){
  try{if(!e||typeof e.content!=='string'||!/^[0-9a-f]{64}$/.test(e.pubkey)||!/^[0-9a-f]{128}$/.test(e.sig))return false;
    const idb=await sha(te.encode(JSON.stringify([0,e.pubkey,e.created_at,e.kind,e.tags,e.content])));
    if(hex(idb)!==e.id)return false;return G.VQSchnorr.verify(unhex(e.sig),idb,unhex(e.pubkey));}catch(_){return false;}
}
const tag=(e,k)=>{const t=(e.tags||[]).find(x=>x[0]===k);return t?t[1]:null;};
class Relay{
  constructor(url,pool){this.url=url;this.pool=pool;this.ws=null;this.ok=false;this.wait=1000;this.subs=new Map();this.h=new Map();this.pend=new Map();this.dead=false;this.connect();}
  connect(){
    if(this.dead)return;let ws;try{ws=new WebSocket(this.url);}catch(_){return this.retry();}
    this.ws=ws;
    ws.onopen=()=>{this.ok=this.vivo=true;this.wait=1000;for(const [id,f] of this.subs)this.send(['REQ',id,...f]);this.pool.st();};
    ws.onmessage=e=>{let m;try{m=JSON.parse(e.data);}catch(_){return;}this.on(m);};
    ws.onclose=()=>{const was=this.ok;this.ok=false;for(const [,p] of this.pend)p(false);this.pend.clear();if(was)this.pool.st();for(const [,h] of this.h)h.eose&&h.eose(this,true);this.retry();};
    ws.onerror=()=>{};
  }
  /* 4 fallos sin haber conectado nunca, con otro relé andando: está caído o bloqueado, no se insiste hasta recargar */
  retry(){if(this.dead)return;if(!this.vivo&&[...this.pool.r.values()].some(r=>r.ok)&&(this.mal=(this.mal||0)+1)>=4)return;clearTimeout(this.rt);this.rt=setTimeout(()=>this.connect(),this.wait);this.wait=Math.min(this.wait*2,60000);}
  close(){this.dead=true;clearTimeout(this.rt);if(this.ws){this.ws.onclose=null;try{this.ws.close();}catch(_){}}this.ok=false;}
  send(a){if(this.ws&&this.ws.readyState===1){this.ws.send(JSON.stringify(a));return true;}return false;}
  sub(id,filters,h){this.subs.set(id,filters);this.h.set(id,h);if(!this.send(['REQ',id,...filters])&&(!this.ws||this.ws.readyState>1))h.eose&&h.eose(this,true);}
  unsub(id){this.subs.delete(id);this.h.delete(id);this.send(['CLOSE',id]);}
  publish(ev){return new Promise(res=>{const go=()=>{if(!this.send(['EVENT',ev]))return false;const t=setTimeout(()=>{this.pend.delete(ev.id);res(false);},9000);this.pend.set(ev.id,ok=>{clearTimeout(t);res(ok);});return true;};
    if(go())return;let n=0;const iv=setInterval(()=>{if(go()||++n>12){clearInterval(iv);if(n>12)res(false);}},500);});}
  async on(m){
    const h=this.h.get(m[1]);
    if(m[0]==='EVENT'&&h){if(await evOk(m[2]))h.ev(m[2],this);}
    else if(m[0]==='EOSE'&&h)h.eose&&h.eose(this);
    else if(m[0]==='OK'){const p=this.pend.get(m[1]);if(p){this.pend.delete(m[1]);p(!!m[2]||/duplicate/i.test(m[3]||''));}}
    else if(m[0]==='AUTH'&&this.pool.authSk){try{const ev=await mkEvent(this.pool.authSk,22242,[['relay',this.url],['challenge',String(m[1])]],'');this.send(['AUTH',ev]);}catch(_){}}
    else if(m[0]==='CLOSED'&&/^auth-required/.test(m[2]||'')&&this.subs.has(m[1])){setTimeout(()=>{if(this.subs.has(m[1]))this.send(['REQ',m[1],...this.subs.get(m[1])]);},1200);}
  }
}
class Pool{
  constructor(urls,statusEl){this.el=statusEl;this.authSk=null;this.r=new Map();for(const u of (urls||relaysCfg()))this.r.set(u,new Relay(u,this));this.st();}
  st(){if(!this.el)return;const on=[...this.r.values()].filter(r=>r.ok).length;this.el.textContent=(T.net_s||'{a}/{b}').replace('{a}',on).replace('{b}',this.r.size);this.el.className=on?'':'off';}
  /* termina cuando contestaron todos, o 2,5 s después del primero que lo guardó: un relé caído no frena a nadie */
  publish(ev){return new Promise(res=>{const rs=[...this.r.values()];let n=0,left=rs.length,t=null;if(!left)return res(0);
    for(const x of rs)x.publish(ev).then(ok=>{left--;if(ok){n++;if(!t)t=setTimeout(()=>res(n),2500);}if(!left){clearTimeout(t);res(n);}});});}
  query(filter,ms){return new Promise(res=>{
    const id='q'+hex(rnd(4)),out=new Map(),rs=[...this.r.values()],fin=new Set();let g=null,real=false;
    const done=()=>{clearTimeout(t);clearTimeout(g);for(const r of rs)r.unsub(id);res([...out.values()]);};const t=setTimeout(done,ms||8000);
    if(!rs.length)return done();
    const eose=(r,down)=>{if(!down)real=true;fin.add(r);
      if(real&&fin.size>=rs.length)return done();
      if(!g&&(real||fin.size>=rs.length))g=setTimeout(done,3000);}; /* los demás tienen 3 s más; un relé caído no hace esperar */
    for(const r of rs)r.sub(id,[filter],{ev:e=>out.set(e.id,e),eose});
  });}
  sub(id,filter,onev){for(const r of this.r.values())r.sub(id,[filter],{ev:e=>onev(e)});}
  unsub(id){for(const r of this.r.values())r.unsub(id);}
  close(){for(const r of this.r.values())r.close();}
}
/* el evento reemplazable más nuevo (kind 30078) de un autor para una etiqueta d */
async function latest(pool,author,d,ms){const evs=await pool.query({kinds:[30078],authors:[author],'#d':[d],limit:20},ms);
  return evs.filter(e=>e.pubkey===author&&tag(e,'d')===d).sort((a,b)=>b.created_at-a.created_at)[0]||null;}

/* ---------- recordatorio de calendario (.ics) ---------- */
function ics(title,desc,whenMs,alarmsDays,url){
  const f=ms=>new Date(ms).toISOString().replace(/[-:]/g,'').replace(/\.\d+/,'');
  const e=s=>String(s).replace(/\\/g,'\\\\').replace(/\n/g,'\\n').replace(/[,;]/g,m=>'\\'+m);
  const L=['BEGIN:VCALENDAR','VERSION:2.0','PRODID:-//VeriQuaes//ES','CALSCALE:GREGORIAN','BEGIN:VEVENT','UID:'+hex(rnd(12))+'@veriquaes.com','DTSTAMP:'+f(Date.now()),
    'DTSTART:'+f(whenMs),'DTEND:'+f(whenMs+3600000),'SUMMARY:'+e(title),'DESCRIPTION:'+e(desc)];
  if(url)L.push('URL:'+url);
  for(const d of alarmsDays||[])L.push('BEGIN:VALARM','ACTION:DISPLAY','DESCRIPTION:'+e(title),'TRIGGER:-P'+d+'D','END:VALARM');
  L.push('END:VEVENT','END:VCALENDAR');return L.join('\r\n')+'\r\n';
}

G.VQ={T,$,te,td,S,rnd,hex,unhex,b64u,ub64,cat,sha,esc,now,lang,idOf,normId,ID_RE,fmtDate,fmtDay,msg,copy,dl,qr,fileName,tabs,emblem,
  loadRec,openMe,edVerify,gate,supported,pad,unpad,aesKey,encJ,decJ,store,DEF_RELAYS,relaysCfg,randSk,mkEvent,evOk,tag,Pool,latest,ics};
})(window);
