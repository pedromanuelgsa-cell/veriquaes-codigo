/* VeriQuaes Correo VQ: correo entre identidades VQ, cifrado de punta a punta, sin servidor propio y gratis.
   - Las llaves salen de tu Identidad VQ (las mismas 24 palabras): firma Ed25519, cifrado X25519 y una llave secp256k1
     para hablar con los relés públicos de Nostr, que guardan los sobres hasta que el destinatario los busca.
   - Cada mensaje va en un "sobre" de un solo uso: el relé ve a qué buzón va, pero no quién lo manda ni qué dice.
   - Adentro, el mensaje va firmado con tu identidad: el destinatario ve tu emblema y sabe que nadie lo falsificó.
   - Tu bandeja se guarda solo en este equipo, cifrada con una llave que sale de tu identidad. */
(function(){
'use strict';
const T=JSON.parse(document.getElementById('vqt').textContent);
const $=id=>document.getElementById(id);
const te=new TextEncoder(),td=new TextDecoder(),S=crypto.subtle;
const rnd=n=>crypto.getRandomValues(new Uint8Array(n));
const hex=u=>Array.from(u,b=>b.toString(16).padStart(2,'0')).join('');
const unhex=s=>new Uint8Array((String(s).match(/../g)||[]).map(x=>parseInt(x,16)));
const b64u=u=>{let s='';for(let i=0;i<u.length;i+=0x8000)s+=String.fromCharCode.apply(null,u.subarray(i,i+0x8000));return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');};
const ub64=s=>{s=String(s||'').replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';const b=atob(s),u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;};
const cat=(...a)=>{let n=0;for(const x of a)n+=x.length;const o=new Uint8Array(n);let i=0;for(const x of a){o.set(x,i);i+=x.length;}return o;};
const sha=async u=>new Uint8Array(await S.digest('SHA-256',u));
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const now=()=>Math.floor(Date.now()/1000);
const B32='ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function b32(u,n){let v=0,bits=0,o='';for(const b of u){v=((v<<8)|b)>>>0;bits+=8;while(bits>=5&&o.length<n){o+=B32[(v>>>(bits-5))&31];bits-=5;}v&=(1<<bits)-1;if(o.length>=n)break;}return o;}
async function idOf(pub){const h=await sha(cat(te.encode('vq-id'),pub));return 'VQ-'+b32(h,16).match(/..../g).join('-');}
const ID_RE=/VQ-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}/;
const normId=s=>{const m=ID_RE.exec(String(s||'').toUpperCase().replace(/\s+/g,''));return m?m[0]:null;};
const lang=document.documentElement.lang;
const fmtDate=t=>{try{const d=new Date(t);const same=new Date().toDateString()===d.toDateString();return d.toLocaleString(lang,same?{timeStyle:'short'}:{dateStyle:'medium',timeStyle:'short'});}catch(_){return String(t);}};
function msg(el,t,cls){const e=$(el);if(!e)return;e.textContent=t||'';e.className='ok'+(cls?' '+cls:'');}

const KIND_WRAP=1059,KIND_CARD=30078,DTAG='veriquaes-correo';
const DEF_RELAYS=['wss://nos.lol','wss://relay.primal.net','wss://offchain.pub'];
const MALO=/^wss:\/\/(relay\.damus\.io|nostr\.mom)(?=[:\/]|$)/i; /* relés que los antivirus bloquean: no se usan aunque hayan quedado guardados */
const CFG='vq-correo-cfg-v1',IDKEY='vq-id-v1';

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

/* ---------- llaves derivadas de la identidad ---------- */
const PK8E=unhex('302e020100300506032b657004220420'),PK8X=unhex('302e020100300506032b656e04220420');
async function hk(E,info){const b=await S.importKey('raw',E,'HKDF',false,['deriveBits']);return new Uint8Array(await S.deriveBits({name:'HKDF',hash:'SHA-256',salt:te.encode('veriquaes-id-v1'),info:te.encode(info)},b,256));}
let ME=null; // {id,ed,edPriv,x,xPriv,n(hex),nsk,box(AES)}
async function deriveMe(E){
  const s1=await hk(E,'ed25519-sign');const edPriv=await S.importKey('pkcs8',cat(PK8E,s1),{name:'Ed25519'},true,['sign']);
  const ed=ub64((await S.exportKey('jwk',edPriv)).x);
  const s2=await hk(E,'correo-x25519');const xPriv=await S.importKey('pkcs8',cat(PK8X,s2),{name:'X25519'},true,['deriveBits']);
  const x=ub64((await S.exportKey('jwk',xPriv)).x);
  let nsk=await hk(E,'correo-nostr-secp256k1'),n;
  for(let i=0;;i++){try{n=hex(VQSchnorr.getPublicKey(nsk));break;}catch(_){nsk=await sha(cat(nsk,[i]));}}
  const box=await S.importKey('raw',await hk(E,'correo-local-aes'),{name:'AES-GCM'},false,['encrypt','decrypt']);
  s1.fill(0);s2.fill(0);
  return {id:await idOf(ed),ed,edPriv,x,xPriv,n,nsk,box};
}
const myCard=()=>({id:ME.id,ed:b64u(ME.ed),x:b64u(ME.x),n:ME.n,alias:(rec&&rec.alias)||''});

/* ---------- firmas ---------- */
async function edSign(u){return b64u(new Uint8Array(await S.sign({name:'Ed25519'},ME.edPriv,u)));}
async function edVerify(pubB64,sigB64,u){try{const pk=await S.importKey('raw',ub64(pubB64),{name:'Ed25519'},false,['verify']);return await S.verify({name:'Ed25519'},pk,ub64(sigB64),u);}catch(_){return false;}}
const cardPayload=c=>te.encode(['VQCARD1',c.id,c.ed,c.x,c.n,c.alias||'',c.t].join('\n'));
async function signCard(){const c=myCard();c.t=new Date().toISOString();c.sig=await edSign(cardPayload(c));return c;}
async function validCard(c){
  if(!c||typeof c!=='object'||!c.id||!c.ed||!c.x||!c.n||!c.sig||!c.t)return null;
  try{if(ub64(c.ed).length!==32||ub64(c.x).length!==32||!/^[0-9a-f]{64}$/.test(c.n))return null;
    if(await idOf(ub64(c.ed))!==c.id)return null;if(!await edVerify(c.ed,c.sig,cardPayload(c)))return null;}catch(_){return null;}
  return {id:c.id,ed:c.ed,x:c.x,n:c.n,alias:String(c.alias||'').slice(0,60),t:c.t};
}
const mailPayload=async m=>te.encode(['VQMAIL1',m.from.id,m.from.x,m.from.n,m.to,m.t,m.mid,m.re||'',String(m.exp||0),hex(await sha(te.encode((m.subj||'')+'\n'+(m.body||''))))].join('\n'));

/* ---------- sobres cifrados (X25519 + HKDF + AES-GCM, con relleno) ---------- */
async function aesFrom(shared,salt){const b=await S.importKey('raw',shared,'HKDF',false,['deriveKey']);return S.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:te.encode('vq-correo-v1')},b,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);}
function pad(u){let n=512;while(n<u.length+4)n*=2;const o=rnd(n);new DataView(o.buffer).setUint32(0,u.length);o.set(u,4);return o;}
function unpad(u){const l=new DataView(u.buffer,u.byteOffset).getUint32(0);if(l>u.length-4)throw 0;return u.subarray(4,4+l);}
async function sealTo(xpub,obj){
  const eph=await S.generateKey({name:'X25519'},true,['deriveBits']);const ephPub=new Uint8Array(await S.exportKey('raw',eph.publicKey));
  const rp=await S.importKey('raw',xpub,{name:'X25519'},false,[]);
  const sh=new Uint8Array(await S.deriveBits({name:'X25519',public:rp},eph.privateKey,256));
  const k=await aesFrom(sh,cat(ephPub,xpub));const iv=rnd(12);
  const ct=new Uint8Array(await S.encrypt({name:'AES-GCM',iv},k,pad(te.encode(JSON.stringify(obj)))));
  return 'VQM1.'+b64u(cat(ephPub,iv,ct));
}
async function openSealed(str){
  if(typeof str!=='string'||!str.startsWith('VQM1.'))throw 0;const u=ub64(str.slice(5));if(u.length<60)throw 0;
  const ephPub=u.subarray(0,32),iv=u.subarray(32,44),ct=u.subarray(44);
  const ep=await S.importKey('raw',ephPub,{name:'X25519'},false,[]);
  const sh=new Uint8Array(await S.deriveBits({name:'X25519',public:ep},ME.xPriv,256));
  const k=await aesFrom(sh,cat(ephPub,ME.x));
  return JSON.parse(td.decode(unpad(new Uint8Array(await S.decrypt({name:'AES-GCM',iv},k,ct)))));
}

/* ---------- eventos Nostr ---------- */
function randSk(){for(;;){const k=rnd(32);try{VQSchnorr.getPublicKey(k);return k;}catch(_){}}}
async function mkEvent(sk,kind,tags,content,created){
  const pk=hex(VQSchnorr.getPublicKey(sk));const ca=created||now();
  const idb=await sha(te.encode(JSON.stringify([0,pk,ca,kind,tags,content])));
  return {id:hex(idb),pubkey:pk,created_at:ca,kind,tags,content,sig:hex(VQSchnorr.sign(idb,sk))};
}

/* ---------- relés ---------- */
let cfg={relays:DEF_RELAYS.slice(),findable:true,notif:false};
try{Object.assign(cfg,JSON.parse(localStorage.getItem(CFG)||'{}'));}catch(_){}
if(Array.isArray(cfg.relays))cfg.relays=cfg.relays.filter(u=>!MALO.test(u));if(!Array.isArray(cfg.relays)||!cfg.relays.length)cfg.relays=DEF_RELAYS.slice();
const saveCfg=()=>localStorage.setItem(CFG,JSON.stringify(cfg));
const relays=new Map();
class Relay{
  constructor(url){this.url=url;this.ws=null;this.ok=false;this.wait=1000;this.subs=new Map();this.pend=new Map();this.dead=false;this.authed=false;this.connect();}
  connect(){
    if(this.dead)return;let ws;try{ws=new WebSocket(this.url);}catch(_){return this.retry();}
    this.ws=ws;
    ws.onopen=()=>{this.ok=this.vivo=true;this.wait=1000;this.authed=false;for(const [id,f] of this.subs)this.send(['REQ',id,...f]);status();};
    ws.onmessage=e=>{let m;try{m=JSON.parse(e.data);}catch(_){return;}this.on(m);};
    ws.onclose=()=>{const was=this.ok;this.ok=false;for(const [,p] of this.pend)p(false);this.pend.clear();if(was)status();if(this.handlers)for(const [,h] of this.handlers)h.eose&&h.eose(this,true);this.retry();};
    ws.onerror=()=>{};
  }
  /* 4 fallos sin haber conectado nunca, con otro relé andando: está caído o bloqueado, no se insiste hasta recargar */
  retry(){if(this.dead)return;if(!this.vivo&&[...relays.values()].some(r=>r.ok)&&(this.mal=(this.mal||0)+1)>=4)return;clearTimeout(this.rt);this.rt=setTimeout(()=>this.connect(),this.wait);this.wait=Math.min(this.wait*2,60000);}
  close(){this.dead=true;clearTimeout(this.rt);if(this.ws){this.ws.onclose=null;try{this.ws.close();}catch(_){}}this.ok=false;}
  send(a){if(this.ws&&this.ws.readyState===1){this.ws.send(JSON.stringify(a));return true;}return false;}
  sub(id,filters,h){this.subs.set(id,filters);this.handlers=this.handlers||new Map();this.handlers.set(id,h);if(!this.send(['REQ',id,...filters])&&(!this.ws||this.ws.readyState>1))h.eose&&h.eose(this,true);}
  unsub(id){this.subs.delete(id);if(this.handlers)this.handlers.delete(id);this.send(['CLOSE',id]);}
  publish(ev){return new Promise(res=>{const go=()=>{if(!this.send(['EVENT',ev]))return false;const t=setTimeout(()=>{this.pend.delete(ev.id);res(false);},9000);this.pend.set(ev.id,ok=>{clearTimeout(t);res(ok);});return true;};
    if(go())return;let n=0;const iv=setInterval(()=>{if(go())clearInterval(iv);else if(++n>12||this.dead){clearInterval(iv);res(false);}},500);});} /* si todavía se está conectando, espera hasta 6 s */
  async on(m){
    const h=this.handlers&&this.handlers.get(m[1]);
    if(m[0]==='EVENT'&&h)h.ev(m[2],this);
    else if(m[0]==='EOSE'&&h)h.eose&&h.eose(this);
    else if(m[0]==='OK'){const p=this.pend.get(m[1]);if(p){this.pend.delete(m[1]);p(!!m[2]||/duplicate/i.test(m[3]||''));}}
    else if(m[0]==='AUTH'&&ME){try{const ev=await mkEvent(ME.nsk,22242,[['relay',this.url],['challenge',String(m[1])]],'');this.send(['AUTH',ev]);this.authed=true;}catch(_){}}
    else if(m[0]==='CLOSED'&&/^auth-required/.test(m[2]||'')&&this.subs.has(m[1])){setTimeout(()=>{if(this.subs.has(m[1]))this.send(['REQ',m[1],...this.subs.get(m[1])]);},1200);}
  }
}
function startRelays(){for(const r of relays.values())r.close();relays.clear();for(const u of cfg.relays)relays.set(u,new Relay(u));status();}
function status(){
  const on=[...relays.values()].filter(r=>r.ok).length,all=relays.size;
  $('net').textContent=T.net_s.replace('{a}',on).replace('{b}',all);$('net').className=on?'':'off';
}
/* termina cuando contestaron todos, o 2,5 s después del primero que lo guardó: un relé caído no frena a nadie */
function publishAll(ev){return new Promise(res=>{const rs=[...relays.values()];let n=0,left=rs.length,t=null;if(!left)return res(0);
  for(const x of rs)x.publish(ev).then(ok=>{left--;if(ok){n++;if(!t)t=setTimeout(()=>res(n),2500);}if(!left){clearTimeout(t);res(n);}});});}
function query(filter,ms){return new Promise(res=>{
  const id='q'+hex(rnd(4)),out=[],rs=[...relays.values()],fin=new Set();let g=null,real=false;
  const done=()=>{clearTimeout(t);clearTimeout(g);for(const r of rs)r.unsub(id);res(out);};const t=setTimeout(done,ms||7000);
  if(!rs.length)return done();
  const eose=(r,down)=>{if(!down)real=true;fin.add(r);
    if(real&&fin.size>=rs.length)return done();
    if(!g&&(real||fin.size>=rs.length))g=setTimeout(done,3000);};
  for(const r of rs)r.sub(id,[filter],{ev:e=>out.push(e),eose});
});}

/* ---------- buzón local cifrado ---------- */
let rec=null,D=null,saveT=null;
const boxKey=()=>'vq-correo-v1:'+rec.pub.slice(0,22);
const blank=()=>({msgs:{},contacts:{},blocked:{},seen:[],since:0,cardAt:0,cardAlias:null});
async function loadBox(){
  const raw=localStorage.getItem(boxKey());if(!raw){D=blank();return;}
  try{const o=JSON.parse(raw);D=Object.assign(blank(),JSON.parse(td.decode(await S.decrypt({name:'AES-GCM',iv:ub64(o.iv)},ME.box,ub64(o.ct)))));}catch(_){try{localStorage.setItem(boxKey()+':copia',raw);}catch(_){}D=blank();}
}
function save(){clearTimeout(saveT);saveT=setTimeout(saveNow,250);}
async function saveNow(){if(!D)return;if(D.seen.length>3000)D.seen=D.seen.slice(-2000);const iv=rnd(12);
  const ct=new Uint8Array(await S.encrypt({name:'AES-GCM',iv},ME.box,te.encode(JSON.stringify(D))));
  try{localStorage.setItem(boxKey(),JSON.stringify({v:1,iv:b64u(iv),ct:b64u(ct)}));}catch(_){msg('setm',T.full,'bad');}}
let seenSet=new Set();

/* ---------- recibir ---------- */
let live=false;
async function onWrap(ev){
  if(!ev||ev.kind!==KIND_WRAP||seenSet.has(ev.id))return;
  /* la huella tiene que ser la del contenido: si no, un relé podría gastar la de un correo real y taparlo */
  if(hex(await sha(te.encode(JSON.stringify([0,ev.pubkey,ev.created_at,ev.kind,ev.tags,ev.content]))))!==ev.id||seenSet.has(ev.id))return;
  seenSet.add(ev.id);D.seen.push(ev.id);
  D.since=Math.max(D.since,Math.min(ev.created_at,now())); /* una fecha futura no puede tapar los correos que siguen */
  let o;try{o=await openSealed(ev.content);}catch(_){save();return;}
  const MID=/^[A-Za-z0-9_-]{12,40}$/;if(!o||!MID.test((o.k==='c'?o.m&&o.m.mid:o.mid)||'')){save();return;}
  try{
    if(o.k==='c'){ // copia de algo que mandé yo (desde este u otro equipo)
      const m=o.m;if(!m||m.from.id!==ME.id||!await edVerify(m.from.ed,m.sig,await mailPayload(m)))return;
      const tc=o.toCard||{};if(tc.id!==m.to||!tc.ed||!tc.x||!tc.n||await idOf(ub64(tc.ed))!==tc.id)return;const card={id:tc.id,ed:tc.ed,x:tc.x,n:tc.n,alias:String(tc.alias||'').slice(0,60)};
      if(!D.msgs[m.mid])D.msgs[m.mid]=pick(m,'out',ev.id,true);if(!D.contacts[card.id])addContact(card);
    }else if(o.k==='m'){
      const m=o;if(m.to!==ME.id||!m.from||await idOf(ub64(m.from.ed))!==m.from.id)return;
      if(!await edVerify(m.from.ed,m.sig,await mailPayload(m)))return;
      if(D.blocked[m.from.id]||D.msgs[m.mid])return;
      D.msgs[m.mid]=pick(m,'in',ev.id,false);
      if(D.contacts[m.from.id]){const c=D.contacts[m.from.id];c.x=m.from.x;c.n=m.from.n;c.alias=String(m.from.alias||'').slice(0,60);}
      if(live)notify(D.msgs[m.mid]);
    }else return;
    save();schedule();
  }catch(_){}
}
function pick(m,dir,eid,read){return {mid:String(m.mid).slice(0,40),eid,dir,from:{id:m.from.id,ed:m.from.ed,x:m.from.x,n:m.from.n,alias:String(m.from.alias||'').slice(0,60)},to:m.to,
  subj:String(m.subj||'').slice(0,200),body:String(m.body||'').slice(0,20000),t:m.t,exp:+m.exp||0,re:m.re?String(m.re).slice(0,40):'',read};}
function subscribe(){
  const since=Math.max(0,(D.since||0)-3*86400);const fin=new Set();
  const f={kinds:[KIND_WRAP],'#p':[ME.n],limit:500};if(since)f.since=since;
  for(const r of relays.values())r.sub('in',[f],{ev:e=>onWrap(e),eose:x=>{fin.add(x);if(fin.size>=relays.size)live=true;}});
  setTimeout(()=>{live=true;},12000);
}
async function notify(m){
  if(!cfg.notif||!document.hidden||!('Notification' in window)||Notification.permission!=='granted')return;
  const title=T.n_new,body=(m.from.alias||m.from.id)+(m.subj?' · '+m.subj:'');
  try{const reg=await navigator.serviceWorker.getRegistration();if(reg){reg.showNotification(title,{body,tag:'vq-correo',icon:'/icons/icon-192.png',data:{url:location.pathname}});return;}}catch(_){}
  try{new Notification(title,{body,tag:'vq-correo'});}catch(_){}
}

/* ---------- tarjeta de buzón (directorio opcional) ---------- */
async function publishCard(force){
  const alias=(rec&&rec.alias)||'';
  if(cfg.findable){
    if(!force&&D.cardAt&&now()-D.cardAt<5*86400&&D.cardAlias===alias)return;
    const c=await signCard();
    const ev=await mkEvent(ME.nsk,KIND_CARD,[['d',DTAG],['v',ME.id]],JSON.stringify(c));
    if(await publishAll(ev)){D.cardAt=now();D.cardAlias=alias;save();}
  }else if(D.cardAt){
    const ev=await mkEvent(ME.nsk,KIND_CARD,[['d',DTAG]],JSON.stringify({v:1,gone:true}));
    if(await publishAll(ev)){D.cardAt=0;D.cardAlias=null;save();}
  }
}
async function lookup(id){
  const evs=await query({kinds:[KIND_CARD],'#v':[id],limit:10},7000);let best=null;
  for(const e of evs){let c;try{c=JSON.parse(e.content);}catch(_){continue;}
    const v=await validCard(c);if(!v||v.id!==id||v.n!==e.pubkey)continue;
    if(!best||v.t>best.t)best=v;}
  return best;
}
const cardLink=async()=>location.origin+location.pathname+'#c='+b64u(te.encode(JSON.stringify(await signCard())));
async function cardFromText(s){
  const m=/#c=([A-Za-z0-9_-]{40,})/.exec(String(s||''));if(!m)return null;
  try{return await validCard(JSON.parse(td.decode(ub64(m[1]))));}catch(_){return null;}
}
/* Resuelve "VQ-XXXX…" o un enlace de tarjeta: primero contactos, después la tarjeta pegada, después el directorio. */
async function resolve(s,st){
  const card=await cardFromText(s);if(card)return card;
  const id=normId(s);if(!id)throw new Error(T.e_badid);
  if(id===ME.id)return myCard();
  if(D.contacts[id])return D.contacts[id];
  msg(st,T.searching);const c=await lookup(id);
  if(!c)throw new Error(T.e_notfound);return c;
}
function addContact(c,nick){const o=D.contacts[c.id]||{added:new Date().toISOString(),nick:''};Object.assign(o,{id:c.id,ed:c.ed,x:c.x,n:c.n,alias:c.alias||''});if(nick!=null)o.nick=nick;D.contacts[c.id]=o;delete D.blocked[c.id];save();}
/* abrir un enlace no alcanza para sumar (ni desbloquear) a nadie: queda cargado y la persona decide */
const CARDQ={"es": "{w} te pasó su tarjeta. Tocá «{b}» si querés sumarlo a tus contactos.", "en": "{w} shared a card with you. Press “{b}” if you want them in your contacts.", "fr": "{w} vous a partagé sa carte. Cliquez sur « {b} » pour l’ajouter à vos contacts.", "pt": "{w} compartilhou o cartão com você. Toque em “{b}” se quiser adicionar aos seus contatos.", "de": "{w} hat dir eine Karte geschickt. Drücke „{b}“, wenn du den Kontakt aufnehmen willst.", "ar": "شارك {w} بطاقته معك. اضغط «{b}» إن أردت إضافته إلى جهات الاتصال."}[(document.documentElement.lang||'es').slice(0,2)];
function offerCard(c,link){view='ct';if(D.contacts[c.id]&&!D.blocked[c.id]){addContact(c);$('cta').value='';msg('ctm',T.added.replace('{w}',()=>c.alias||c.id));}
  else{$('cta').value=link;msg('ctm',CARDQ.replace('{w}',()=>(c.alias?c.alias+' · ':'')+c.id).replace('{b}',()=>document.querySelector('#ctf button').textContent));}renderAll();}
const nameOf=(id,alias)=>{const c=D.contacts[id];return (c&&c.nick)||alias||(c&&c.alias)||'';};

/* ---------- enviar ---------- */
async function send(e){
  e.preventDefault();const btn=$('csend');
  const subj=$('csubj').value.trim().slice(0,200),body=$('cbody').value.replace(/\r\n?/g,'\n').slice(0,20000);
  if(!body.trim()&&!subj)return msg('cm',T.e_empty,'bad');
  btn.disabled=true;
  try{
    const to=await resolve($('cto').value,'cm');
    const exp=+$('cexp').value?now()+(+$('cexp').value):0;
    const m={v:1,k:'m',from:myCard(),to:to.id,t:new Date().toISOString(),mid:b64u(rnd(12)),re:$('cre').value||'',exp,subj,body};
    m.sig=await edSign(await mailPayload(m));
    msg('cm',T.sending);
    const tags=x=>exp?[['p',x],['expiration',String(exp)]]:[['p',x]];
    const back=()=>now()-Math.floor(Math.random()*3600);
    const evTo=await mkEvent(randSk(),KIND_WRAP,tags(to.n),await sealTo(ub64(to.x),m),back());
    const evMe=await mkEvent(randSk(),KIND_WRAP,tags(ME.n),await sealTo(ME.x,{v:1,k:'c',m,toCard:{id:to.id,ed:to.ed,x:to.x,n:to.n,alias:to.alias||''}}),back());
    seenSet.add(evMe.id);D.seen.push(evMe.id);
    const [a]=await Promise.all([publishAll(evTo),publishAll(evMe)]);
    if(!a){btn.disabled=false;return msg('cm',T.e_relays,'bad');}
    D.msgs[m.mid]=pick(m,'out',evMe.id,true);if(to.id!==ME.id)addContact(to);save();
    $('cform').reset();$('cre').value='';msg('cm',T.sent.replace('{n}',a));view='sent';cur=m.mid;renderAll();
  }catch(err){msg('cm',err.message||T.e_relays,'bad');}
  btn.disabled=false;
}

/* ---------- vista ---------- */
let view='in',cur=null;
function lists(){
  const all=Object.values(D.msgs).sort((a,b)=>a.t<b.t?1:-1);
  return {in:all.filter(m=>m.dir==='in'&&D.contacts[m.from.id]),req:all.filter(m=>m.dir==='in'&&!D.contacts[m.from.id]),sent:all.filter(m=>m.dir==='out')};
}
function schedule(){clearTimeout(schedule.t);schedule.t=setTimeout(renderAll,60);}
async function renderAll(){
  purge();const L=lists();
  const ui=L.in.filter(m=>!m.read).length,ur=L.req.filter(m=>!m.read).length;
  $('c-in').textContent=ui?String(ui):'';$('c-req').textContent=ur?String(ur):'';
  document.title=(ui+ur?'('+(ui+ur)+') ':'')+T.title;
  for(const b of document.querySelectorAll('#tabs button')){const on=b.dataset.t===view;b.setAttribute('aria-selected',on);$('t-'+b.dataset.t).hidden=!on;}
  if(view==='in'||view==='req'||view==='sent'){
    const ul=$('l-'+view),arr=L[view];
    if(!arr.length){ul.innerHTML=`<li class="empty">${esc(view==='req'?T.empty_req:view==='sent'?T.empty_sent:T.empty_in)}</li>`;}
    else{const rows=[];for(const m of arr){const who=m.dir==='out'?m.to:m.from.id;const c=m.dir==='out'?D.contacts[m.to]:null;
      const pub=m.dir==='out'?(c?ub64(c.ed):null):ub64(m.from.ed);
      rows.push(`<li><button type="button" class="mrow${m.read?'':' unread'}${cur===m.mid?' sel':''}" data-m="${esc(m.mid)}"><span class="em xs">${pub?await emblem(pub):''}</span><span class="mw"><b>${esc((m.dir==='out'?T.to_p+' ':'')+(nameOf(who,m.dir==='out'?(c&&c.alias):m.from.alias)||who))}</b><span class="ms">${esc(m.subj||T.nosubj)}</span></span><span class="md">${m.exp?'⏳ ':''}${esc(fmtDate(m.t))}</span></button></li>`);}
      ul.innerHTML=rows.join('');}
    const r=cur&&D.msgs[cur];const pane=$('p-'+view);
    if(r&&((view==='sent')===(r.dir==='out'))&&L[view].some(x=>x.mid===cur))await showMsg(r,pane);else pane.innerHTML=`<p class="note">${esc(T.pick)}</p>`;
  }
  if(view==='ct')await renderContacts();
}
async function showMsg(m,pane){
  if(!m.read){m.read=true;save();setTimeout(renderAll,0);}
  const isOut=m.dir==='out',who=isOut?D.contacts[m.to]:null,pub=isOut?(who&&ub64(who.ed)):ub64(m.from.ed);
  const name=isOut?(nameOf(m.to,who&&who.alias)||m.to):(nameOf(m.from.id,m.from.alias)||m.from.id);
  const req=!isOut&&!D.contacts[m.from.id];
  pane.innerHTML=`<article class="mread"><h3>${esc(m.subj||T.nosubj)}</h3>
  <div class="mfrom"><span class="em sm">${pub?await emblem(pub):''}</span><div><b>${esc((isOut?T.to_l:T.from_l)+': '+name)}</b><br><span class="mono note">${esc(isOut?m.to:m.from.id)}</span>
  ${isOut?'':`<br><span class="vtag">✓ ${esc(T.verified)}</span>`}<br><span class="note">${esc(fmtDate(m.t))}${m.exp?' · ⏳ '+esc(T.exp_at.replace('{d}',fmtDate(m.exp*1000))):''}</span></div></div>
  ${req?`<div class="warnb">${esc(T.req_note)}</div>`:''}
  <div class="mbody"></div>
  <div class="row">${isOut?'':`<button class="btn gold" type="button" data-a="reply">${esc(T.reply)}</button>`}
  ${req?`<button class="btn" type="button" data-a="accept">${esc(T.accept)}</button><button class="btn warn" type="button" data-a="block">${esc(T.block)}</button>`:''}
  <button class="btn" type="button" data-a="del">${esc(T.del)}</button></div></article>`;
  pane.querySelector('.mbody').textContent=m.body;
  pane.onclick=e=>{const a=e.target.closest('[data-a]');if(!a)return;act(a.dataset.a,m);};
}
function act(a,m){
  if(a==='reply'){view='new';$('cto').value=m.from.id;$('csubj').value=/^re:/i.test(m.subj)?m.subj:(T.re_p+' '+m.subj).slice(0,200);$('cre').value=m.mid;
    $('cbody').value='\n\n'+T.quote.replace('{w}',()=>nameOf(m.from.id,m.from.alias)||m.from.id).replace('{d}',fmtDate(m.t))+'\n'+m.body.split('\n').map(l=>'> '+l).join('\n');
    renderAll();$('cbody').focus();$('cbody').setSelectionRange(0,0);}
  else if(a==='accept'){addContact(m.from);view='in';renderAll();}
  else if(a==='block'){if(!confirm(T.block_q))return;D.blocked[m.from.id]=true;for(const x of Object.values(D.msgs))if(x.dir==='in'&&x.from.id===m.from.id)delete D.msgs[x.mid];cur=null;save();renderAll();}
  else if(a==='del'){if(!confirm(T.del_q))return;delete D.msgs[m.mid];cur=null;save();renderAll();}
}
function purge(){const t=now();let ch=false;for(const m of Object.values(D.msgs))if(m.exp&&m.exp<t){delete D.msgs[m.mid];ch=true;if(cur===m.mid)cur=null;}if(ch)save();}
async function renderContacts(){
  const arr=Object.values(D.contacts).sort((a,b)=>(a.nick||a.alias||a.id).localeCompare(b.nick||b.alias||b.id));
  const ul=$('l-ct');
  if(!arr.length){ul.innerHTML=`<li class="empty">${esc(T.empty_ct)}</li>`;}
  else{const rows=[];for(const c of arr)rows.push(`<li class="ct"><span class="em xs">${await emblem(ub64(c.ed))}</span><div class="ctw"><input class="fld" data-nick="${esc(c.id)}" value="${esc(c.nick||'')}" placeholder="${esc(c.alias||T.nick_ph)}" maxlength="60" aria-label="${esc(T.nick_ph)}"><span class="mono note">${esc(c.id)}</span></div><div class="row" style="margin:0"><button class="btn" type="button" data-w="${esc(c.id)}">${esc(T.write)}</button><button class="btn warn" type="button" data-d="${esc(c.id)}">${esc(T.remove)}</button></div></li>`);
    ul.innerHTML=rows.join('');}
  const dl=$('ctl');dl.innerHTML=arr.map(c=>`<option value="${esc(c.id)}">${esc(c.nick||c.alias||'')}</option>`).join('');
}
async function addFromForm(e){
  e.preventDefault();const v=$('cta').value;
  try{const c=await resolve(v,'ctm');if(c.id===ME.id)throw new Error(T.e_self);addContact(c);$('cta').value='';msg('ctm',T.added.replace('{w}',c.alias||c.id));renderAll();}
  catch(err){msg('ctm',err.message,'bad');}
}

/* ---------- identidad ---------- */
function loadRec(){try{rec=JSON.parse(localStorage.getItem(IDKEY)||'null');}catch(_){rec=null;}if(rec&&!rec.pub)rec=null;}
async function pwKey(pw,salt,it){const b=await S.importKey('raw',te.encode(pw),'PBKDF2',false,['deriveKey']);return S.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:it},b,{name:'AES-GCM',length:256},false,['decrypt']);}
function askPw(err){return new Promise(res=>{const d=$('dlg');$('pw1').value='';$('dlg-m').textContent=err||'';d.showModal();$('pw1').focus();
  $('dlg-f').onsubmit=e=>{e.preventDefault();d.close();res($('pw1').value);};$('dlg-x').onclick=()=>{d.close();res(null);};d.oncancel=()=>res(null);});}
async function getE(){
  if(!rec.locked)return ub64(rec.e);
  let err='';for(;;){const pw=await askPw(err);if(pw===null)return null;
    try{const k=await pwKey(pw,ub64(rec.salt),+rec.it||600000);return new Uint8Array(await S.decrypt({name:'AES-GCM',iv:ub64(rec.iv)},k,ub64(rec.ct)));}catch(_){err=T.pw_wrong;}}
}
async function supported(){
  if(!window.crypto||!crypto.subtle||!window.VQSchnorr||!window.WebSocket)return false;
  try{await S.generateKey({name:'Ed25519'},false,['sign']);await S.generateKey({name:'X25519'},false,['deriveBits']);return true;}catch(_){return false;}
}
async function unlock(){
  const E=await getE();if(!E){$('v-locked').hidden=false;return;}
  $('v-locked').hidden=true;ME=await deriveMe(E);E.fill(0);await loadBox();seenSet=new Set(D.seen);
  $('v-mail').hidden=false;$('myem').innerHTML=await emblem(ME.ed);$('myid').textContent=ME.id;$('myalias').textContent=rec.alias?'· '+rec.alias:'';
  $('find').checked=!!cfg.findable;$('relays').value=cfg.relays.join('\n');$('notif').hidden=!('Notification' in window);
  startRelays();subscribe();renderAll();setInterval(()=>{purge();},60000);
  setTimeout(()=>publishCard(false).catch(()=>{}),2500);
  const lk=location.href,c=await cardFromText(lk);if(c){history.replaceState(null,'',location.pathname);if(c.id!==ME.id)offerCard(c,lk);}
}
(async()=>{
  if(!await supported()){$('nosup').hidden=false;return;}
  loadRec();if(!rec){$('v-noid').hidden=false;return;}
  for(const b of document.querySelectorAll('#tabs button'))b.onclick=()=>{view=b.dataset.t;cur=null;renderAll();};
  for(const k of ['in','req','sent'])$('l-'+k).onclick=e=>{const b=e.target.closest('[data-m]');if(!b)return;cur=b.dataset.m;renderAll().then(()=>{const p=$('p-'+k);if(innerWidth<760)p.scrollIntoView({behavior:'smooth',block:'start'});});};
  $('cform').onsubmit=send;$('ctf').onsubmit=addFromForm;
  $('l-ct').onclick=e=>{const w=e.target.closest('[data-w]'),d=e.target.closest('[data-d]');
    if(w){view='new';$('cto').value=w.dataset.w;renderAll();$('csubj').focus();}
    if(d&&confirm(T.remove_q)){delete D.contacts[d.dataset.d];save();renderAll();}};
  $('l-ct').onchange=e=>{const i=e.target.closest('[data-nick]');if(!i)return;const c=D.contacts[i.dataset.nick];if(c){c.nick=i.value.trim().slice(0,60);save();}};
  const copy=async(b,txt)=>{try{await navigator.clipboard.writeText(txt);const o=b.textContent;b.textContent=T.copied;setTimeout(()=>b.textContent=o,1500);}catch(_){}};
  $('cpid').onclick=()=>copy($('cpid'),ME.id);
  $('cplink').onclick=async()=>{const l=await cardLink();$('cardw').hidden=false;$('cardl').value=l;try{$('cardqr').innerHTML=VQR.svg(VQR.encode(l,'L'),4);}catch(_){$('cardqr').innerHTML='';}copy($('cplink'),l);};
  $('find').onchange=()=>{cfg.findable=$('find').checked;saveCfg();publishCard(true).then(()=>msg('setm',T.saved));};
  $('rsave').onclick=()=>{const l=$('relays').value.split(/\s+/).map(s=>s.trim()).filter(s=>/^wss:\/\/[a-z0-9.-]+(:\d+)?(\/[^\s]*)?$/i.test(s)&&!MALO.test(s));
    cfg.relays=l.length?[...new Set(l)].slice(0,12):DEF_RELAYS.slice();saveCfg();$('relays').value=cfg.relays.join('\n');for(const r of relays.values())r.unsub('in');startRelays();subscribe();publishCard(true).catch(()=>{});msg('setm',T.saved);};
  $('rdef').onclick=()=>{$('relays').value=DEF_RELAYS.join('\n');};
  $('notif').onclick=async()=>{try{const p=await Notification.requestPermission();cfg.notif=p==='granted';saveCfg();msg('setm',cfg.notif?T.notif_on:T.notif_off,cfg.notif?'':'bad');}catch(_){}};
  $('wipe').onclick=()=>{if(!confirm(T.wipe_q))return;localStorage.removeItem(boxKey());localStorage.removeItem(boxKey()+':copia');D=blank();D.since=0;seenSet=new Set();cur=null;renderAll();msg('setm',T.wiped);};
  $('retry').onclick=()=>{$('v-locked').hidden=true;unlock();};
  addEventListener('hashchange',async()=>{if(!ME)return;const lk=location.href,c=await cardFromText(lk);if(c&&c.id!==ME.id){history.replaceState(null,'',location.pathname);offerCard(c,lk);}});
  addEventListener('pagehide',()=>{if(D)saveNow();});
  unlock();
})();
})();
