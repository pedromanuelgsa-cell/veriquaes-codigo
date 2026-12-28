/* VeriQuaes · Nube familiar: fotos y archivos sincronizados entre tus dispositivos y los de tu familia,
   cifrados de punta a punta, sin servidor de almacenamiento y sin cuota mensual.
   - Una nube = una llave de 256 bits creada en el navegador. Viaja solo en el enlace/QR de invitación (después del #).
   - Los archivos se guardan en el almacenamiento del navegador de cada dispositivo (IndexedDB).
   - Los dispositivos se encuentran por el servidor público de emparejamiento PeerJS (0.peerjs.com), que solo
     pasa mensajes cifrados con la llave de la nube, y después hablan directo por WebRTC. Cada conexión usa
     llaves nuevas (HKDF con sal aleatoria de ambos lados) y cada bloque va cifrado con AES-GCM 256.
   - Para sincronizar, dos dispositivos tienen que tener la Nube abierta al mismo tiempo. Sin bibliotecas de terceros. */
(function(){
'use strict';
const T=JSON.parse(document.getElementById('vqt').textContent);
const SIG='wss://0.peerjs.com/peerjs';
const ICE=[{urls:'stun:stun.cloudflare.com:3478'}];
const $=id=>document.getElementById(id);
const te=new TextEncoder(),td=new TextDecoder(),S=crypto.subtle;
const rnd=n=>crypto.getRandomValues(new Uint8Array(n));
const hex=u=>Array.from(u,b=>b.toString(16).padStart(2,'0')).join('');
const b64u=u=>{let s='';for(let i=0;i<u.length;i+=0x8000)s+=String.fromCharCode.apply(null,u.subarray(i,i+0x8000));return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');};
const ub64=s=>{s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';const b=atob(s),u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;};
const LANG=document.documentElement.lang||'es';
const fmt=(s,o)=>String(s).replace(/\{(\w+)\}/g,(_,k)=>o[k]!==undefined?o[k]:'');
const size=n=>{const u=T.units;let i=0;while(n>=1024&&i<u.length-1){n/=1024;i++;}return (i?n.toFixed(n<10?1:0):n)+' '+u[i];};
const clean=(s,max)=>String(s||'').replace(/[\u0000-\u001f\u007f]/g,' ').trim().slice(0,max||120);
const fname=s=>clean(s,200).replace(/[/\\]/g,'_')||'archivo';
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const PART=4<<20; // se guarda en bloques de 4 MB

/* ---------- almacenamiento local (IndexedDB) ---------- */
let db=null;
function idb(){
  if(db)return Promise.resolve(db);
  return new Promise((res,rej)=>{const r=indexedDB.open('vq-nube',1);
    r.onupgradeneeded=()=>{const d=r.result;d.createObjectStore('nubes',{keyPath:'id'});const f=d.createObjectStore('files',{keyPath:'k'});f.createIndex('nube','nube');d.createObjectStore('parts',{keyPath:['k','i']});};
    r.onsuccess=()=>{db=r.result;res(db);};r.onerror=()=>rej(r.error);});
}
function tx(stores,mode,fn){return idb().then(d=>new Promise((res,rej)=>{const t=d.transaction(stores,mode);let out;Promise.resolve(fn(t)).then(v=>out=v);t.oncomplete=()=>res(out);t.onerror=t.onabort=()=>rej(t.error);}));}
const rq=r=>new Promise((res,rej)=>{r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error);});
const getAll=(store,idx,key)=>tx([store],'readonly',t=>{const s=t.objectStore(store);return rq(idx?s.index(idx).getAll(key):s.getAll());});
const put=(store,v)=>tx([store],'readwrite',t=>{t.objectStore(store).put(v);});
const partsRange=k=>IDBKeyRange.bound([k,0],[k,Number.MAX_SAFE_INTEGER]);
/* el tipo lo elige quien manda el archivo: si fuera una página web, al abrirla correría con permisos de VeriQuaes */
async function readBlob(k,mime){const ps=await tx(['parts'],'readonly',t=>rq(t.objectStore('parts').getAll(partsRange(k))));ps.sort((a,b)=>a.i-b.i);return new Blob(ps.map(p=>p.b),{type:(/^(image\/(jpeg|png|gif|webp|avif|bmp)|video\/(mp4|webm|quicktime)|audio\/[\w.+-]+)$/.test(mime||'')?mime:'application/octet-stream')});}
const dropParts=k=>tx(['parts'],'readwrite',t=>{t.objectStore('parts').delete(partsRange(k));});

/* ---------- estado ---------- */
let nube=null;          // {id,name,key,created}
let K=null;             // {secret,hub,sig}
let files=new Map();    // fid -> meta {k,nube,f,n,s,m,t,by,d,have}
let dev=localStorage.getItem('vq-nube-dev')||'';
let ws=null,hb=null,amHub=false,active=false,retryT=null,guestTry=null;
const peers=new Map();  // src -> conexión
const pending=new Map();// fid -> conexión que lo está mandando
let filter='all';const thumbs=new Map(); // fid -> URL de miniatura (se libera al borrar)

/* ---------- llaves ---------- */
async function nubeKeys(secret){
  const base=await S.importKey('raw',secret,'HKDF',false,['deriveKey','deriveBits']);
  const bits=async info=>new Uint8Array(await S.deriveBits({name:'HKDF',hash:'SHA-256',salt:te.encode('veriquaes-nube-v1'),info:te.encode(info)},base,256));
  const sig=await S.deriveKey({name:'HKDF',hash:'SHA-256',salt:te.encode('veriquaes-nube-v1'),info:te.encode('sig')},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  return {secret,base,sig,hub:'vqn'+hex((await bits('hub')).subarray(0,12)),id:hex((await bits('id')).subarray(0,8))};
}
async function connKeys(c,salt){
  const d=info=>S.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:te.encode(info)},K.base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  const [a,b]=await Promise.all([d('hub>guest'),d('guest>hub')]);
  c.kTx=c.hub?b:a;c.kRx=c.hub?a:b;c.txN=0;c.rxN=0; // c.hub = el otro es el centro
}
const ivN=n=>{const iv=new Uint8Array(12),v=new DataView(iv.buffer);v.setUint32(4,Math.floor(n/4294967296));v.setUint32(8,n>>>0);return iv;};
async function sealSig(type,obj){const iv=rnd(12);const ct=new Uint8Array(await S.encrypt({name:'AES-GCM',iv,additionalData:te.encode(type)},K.sig,te.encode(JSON.stringify(obj))));const o=new Uint8Array(12+ct.length);o.set(iv);o.set(ct,12);return b64u(o);}
async function openSig(type,c){const u=ub64(String(c||''));return JSON.parse(td.decode(await S.decrypt({name:'AES-GCM',iv:u.subarray(0,12),additionalData:te.encode(type)},K.sig,u.subarray(12))));}

/* ---------- emparejamiento (PeerJS) ---------- */
function openWS(id){
  return new Promise((res,rej)=>{
    let ok=false,w;
    try{w=new WebSocket(SIG+'?key=peerjs&id='+id+'&token='+hex(rnd(8))+'&version=1.5.5');}catch(e){return rej(e);}
    const to=setTimeout(()=>{if(!ok){rej(new Error('timeout'));try{w.close();}catch(_){}}},15000);
    w.onmessage=ev=>{let m;try{m=JSON.parse(ev.data);}catch(_){return;}
      if(m.type==='OPEN'){ok=true;clearTimeout(to);ws=w;hb=setInterval(()=>{if(w.readyState===1)w.send('{"type":"HEARTBEAT"}');},5000);res();}
      else if(m.type==='ID-TAKEN'){clearTimeout(to);try{w.close();}catch(_){}rej(new Error('taken'));}
      else if(m.type==='ERROR'){clearTimeout(to);if(!ok){try{w.close();}catch(_){}rej(new Error('error'));}}
      else onSig(m);};
    w.onerror=()=>{if(!ok){clearTimeout(to);rej(new Error('ws'));}};
    w.onclose=()=>{if(!ok){clearTimeout(to);rej(new Error('closed'));return;}if(ws===w){clearInterval(hb);hb=null;ws=null;if(amHub){amHub=false;schedule(1500);}}};
  });
}
function closeWS(){clearInterval(hb);hb=null;if(ws){const w=ws;ws=null;w.onclose=null;try{w.close();}catch(_){}}}
async function sendSig(type,dst,obj){if(ws&&ws.readyState===1)ws.send(JSON.stringify({type,dst,payload:{c:await sealSig(type,obj)}}));}
function gathered(pc){return new Promise(r=>{if(pc.iceGatheringState==='complete')return r();const t=setTimeout(r,4000);pc.addEventListener('icegatheringstatechange',()=>{if(pc.iceGatheringState==='complete'){clearTimeout(t);r();}});});}

function schedule(ms){clearTimeout(retryT);if(active)retryT=setTimeout(findPeers,ms);}
async function findPeers(){
  clearTimeout(retryT);if(!active||ws||guestTry)return;
  if(!navigator.onLine){setStatus();return schedule(10000);}
  setStatus('search');
  try{await openWS(K.hub);amHub=true;setStatus();return;}            // nadie más está: este dispositivo queda como punto de encuentro
  catch(e){if(e.message!=='taken'){setStatus();return schedule(12000+Math.random()*6000);}}
  if(!active)return;
  guestTry=true;let c=null;                                          // ya hay otro dispositivo: conectarse a él
  try{
    await openWS('vq'+hex(rnd(12)));
    c=newConn(K.hub,true);c.salt=rnd(16);
    c.pc.ondatachannel=null;setupDC(c,c.pc.createDataChannel('vq',{ordered:true}));
    await c.pc.setLocalDescription(await c.pc.createOffer());
    await gathered(c.pc);
    await sendSig('OFFER',K.hub,{sdp:c.pc.localDescription.sdp,s:b64u(c.salt),dev});
    const ok=await new Promise(r=>{c.done=r;setTimeout(()=>r(false),25000);});
    if(!ok)throw new Error('no');
  }catch(_){if(c&&!c.open)dropConn(c);}
  guestTry=null;
  if(!ws||!amHub)closeWS();
  setStatus();
  if(!peers.size)schedule(c&&c.expired?800:9000+Math.random()*6000);
}
function newConn(src,hub){
  const pc=new RTCPeerConnection({iceServers:ICE});
  const c={src,hub,pc,dc:null,open:false,txq:Promise.resolve(),rxq:Promise.resolve(),rx:null,busy:false,want:[],name:''};
  peers.set(src,c);
  pc.onconnectionstatechange=()=>{const s=pc.connectionState;if(s==='failed'||s==='closed'||(s==='disconnected'&&c.open))dropConn(c);};
  return c;
}
async function onSig(m){
  try{
    if(m.type==='OFFER'&&amHub){
      const o=await openSig('OFFER',m.payload&&m.payload.c); // sin la llave de la nube falla y se ignora
      const old=peers.get(m.src);if(old)dropConn(old);
      const c=newConn(m.src,false);c.name=clean(o.dev,40);
      c.pc.ondatachannel=e=>setupDC(c,e.channel);
      const mine=rnd(16),salt=new Uint8Array(32);salt.set(ub64(String(o.s)).subarray(0,16));salt.set(mine,16);
      await connKeys(c,salt);
      await c.pc.setRemoteDescription({type:'offer',sdp:String(o.sdp)});
      await c.pc.setLocalDescription(await c.pc.createAnswer());
      await gathered(c.pc);
      await sendSig('ANSWER',m.src,{sdp:c.pc.localDescription.sdp,s:b64u(mine),dev});
      setTimeout(()=>{if(!c.open)dropConn(c);},30000);
    }else if(m.type==='ANSWER'&&m.src===K.hub){
      const c=peers.get(K.hub);if(!c||c.pc.remoteDescription)return;
      const o=await openSig('ANSWER',m.payload&&m.payload.c);c.name=clean(o.dev,40);
      const salt=new Uint8Array(32);salt.set(c.salt);salt.set(ub64(String(o.s)).subarray(0,16),16);
      await connKeys(c,salt);
      await c.pc.setRemoteDescription({type:'answer',sdp:String(o.sdp)});
    }else if((m.type==='EXPIRE'||m.type==='LEAVE')&&m.src===K.hub){
      const c=peers.get(K.hub);if(c&&!c.open){c.expired=true;c.done&&c.done(false);}
    }
  }catch(_){/* mensaje ajeno o alterado: se ignora */}
}

/* ---------- canal de datos ---------- */
function setupDC(c,ch){
  c.dc=ch;ch.binaryType='arraybuffer';ch.bufferedAmountLowThreshold=1<<20;
  ch.onopen=()=>{
    c.open=true;const mm=c.pc.sctp&&c.pc.sctp.maxMessageSize;c.CH=Math.max(16384,Math.min(65536,(mm||65536)-64));
    if(c.hub){closeWS();c.done&&c.done(true);}
    ctl(c,0,{t:'hi',dev,man:manifest()});setStatus();
  };
  ch.onmessage=e=>{const d=e.data;c.rxq=c.rxq.then(()=>onFrame(c,d)).catch(()=>dropConn(c));};
  ch.onclose=()=>dropConn(c);
}
function room(c){return new Promise(r=>{const dc=c.dc;if(!dc||dc.readyState!=='open'||dc.bufferedAmount<(8<<20))return r();dc.onbufferedamountlow=()=>{dc.onbufferedamountlow=null;r();};});}
function send(c,kind,id,body){
  return c.txq=c.txq.then(async()=>{
    if(!c.dc||c.dc.readyState!=='open')throw new Error('closed');
    const pt=new Uint8Array(5+body.length);pt[0]=kind;new DataView(pt.buffer).setUint32(1,id);pt.set(body,5);
    const ct=await S.encrypt({name:'AES-GCM',iv:ivN(c.txN++)},c.kTx,pt);
    await room(c);c.dc.send(ct);
  });
}
const ctl=(c,id,o)=>send(c,1,id,te.encode(JSON.stringify(o))).catch(()=>{});
function dropConn(c){
  if(c.gone)return;c.gone=true;
  if(peers.get(c.src)===c)peers.delete(c.src);
  try{c.dc&&c.dc.close();}catch(_){}try{c.pc.close();}catch(_){}
  if(c.rx){dropParts(c.rx.k).catch(()=>{});c.rx=null;}
  for(const [f,p] of pending)if(p===c)pending.delete(f);
  c.done&&c.done(false);
  setStatus();render();pull(); /* lo que quedó a medias se le pide a otro dispositivo */
  if(active&&c.hub&&c.open)schedule(800+Math.random()*2500);  // se fue el centro: otro toma su lugar
}

/* ---------- sincronización ---------- */
const pub=m=>{const o={f:m.f,n:m.n,s:m.s,m:m.m,t:m.t,by:m.by};if(m.d)o.d=m.d;return o;};
const manifest=()=>[...files.values()].filter(m=>m.have||m.d).map(pub);
function broadcast(list,except){if(!list.length)return;for(const c of peers.values())if(c.open&&c!==except)ctl(c,0,{t:'man',man:list});}
async function merge(c,list){
  if(!Array.isArray(list))return;let changed=false;const removed=[];
  for(const e of list.slice(0,50000)){
    if(!e||typeof e.f!=='string'||!/^[A-Za-z0-9_-]{8,32}$/.test(e.f))continue;
    const L=files.get(e.f);
    if(!L){
      const m={k:nube.id+'|'+e.f,nube:nube.id,f:e.f,n:fname(e.n),s:Math.max(0,+e.s||0),m:/^[\w.+-]+\/[\w.+-]+$/.test(e.m||'')?e.m:'application/octet-stream',t:+e.t||Date.now(),by:clean(e.by,40),have:false};
      if(e.d)m.d=+e.d||Date.now();
      files.set(m.f,m);await put('files',m);changed=true;
    }else if(e.d&&!L.d){L.d=+e.d||Date.now();L.have=false;await put('files',L);await dropParts(L.k);removed.push(pub(L));changed=true;}
  }
  if(removed.length)broadcast(removed,c);
  if(changed)render();
  pull();
}
let noSpace=false; /* sin lugar: no se vuelve a pedir hasta que se borre algo o se reabra la nube */
function pull(){
  if(noSpace||!active)return;
  for(const m of files.values()){
    if(m.have||m.d||pending.has(m.f))continue;
    const c=[...peers.values()].find(p=>p.open&&!p.busy&&p.has&&p.has.has(m.f));
    if(!c)continue;
    c.busy=true;pending.set(m.f,c);ctl(c,0,{t:'get',f:m.f});
  }
}
async function onFrame(c,data){
  const pt=new Uint8Array(await S.decrypt({name:'AES-GCM',iv:ivN(c.rxN++)},c.kRx,data));
  const body=pt.subarray(5);
  if(pt[0]===2){const r=c.rx;if(!r)return;r.buf.push(body.slice());r.bl+=body.length;r.got+=body.length;
    if(r.bl>=PART&&!r.bad)await flush(r);if(!r.bad)prog(r);return;}
  const m=JSON.parse(td.decode(body));
  if(m.t==='hi'||m.t==='man'){
    if(m.t==='hi')c.name=clean(m.dev,40)||c.name;
    c.has=c.has||new Set();for(const e of (m.man||[]))if(e&&e.f&&!e.d)c.has.add(e.f);
    await merge(c,m.man);setStatus();
  }else if(m.t==='get'){serve(c,String(m.f));}
  else if(m.t==='f'){
    const L=files.get(String(m.f));if(!L||L.have||L.d){c.rx=null;return;}
    c.rx={k:L.k,f:L.f,size:L.s,got:0,bl:0,buf:[],i:0};await dropParts(L.k);prog(c.rx);
  }else if(m.t==='e'){
    const r=c.rx;c.rx=null;c.busy=false;pending.delete(m.f);if(!r){pull();return;}
    if(!r.bad)await flush(r);const L=files.get(r.f);
    if(r.bad){await dropParts(r.k);render();return;}
    if(L&&!L.d&&r.got===L.s){L.have=true;await put('files',L);broadcast([pub(L)],c);}else await dropParts(r.k);
    render();pull();
  }else if(m.t==='no'){c.busy=false;pending.delete(String(m.f));if(c.has)c.has.delete(String(m.f));pull();}
  else if(m.t==='bye'){dropConn(c);}
}
async function flush(r){if(!r.bl)return;const b=new Blob(r.buf);r.buf=[];r.bl=0;
  try{await put('parts',{k:r.k,i:r.i++,b});}catch(_){r.bad=true;noSpace=true;msg(T.full,true);}}
async function serve(c,f){
  const L=files.get(f);
  if(!L||!L.have||L.d)return ctl(c,0,{t:'no',f});
  try{
    const blob=await readBlob(L.k,L.m);if(blob.size!==L.s)return ctl(c,0,{t:'no',f});
    await ctl(c,0,{t:'f',f});
    for(let o=0;o<blob.size&&c.open;){const b=new Uint8Array(await blob.slice(o,o+c.CH).arrayBuffer());await send(c,2,0,b);o+=b.length;}
    await ctl(c,0,{t:'e',f});
  }catch(_){dropConn(c);}
}

/* ---------- acciones ---------- */
async function addFiles(list){
  if(!nube)return;const added=[];
  for(const file of list){
    const f=b64u(rnd(12)),m={k:nube.id+'|'+f,nube:nube.id,f,n:fname(file.name),s:file.size,m:file.type||'application/octet-stream',t:file.lastModified||Date.now(),by:dev,have:true};
    try{await tx(['files','parts'],'readwrite',t=>{t.objectStore('parts').put({k:m.k,i:0,b:file});t.objectStore('files').put(m);});}
    catch(_){msg(T.full,true);break;}
    files.set(f,m);added.push(pub(m));
  }
  if(added.length){broadcast(added);msg(fmt(peers.size?T.added_sync:T.added_wait,{n:added.length}));}
  render();quota();
}
async function del(m){
  if(!confirm(fmt(T.del_q,{n:m.n})))return;
  m.d=Date.now();m.have=false;await put('files',m);await dropParts(m.k);broadcast([pub(m)]);render();quota();noSpace=false;pull();
}
async function load(id){
  const all=await getAll('files','nube',id);files=new Map(all.map(m=>[m.f,m]));
}
async function openNube(n){
  stopSync();nube=n;K=await nubeKeys(ub64(n.key));localStorage.setItem('vq-nube-ultima',n.id);
  await load(n.id);view('nube');render();quota();active=true;noSpace=false;findPeers();
  try{navigator.storage&&navigator.storage.persist&&navigator.storage.persist();}catch(_){}
}
function stopSync(){
  active=false;clearTimeout(retryT);
  for(const c of [...peers.values()]){if(c.open)ctl(c,0,{t:'bye'});dropConn(c);}
  closeWS();amHub=false;pending.clear();
}
async function create(){
  const name=clean($('nnom').value,60)||T.def_name;if(!devName())return;
  const secret=rnd(32),k=await nubeKeys(secret);
  const n={id:k.id,name,key:b64u(secret),created:Date.now()};await put('nubes',n);
  await openNube(n);showInvite(true);
}
function devName(){
  const v=clean(($('ndev')&&$('ndev').value)||dev,40);
  if(!v){$('ndev').focus();msg(T.need_dev,true);return false;}
  dev=v;localStorage.setItem('vq-nube-dev',v);return true;
}
function parseLink(s){
  const m=/n=([A-Za-z0-9_-]{43})(?:~([^\s#&]*))?/.exec(String(s||''));if(!m)return null;
  let name='';try{name=clean(decodeURIComponent(m[2]||''),60);}catch(_){}
  return {key:m[1],name};
}
async function join(l){
  if(!devName())return;
  const secret=ub64(l.key),k=await nubeKeys(secret);
  let n=(await getAll('nubes')).find(x=>x.id===k.id);
  if(!n){n={id:k.id,name:l.name||T.def_name,key:l.key,created:Date.now()};await put('nubes',n);}
  $('jbox').hidden=true;await openNube(n);
}
async function leave(){
  if(!nube||!confirm(fmt(T.leave_q,{n:nube.name})))return;
  const id=nube.id;stopSync();
  for(const m of files.values())await dropParts(m.k);
  await tx(['files','nubes'],'readwrite',t=>{const s=t.objectStore('files');for(const m of files.values())s.delete(m.k);t.objectStore('nubes').delete(id);});
  files=new Map();nube=null;localStorage.removeItem('vq-nube-ultima');await start();
}
function inviteLink(){return location.origin+location.pathname+'#n='+nube.key+'~'+encodeURIComponent(nube.name);}
function showInvite(open){
  const link=inviteLink();$('ilnk').textContent=link;
  try{$('iqr').innerHTML=VQR.svg(VQR.encode(link,'M'),4);}catch(_){$('iqr').textContent='';}
  $('inv').hidden=!open;if(open)$('inv').scrollIntoView({behavior:'smooth',block:'nearest'});
}

/* ---------- interfaz ---------- */
function msg(t,bad){const e=$('nmsg');e.textContent=t||'';e.classList.toggle('bad',!!bad);}
function view(v){$('v-start').hidden=v!=='start';$('v-nube').hidden=v!=='nube';}
function setStatus(kind){
  const e=$('nest');if(!e||!nube)return;
  const n=[...peers.values()].filter(c=>c.open);
  let t,cls='';
  if(!navigator.onLine){t=T.st_off;cls='bad';}
  else if(n.length){t=fmt(n.length===1?T.st_one:T.st_many,{n:n.length,who:n.map(c=>c.name||T.anon).join(', ')});cls='ok';}
  else if(kind==='search'||guestTry){t=T.st_search;}
  else if(amHub){t=T.st_alone;}
  else t=T.st_retry;
  e.textContent=t;e.className='est'+(cls?' '+cls:'');
  const busy=[...peers.values()].some(c=>c.rx);$('nsync').hidden=!busy;
}
function prog(r){const L=files.get(r.f);const el=document.querySelector(`[data-f="${CSS.escape(r.f)}"] .pp`);if(el&&L)el.textContent=fmt(T.receiving,{p:Math.floor(L.s?r.got/L.s*100:100)});setStatus();}
const kind=m=>/^image\//.test(m.m)?'img':/^video\//.test(m.m)?'vid':'doc';
async function render(){
  if(!nube)return;
  $('nname').textContent=nube.name;$('ndevn').textContent=dev;
  for(const [f,u] of thumbs)if(!files.has(f)||files.get(f).d){URL.revokeObjectURL(u);thumbs.delete(f);}
  const list=[...files.values()].filter(m=>!m.d&&(filter==='all'||(filter==='media'?kind(m)!=='doc':kind(m)==='doc'))).sort((a,b)=>b.t-a.t);
  const g=$('ngrid');g.innerHTML='';
  $('nempty').hidden=list.length>0;
  const total=[...files.values()].filter(m=>!m.d),have=total.filter(m=>m.have);
  $('ncount').textContent=fmt(T.count,{n:total.length,h:have.length,sz:size(have.reduce((a,m)=>a+m.s,0))});
  for(const m of list.slice(0,600)){
    const li=document.createElement('li');li.className='nf'+(m.have?'':' wait');li.dataset.f=m.f;
    const k=kind(m);
    const th=document.createElement('div');th.className='th';th.textContent=k==='vid'?'▶':k==='img'?'🖼':'📄';
    li.append(th);
    const b=document.createElement('div');b.className='nb';
    const nm=document.createElement('b');nm.textContent=m.n;
    const meta=document.createElement('span');meta.className='meta';meta.textContent=size(m.s)+(m.by?' · '+m.by:'')+' · '+new Date(m.t).toLocaleDateString(LANG);
    const pp=document.createElement('span');pp.className='pp';pp.textContent=m.have?'':T.waiting;
    b.append(nm,meta,pp);li.append(b);
    const a=document.createElement('div');a.className='na';
    if(m.have){
      const o=document.createElement('button');o.type='button';o.className='btn';o.textContent=T.open;o.onclick=()=>openFile(m);a.append(o);
      if(k==='img'&&m.s<25e6){const show=u=>{const im=document.createElement('img');im.src=u;im.alt='';im.loading='lazy';th.textContent='';th.append(im);th.onclick=()=>openFile(m);};
        if(thumbs.has(m.f))show(thumbs.get(m.f));else readBlob(m.k,m.m).then(bl=>{const u=URL.createObjectURL(bl);thumbs.set(m.f,u);show(u);}).catch(()=>{});}
    }
    const x=document.createElement('button');x.type='button';x.className='btn';x.textContent=T.rm;x.title=T.del_t;x.onclick=()=>del(m);a.append(x);
    li.append(a);g.append(li);
  }
  setStatus();
}
async function openFile(m){
  const bl=await readBlob(m.k,m.m);const u=URL.createObjectURL(bl);
  const k=kind(m),box=$('nview'),body=$('nvbody');body.innerHTML='';
  if(k==='img'){const im=document.createElement('img');im.src=u;im.alt=m.n;body.append(im);}
  else if(k==='vid'){const v=document.createElement('video');v.src=u;v.controls=true;v.playsInline=true;body.append(v);}
  else{const p=document.createElement('p');p.className='note';p.textContent=m.n+' · '+size(m.s);body.append(p);}
  const a=$('nvdl');a.href=u;a.download=m.n;$('nvname').textContent=m.n;
  box.onclose=()=>{body.innerHTML='';setTimeout(()=>URL.revokeObjectURL(u),1000);};
  box.showModal();
}
async function quota(){
  const e=$('nquota');if(!e)return;
  try{const q=await navigator.storage.estimate();e.textContent=fmt(T.quota,{u:size(q.usage||0),q:size(q.quota||0)});}catch(_){e.textContent='';}
}
async function wake(on){
  try{if(on){window.__wl=await navigator.wakeLock.request('screen');window.__wl.addEventListener('release',()=>{$('nwake').checked=false;});}else if(window.__wl){await window.__wl.release();window.__wl=null;}}
  catch(_){$('nwake').checked=false;msg(T.no_wake,true);}
}
async function start(){
  const all=(await getAll('nubes')).sort((a,b)=>a.created-b.created);
  const sel=$('nsel');sel.innerHTML='';
  for(const n of all){const o=document.createElement('option');o.value=n.id;o.textContent=n.name;sel.append(o);}
  $('nswitch').hidden=all.length<2;
  $('ndev').value=dev;
  const h=parseLink(location.hash);
  if(h){history.replaceState(null,'',location.pathname+location.search); // la llave no queda en la barra ni en el historial
    $('jname').textContent=h.name||T.def_name;$('jbox').hidden=false;$('jgo').onclick=()=>join(h);view('start');$('ndev').focus();return;}
  const last=all.find(n=>n.id===localStorage.getItem('vq-nube-ultima'))||all[0];
  if(last){sel.value=last.id;return openNube(last);}
  view('start');
}

/* ---------- eventos ---------- */
function support(){return window.RTCPeerConnection&&window.indexedDB&&window.crypto&&crypto.subtle&&window.WebSocket;}
if(!support()){$('nnosup').hidden=false;return;}
$('ncreate').onclick=create;
$('njoin').onsubmit=ev=>{ev.preventDefault();const l=parseLink($('npaste').value);if(!l)return msg(T.bad_link,true);$('npaste').value='';join(l);};
$('ninv').onclick=()=>showInvite($('inv').hidden);
$('icopy').onclick=async()=>{try{await navigator.clipboard.writeText(inviteLink());$('icopy').textContent=T.copied;setTimeout(()=>$('icopy').textContent=T.copy,1600);}catch(_){}};
if(navigator.share){$('ishare').hidden=false;$('ishare').onclick=()=>navigator.share({title:'VeriQuaes',url:inviteLink()}).catch(()=>{});}
$('npick').onchange=e=>{addFiles(Array.from(e.target.files));e.target.value='';};
const dz=$('nzona');
dz.addEventListener('dragover',e=>{e.preventDefault();dz.classList.add('over');});
dz.addEventListener('dragleave',()=>dz.classList.remove('over'));
dz.addEventListener('drop',e=>{e.preventDefault();dz.classList.remove('over');if(e.dataTransfer&&e.dataTransfer.files)addFiles(Array.from(e.dataTransfer.files));});
for(const b of document.querySelectorAll('#nfil button'))b.onclick=()=>{filter=b.dataset.v;for(const x of document.querySelectorAll('#nfil button'))x.setAttribute('aria-selected',x===b);render();};
$('nleave').onclick=leave;
$('nnew').onclick=()=>{stopSync();nube=null;view('start');$('jbox').hidden=true;};
$('nsel').onchange=async e=>{const n=(await getAll('nubes')).find(x=>x.id===e.target.value);if(n)openNube(n);};
$('nrename').onclick=()=>{const v=clean(prompt(T.dev_q,dev),40);if(v){dev=v;localStorage.setItem('vq-nube-dev',v);render();}};
$('nwake').onchange=e=>wake(e.target.checked);
if(!('wakeLock' in navigator))$('nwakeb').hidden=true;
$('nvclose').onclick=()=>$('nview').close();
addEventListener('online',()=>{setStatus();schedule(500);});
addEventListener('offline',()=>setStatus());
document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='visible'){if(active&&!peers.size)schedule(300);if($('nwake').checked&&!window.__wl)wake(true);}});
addEventListener('pagehide',()=>{for(const c of peers.values())if(c.open)try{ctl(c,0,{t:'bye'});}catch(_){}});
addEventListener('hashchange',()=>{if(parseLink(location.hash)){stopSync();nube=null;start();}});
start().catch(()=>{$('nnosup').hidden=false;});
})();
