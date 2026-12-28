/* VeriQuaes Identidad: una identidad sin cuenta, sin email y sin contraseña de servidor.
   - La llave nace en este dispositivo: 256 bits al azar (crypto.getRandomValues).
   - De esa llave se deriva (HKDF-SHA256) una llave de firma Ed25519. Su parte pública es tu identidad (VQ-XXXX-XXXX-XXXX-XXXX).
   - Respaldo: 24 palabras (estándar BIP-39) o un archivo cifrado con contraseña (PBKDF2-SHA256 600.000 + AES-GCM).
   - Pasar a otro equipo: QR/enlace con una llave de un solo uso; el servidor público de emparejamiento (PeerJS)
     solo ve mensajes cifrados, y el equipo de origen tiene que confirmar un código antes de enviar nada.
   Nada de esto se envía a VeriQuaes. Pensada como base de la futura billetera y de la herencia digital. */
(function(){
'use strict';
const T=JSON.parse(document.getElementById('vqt').textContent);
const WL=window.VQ_BIP39||[];
const SIG='wss://0.peerjs.com/peerjs';
const KEY='vq-id-v1',IT=600000;
const $=id=>document.getElementById(id);
const te=new TextEncoder(),td=new TextDecoder(),S=crypto.subtle;
const rnd=n=>crypto.getRandomValues(new Uint8Array(n));
const hex=u=>Array.from(u,b=>b.toString(16).padStart(2,'0')).join('');
const unhex=s=>new Uint8Array((s.match(/../g)||[]).map(x=>parseInt(x,16)));
const b64u=u=>{let s='';for(let i=0;i<u.length;i+=0x8000)s+=String.fromCharCode.apply(null,u.subarray(i,i+0x8000));return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');};
const ub64=s=>{s=String(s||'').replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';const b=atob(s),u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;};
const cat=(...a)=>{let n=0;for(const x of a)n+=x.length;const o=new Uint8Array(n);let i=0;for(const x of a){o.set(x,i);i+=x.length;}return o;};
const sha=async u=>new Uint8Array(await S.digest('SHA-256',u));
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const B32='ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function b32(u,n){let v=0,bits=0,o='';for(const b of u){v=((v<<8)|b)>>>0;bits+=8;while(bits>=5&&o.length<n){o+=B32[(v>>>(bits-5))&31];bits-=5;}v&=(1<<bits)-1;if(o.length>=n)break;}return o;}
async function idOf(pub){const h=await sha(cat(te.encode('vq-id'),pub));return 'VQ-'+b32(h,16).match(/..../g).join('-');}
const fmtDate=s=>{try{return new Date(s).toLocaleString(document.documentElement.lang,{dateStyle:'long',timeStyle:'short'});}catch(_){return s;}};
function msg(el,t,cls){const e=$(el);e.textContent=t||'';e.className='ok'+(cls?' '+cls:'');}

/* ---------- emblema: un sello visual único para cada identidad ---------- */
async function emblem(pub){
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
  return `<svg viewBox="0 0 100 100" role="img" aria-label="${esc(T.emblem)}">${P.join('')}</svg>`;
}

/* ---------- llaves ---------- */
const PK8=unhex('302e020100300506032b657004220420');
async function keysFrom(E){
  const base=await S.importKey('raw',E,'HKDF',false,['deriveBits']);
  const seed=new Uint8Array(await S.deriveBits({name:'HKDF',hash:'SHA-256',salt:te.encode('veriquaes-id-v1'),info:te.encode('ed25519-sign')},base,256));
  const priv=await S.importKey('pkcs8',cat(PK8,seed),{name:'Ed25519'},true,['sign']);
  const jwk=await S.exportKey('jwk',priv);seed.fill(0);
  return {priv,pub:ub64(jwk.x)};
}
async function pwKey(pw,salt,it){const b=await S.importKey('raw',te.encode(pw),'PBKDF2',false,['deriveKey']);return S.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:it},b,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);}
async function seal(E,pw){const salt=rnd(16),iv=rnd(12);const k=await pwKey(pw,salt,IT);return {kdf:'PBKDF2-SHA256',it:IT,salt:b64u(salt),iv:b64u(iv),ct:b64u(new Uint8Array(await S.encrypt({name:'AES-GCM',iv},k,E)))};}
async function unseal(o,pw){const k=await pwKey(pw,ub64(o.salt),+o.it||IT);return new Uint8Array(await S.decrypt({name:'AES-GCM',iv:ub64(o.iv)},k,ub64(o.ct)));}

/* ---------- 24 palabras (BIP-39) ---------- */
async function toWords(E){const cs=(await sha(E))[0];const b=cat(E,[cs]);const out=[];let v=0,bits=0;for(const x of b){v=(v<<8)|x;bits+=8;while(bits>=11){out.push(WL[(v>>(bits-11))&2047]);bits-=11;}v&=(1<<bits)-1;}return out;}
function findWord(w){w=w.toLowerCase();let i=WL.indexOf(w);if(i>=0)return i;if(w.length>=4){const c=WL.filter(x=>x.startsWith(w.slice(0,4)));if(c.length===1)return WL.indexOf(c[0]);}return -1;}
async function fromWords(str){
  const ws=String(str).toLowerCase().normalize('NFKD').replace(/[^a-z\s]/g,' ').trim().split(/\s+/).filter(Boolean);
  if(ws.length!==24)throw new Error(T.w_count.replace('{n}',ws.length));
  const idx=ws.map(findWord);const bad=idx.findIndex(i=>i<0);if(bad>=0)throw new Error(T.w_unknown.replace('{w}',ws[bad]));
  const out=new Uint8Array(33);let v=0,bits=0,j=0;for(const i of idx){v=(v<<11)|i;bits+=11;while(bits>=8){out[j++]=(v>>(bits-8))&255;bits-=8;}v&=(1<<bits)-1;}
  const E=out.slice(0,32);if((await sha(E))[0]!==out[32])throw new Error(T.w_check);return E;
}

/* ---------- almacenamiento local ---------- */
let rec=null,E=null,K=null;
function load(){try{rec=JSON.parse(localStorage.getItem(KEY)||'null');}catch(_){rec=null;}if(rec&&!rec.pub)rec=null;}
/* Antes de guardar se mira lo que hay: si otra pestaña puso contraseña o cambió la identidad, no se pisa con una copia vieja. */
function fresh(){const c=JSON.stringify(rec&&[rec.pub,!!rec.locked,rec.ct||rec.e]);load();if(JSON.stringify(rec&&[rec.pub,!!rec.locked,rec.ct||rec.e])===c)return true;forget();location.reload();return false;}
function save(){if(rec)localStorage.setItem(KEY,JSON.stringify(rec));else localStorage.removeItem(KEY);}
async function getE(){
  if(E)return E;if(!rec)throw new Error('no');
  if(!rec.locked){E=ub64(rec.e);return E;}
  for(;;){const pw=await askPw(T.unlock_t,false);if(pw===null)throw new Error('cancel');
    try{E=await unseal(rec,pw);return E;}catch(_){alertPw(T.pw_wrong);}}
}
async function getK(){if(K)return K;K=await keysFrom(await getE());return K;}
async function install(E2,alias,created,backed){
  const k=await keysFrom(E2),pub=b64u(k.pub);
  if(rec&&rec.pub!==pub&&!confirm(T.replace_q))return false;
  rec={v:1,alias:String(alias||'').slice(0,60),created:created||new Date().toISOString(),pub,e:b64u(E2),locked:false,backed:!!backed};
  E=E2;K=k;save();await render();return true;
}

/* ---------- diálogo de contraseña ---------- */
let pwMsg=null;function alertPw(t){pwMsg=t;}
function askPw(title,twice){return new Promise(res=>{
  const d=$('dlg');$('dlg-t').textContent=title;$('pw2w').hidden=!twice;$('pw1').value='';$('pw2').value='';$('dlg-m').textContent=pwMsg||'';pwMsg=null;
  d.showModal();$('pw1').focus();
  $('dlg-f').onsubmit=e=>{e.preventDefault();const a=$('pw1').value,b=$('pw2').value;
    if(twice&&(a.length<10||/^[\d\s.\/-]+$/.test(a)||new Set(a).size<5)){$('dlg-m').textContent=T.pw_short;return;}
    if(twice&&a!==b){$('dlg-m').textContent=T.pw_diff;return;}
    d.close();res(a);};
  $('dlg-x').onclick=()=>{d.close();res(null);};d.oncancel=()=>res(null);
});}

/* ---------- vista ---------- */
async function render(){
  $('v-new').hidden=!!rec;$('v-have').hidden=!rec;
  if(!rec)return;
  const pub=ub64(rec.pub);
  $('em').innerHTML=await emblem(pub);
  $('alias').value=rec.alias||'';
  $('vqid').textContent=await idOf(pub);
  $('created').textContent=fmtDate(rec.created);
  $('pubk').textContent=rec.pub;
  $('nobk').hidden=!!rec.backed;
  $('lockst').textContent=rec.locked?T.locked_yes:T.locked_no;
  $('lockb').textContent=rec.locked?T.unlock_b:T.lock_b;
}
function tab(name){for(const b of document.querySelectorAll('#tabs button')){const on=b.dataset.t===name;b.setAttribute('aria-selected',on);$('t-'+b.dataset.t).hidden=!on;}}

/* ---------- crear / recuperar ---------- */
async function create(){
  const E2=rnd(32);await install(E2,$('nalias').value.trim(),null,false);
  tab('bk');await showWords();$('t-bk').scrollIntoView({behavior:'smooth',block:'start'});
}
async function showWords(){
  let ws;try{ws=await toWords(await getE());}catch(_){return;}
  $('words').innerHTML=ws.map((w,i)=>`<li><span>${i+1}</span>${w}</li>`).join('');$('words').hidden=false;$('wshow').hidden=true;$('quiz').hidden=false;
  const a=1+Math.floor(Math.random()*12),b=13+Math.floor(Math.random()*12);$('qa').dataset.n=a;$('qb').dataset.n=b;
  $('qal').textContent=T.word_n.replace('{n}',a);$('qbl').textContent=T.word_n.replace('{n}',b);$('qa').value='';$('qb').value='';msg('qm','');
}
async function quiz(){
  const ws=await toWords(await getE());
  const ok=findWord($('qa').value.trim())===WL.indexOf(ws[$('qa').dataset.n-1])&&findWord($('qb').value.trim())===WL.indexOf(ws[$('qb').dataset.n-1]);
  if(!ok)return msg('qm',T.quiz_bad,'bad');
  if(!fresh())return;rec.backed=true;save();msg('qm',T.quiz_ok);$('words').hidden=true;$('words').innerHTML='';$('wshow').hidden=false;$('quiz').hidden=true;render();
}
function dl(name,text,type){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([text],{type:type||'text/plain'}));a.download=name;document.body.append(a);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},2000);}
async function backupFile(){
  let E2;try{E2=await getE();}catch(_){return;}
  const pw=await askPw(T.file_pw_t,true);if(pw===null)return;msg('bkm',T.working);
  const o=Object.assign({type:'veriquaes-identity',v:1,alias:rec.alias||'',pub:rec.pub,created:rec.created},await seal(E2,pw));
  if(!await opens(o,pw))return msg('bkm',T.lock_err,'bad');
  const id=(await idOf(ub64(rec.pub))).replace(/-/g,'');
  dl(`veriquaes-${id}.vqid`,JSON.stringify(o,null,1),'application/json');if(!fresh())return;rec.backed=true;save();render();msg('bkm',T.file_ok);
}
async function restoreWords(){
  try{const E2=await fromWords($('rw').value);if(await install(E2,$('ralias').value.trim(),null,true)){$('rw').value='';msg('rwm','');}}
  catch(e){msg('rwm',e.message,'bad');}
}
async function restoreFile(f){
  if(!f)return;let o;try{o=JSON.parse(await f.text());if(o.type!=='veriquaes-identity')throw 0;}catch(_){return msg('rfm',T.file_bad,'bad');}
  for(;;){const pw=await askPw(T.file_open_t,false);if(pw===null)return;
    let E2;try{E2=await unseal(o,pw);}catch(_){alertPw(T.pw_wrong);continue;}
    const k=await keysFrom(E2);if(b64u(k.pub)!==o.pub)return msg('rfm',T.file_bad,'bad');
    await install(E2,o.alias,o.created,true);msg('rfm','');return;}
}
const opens=async(o,pw)=>{try{return b64u((await keysFrom(await unseal(o,pw))).pub)===rec.pub;}catch(_){return false;}};
async function toggleLock(){
  try{
    if(!rec.locked){const E2=await getE();if(!rec.backed){tab('bk');await showWords();msg('qm',T.lock_first,'bad');return;}
      const pw=await askPw(T.lock_t,true);if(pw===null)return;msg('lockm',T.working);const s=await seal(E2,pw);msg('lockm','');
      // antes de borrar la llave sin cifrar: la copia cifrada tiene que abrirse y dar esta misma identidad
      if(!await opens(s,pw)){msg('lockm',T.lock_err,'bad');return;}if(!fresh())return;delete rec.e;Object.assign(rec,s,{locked:true});}
    else{if(!confirm(T.unlock_q))return;forget();const E2=await getE();if(!fresh())return;for(const k of ['kdf','it','salt','iv','ct'])delete rec[k];rec.e=b64u(E2);rec.locked=false;}
    save();render();
  }catch(_){}
}
function forget(){E=null;K=null;} // no se pisa con ceros: puede haber un respaldo a medio hacer usando estos mismos datos
function hideWords(){$('words').hidden=true;$('words').innerHTML='';$('wshow').hidden=false;$('quiz').hidden=true;}
async function del(){
  if(!fresh())return;
  if(!confirm(rec.backed?T.del_q:T.del_q_nobk))return;
  if(!rec.backed&&!confirm(T.del_q2))return;
  rec=null;forget();save();render();
}

/* ---------- firmar y verificar ---------- */
const HB='-----BEGIN VERIQUAES SIGNATURE-----',HE='-----END VERIQUAES SIGNATURE-----',MB='-----BEGIN VERIQUAES SIGNED MESSAGE-----';
const normText=s=>String(s).replace(/\r\n?/g,'\n').replace(/\s+$/,'');
async function fileHash(f){return hex(await sha(new Uint8Array(await f.arrayBuffer())));}
const payload=o=>te.encode(['VQSIG1',o.key,o.date,o.sha256,o.name||'',o.alias||''].join('\n'));
async function signWith(o){const k=await getK();o.key=b64u(k.pub);o.alias=rec.alias||'';return b64u(new Uint8Array(await S.sign({name:'Ed25519'},k.priv,payload(o))));}
async function block(o){const id=await idOf(ub64(o.key));const L=[HB,'v: 1','id: '+id,'key: '+o.key];if(o.alias)L.push('alias: '+o.alias.replace(/\n/g,' '));L.push('date: '+o.date);if(o.name)L.push('name: '+o.name.replace(/\n/g,' '));L.push('sha256: '+o.sha256,'sig: '+o.sig,HE);return L.join('\n');}
async function signText(){
  const t=normText($('stx').value);if(!t)return msg('sgm',T.empty,'bad');
  try{const o={date:new Date().toISOString(),sha256:hex(await sha(te.encode(t)))};o.sig=await signWith(o);
    $('sout').value=MB+'\n'+t+'\n'+await block(o);$('soutw').hidden=false;msg('sgm',T.signed);}catch(_){}
}
async function signFile(f){
  if(!f)return;msg('sgm',T.working);
  try{const o={date:new Date().toISOString(),sha256:await fileHash(f),name:f.name};o.sig=await signWith(o);
    const b=await block(o);$('sout').value=b;$('soutw').hidden=false;dl(f.name+'.vqsig.txt',b+'\n');msg('sgm',T.signed_file);}catch(_){msg('sgm','');}
}
function parseBlock(s,last){
  s=String(s).replace(/\r\n?/g,'\n');const i=last?s.lastIndexOf(HB):s.indexOf(HB),j=last?s.lastIndexOf(HE):s.indexOf(HE);if(i<0||j<i)return null;
  const o={};for(const ln of s.slice(i+HB.length,j).split('\n')){const m=/^([a-z0-9]+):\s?(.*)$/.exec(ln.trim());if(m)o[m[1]]=m[2];}
  const mi=s.indexOf(MB);if(mi>=0&&mi<i)o.text=normText(s.slice(mi+MB.length+1,i));
  return o;
}
async function sigOk(o){try{const pk=await S.importKey('raw',ub64(o.key),{name:'Ed25519'},false,['verify']);return await S.verify({name:'Ed25519'},pk,ub64(o.sig),payload(o));}catch(_){return false;}}
async function verify(){
  const out=$('vres');out.innerHTML='';let o=parseBlock($('vtx').value);
  /* un texto firmado puede citar otro bloque firmado adentro: ahí la firma que vale es la última */
  const z=parseBlock($('vtx').value,true);
  if(z&&z.text!==undefined&&z.key&&z.sig&&z.sha256&&z.sig!==(o&&o.sig)&&hex(await sha(te.encode(z.text)))===z.sha256.toLowerCase()&&await sigOk(z))o=z;
  if(!o||!o.key||!o.sig||!o.sha256||!o.date)return msg('vm',T.v_none,'bad');
  let h;
  if(o.text!==undefined)h=hex(await sha(te.encode(o.text)));
  else{const f=$('vfile').files[0];if(!f)return msg('vm',T.v_needfile,'bad');msg('vm',T.working);h=await fileHash(f);}
  const ok=await sigOk(o);
  const same=h===o.sha256.toLowerCase();
  if(ok&&same){
    const id=await idOf(ub64(o.key));
    msg('vm','');out.innerHTML=`<div class="vok"><div class="em sm">${await emblem(ub64(o.key))}</div><div><b>${esc(T.v_ok)}</b><p>${esc(T.v_who)}: <span class="mono">${esc(id)}</span>${o.alias?' · '+esc(o.alias):''}<br>${esc(T.v_when)}: ${esc(fmtDate(o.date))}${o.name?'<br>'+esc(T.v_file)+': '+esc(o.name):''}</p><p class="note">${esc(T.v_note)}</p></div></div>`;
    if(o.text!==undefined)out.insertAdjacentHTML('beforeend',`<p class="note">${esc({"es": "Esto es lo único que está firmado:", "en": "This is the only part that is signed:", "fr": "Seule cette partie est signée :", "pt": "Só esta parte está assinada:", "de": "Nur dieser Teil ist signiert:", "ar": "هذا هو الجزء الموقَّع فقط:"}[(document.documentElement.lang||'es').slice(0,2)])}</p><pre dir="auto" style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:320px;overflow:auto;border:1px solid currentColor;border-radius:10px;padding:10px;margin:6px 0">${esc(o.text)}</pre>`);
    if(rec&&rec.pub===o.key)out.insertAdjacentHTML('beforeend',`<p class="note">${esc(T.v_mine)}</p>`);
  }else{msg('vm',!ok?T.v_badsig:T.v_changed,'bad');}
}

/* ---------- pasar a otro equipo (emparejamiento cifrado) ---------- */
const hexr=n=>hex(rnd(n));
let ws=null,hb=null,kL=null,lrole=null,lpeer=null,lTO=null,pend=null;
async function linkKey(master){const b=await S.importKey('raw',master,'HKDF',false,['deriveKey']);return S.deriveKey({name:'HKDF',hash:'SHA-256',salt:te.encode('veriquaes-id-link-v1'),info:te.encode('msg')},b,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);}
async function sealL(type,obj){const iv=rnd(12);const ct=new Uint8Array(await S.encrypt({name:'AES-GCM',iv,additionalData:te.encode(type)},kL,te.encode(JSON.stringify(obj))));return b64u(cat(iv,ct));}
async function openL(type,c){const u=ub64(c);return JSON.parse(td.decode(await S.decrypt({name:'AES-GCM',iv:u.subarray(0,12),additionalData:te.encode(type)},kL,u.subarray(12))));}
function openWS(id){return new Promise((res,rej)=>{
  let ok=false;try{ws=new WebSocket(SIG+'?key=peerjs&id='+id+'&token='+hexr(8)+'&version=1.5.5');}catch(e){return rej(e);}
  const to=setTimeout(()=>{if(!ok){rej(new Error('timeout'));closeWS();}},15000);
  ws.onmessage=ev=>{let m;try{m=JSON.parse(ev.data);}catch(_){return;}
    if(m.type==='OPEN'){ok=true;clearTimeout(to);hb=setInterval(()=>{if(ws&&ws.readyState===1)ws.send('{"type":"HEARTBEAT"}');},5000);res();}
    else if(m.type==='ERROR'||m.type==='ID-TAKEN'){if(!ok){clearTimeout(to);rej(new Error(m.type));}}
    else onL(m);};
  ws.onerror=()=>{if(!ok){clearTimeout(to);rej(new Error('ws'));}};
  ws.onclose=()=>{clearInterval(hb);hb=null;if(!ok){clearTimeout(to);rej(new Error('closed'));}};
});}
function closeWS(){clearInterval(hb);hb=null;if(ws){const w=ws;ws=null;w.onclose=null;try{w.close();}catch(_){}}}
async function sendL(type,dst,obj){if(ws&&ws.readyState===1)ws.send(JSON.stringify({type,dst,payload:{c:await sealL(type,obj)}}));}
function lstop(t,cls){clearTimeout(lTO);closeWS();kL=null;lrole=null;lpeer=null;pend=null;$('lqr').innerHTML='';$('llink').textContent='';$('lhost').hidden=true;$('lask').hidden=true;$('lstart').hidden=false;msg('lm',t||'',cls);}
async function linkHost(){
  try{await getE();}catch(_){return;}
  const master=rnd(32),id='vq'+hexr(12);kL=await linkKey(master);lrole='host';msg('lm',T.l_sig);$('lstart').hidden=true;
  try{await openWS(id);}catch(_){return lstop(T.l_server,'bad');}
  const link=location.origin+location.pathname+'#v='+id+'.'+b64u(master);
  $('llink').textContent=link;try{$('lqr').innerHTML=VQR.svg(VQR.encode(link,'M'),4);}catch(_){}
  $('lhost').hidden=false;msg('lm',T.l_wait);clearTimeout(lTO);lTO=setTimeout(()=>lstop(T.l_expired,'bad'),5*60000);
}
async function onL(m){
  try{
    if(lrole==='host'&&m.type==='OFFER'){if(pend)return; /* el código en pantalla no cambia mientras lo comparás */
      const o=await openL('OFFER',m.payload&&m.payload.c);if(pend||lrole!=='host')return;pend={src:m.src,code:String(o.code||'').replace(/\D/g,'').slice(0,6)};
      $('lcode').textContent=pend.code.replace(/(\d{3})(\d{3})/,'$1 $2');$('lask').hidden=false;msg('lm',T.l_check);$('lyes').focus();}
    else if(lrole==='guest'&&m.type==='ANSWER'&&m.src===lpeer){const o=await openL('ANSWER',m.payload&&m.payload.c);
      const E2=ub64(o.e);if(E2.length!==32)throw 0;closeWS();clearTimeout(lTO);
      const k=await keysFrom(E2);$('rcv').hidden=false;$('rcvem').innerHTML=await emblem(k.pub);$('rcvid').textContent=await idOf(k.pub)+(o.alias?' · '+o.alias:'');
      msg('gm',T.l_got,'bad');$('rcvok').onclick=async()=>{if(await install(E2,o.alias,o.created,true)){$('rcv').hidden=true;msg('gm','');}};}
    else if(lrole==='guest'&&(m.type==='EXPIRE'||m.type==='LEAVE')&&m.src===lpeer){gstop(T.l_gone,'bad');}
  }catch(_){/* mensaje ajeno o alterado: se ignora */}
}
async function linkYes(){if(!pend)return;const p=pend;pend=null;$('lask').hidden=true;
  try{const E2=await getE();await sendL('ANSWER',p.src,{e:b64u(E2),alias:rec.alias||'',created:rec.created});msg('lm',T.l_sent);setTimeout(()=>lstop(T.l_sent),1500);}catch(_){lstop(T.l_server,'bad');}}
function linkNo(){pend=null;$('lask').hidden=true;lstop(T.l_refused,'bad');}
function gstop(t,cls){clearTimeout(lTO);closeWS();kL=null;lrole=null;lpeer=null;$('gcodew').hidden=true;msg('gm',t||'',cls);}
async function linkGuest(id,key){
  let master;try{master=ub64(key);if(master.length!==32)throw 0;}catch(_){return msg('gm',T.l_badlink,'bad');}
  $('v-new').hidden=false;$('recv').scrollIntoView({block:'start'});
  kL=await linkKey(master);lrole='guest';lpeer=id;msg('gm',T.l_sig);
  try{await openWS('vq'+hexr(12));}catch(_){return gstop(T.l_server,'bad');}
  const code=String(100000+(crypto.getRandomValues(new Uint32Array(1))[0]%900000));
  await sendL('OFFER',id,{code});
  $('gcode').textContent=code.replace(/(\d{3})(\d{3})/,'$1 $2');$('gcodew').hidden=false;msg('gm',T.l_confirm_other);
  clearTimeout(lTO);lTO=setTimeout(()=>gstop(T.l_expired,'bad'),5*60000);
}
function fromHash(){
  const m=/^#v=([A-Za-z0-9]{6,64})\.([A-Za-z0-9_-]{43})$/.exec(location.hash);if(!m)return;
  history.replaceState(null,'',location.pathname+location.search);linkGuest(m[1],m[2]);
}

/* ---------- inicio ---------- */
async function supported(){
  if(!window.crypto||!crypto.subtle)return false;
  try{await S.generateKey({name:'Ed25519'},false,['sign','verify']);return true;}catch(_){return false;}
}
(async()=>{
  if(!await supported()){$('nosup').hidden=false;$('v-new').hidden=true;$('v-have').hidden=true;$('verif').hidden=true;return;}
  load();await render();
  $('create').onclick=create;
  $('rwb').onclick=restoreWords;
  $('rf').onchange=e=>{restoreFile(e.target.files[0]);e.target.value='';};
  $('rlink').onsubmit=e=>{e.preventDefault();const m=/v=([A-Za-z0-9]{6,64})\.([A-Za-z0-9_-]{43})/.exec($('rlinki').value);if(!m)return msg('gm',T.l_badlink,'bad');$('rlinki').value='';linkGuest(m[1],m[2]);};
  for(const b of document.querySelectorAll('#tabs button'))b.onclick=()=>tab(b.dataset.t);
  $('alias').onchange=()=>{const v=$('alias').value.trim().slice(0,60);if(!fresh())return;rec.alias=v;save();};
  $('copyid').onclick=async()=>{try{await navigator.clipboard.writeText($('vqid').textContent);$('copyid').textContent=T.copied;setTimeout(()=>$('copyid').textContent=T.copy,1500);}catch(_){}};
  $('wshow').onclick=showWords;$('qok').onclick=quiz;$('bkf').onclick=backupFile;
  $('lockb').onclick=toggleLock;$('delb').onclick=del;
  $('sgt').onclick=signText;$('sgf').onchange=e=>{signFile(e.target.files[0]);e.target.value='';};
  $('scopy').onclick=async()=>{try{await navigator.clipboard.writeText($('sout').value);$('scopy').textContent=T.copied;setTimeout(()=>$('scopy').textContent=T.copy,1500);}catch(_){}};
  $('vb').onclick=verify;$('vtx').oninput=()=>{const o=parseBlock($('vtx').value);$('vfilew').hidden=!(o&&o.text===undefined);};
  $('lstart').onclick=linkHost;$('lyes').onclick=linkYes;$('lno').onclick=linkNo;$('lcancel').onclick=()=>lstop('');
  $('lcopy').onclick=async()=>{try{await navigator.clipboard.writeText($('llink').textContent);$('lcopy').textContent=T.copied;setTimeout(()=>$('lcopy').textContent=T.copy,1500);}catch(_){}};
  addEventListener('hashchange',fromHash);fromHash();
  addEventListener('pagehide',()=>{forget();hideWords();});
  // otra pestaña cambió la identidad o le puso contraseña
  addEventListener('storage',e=>{if(e.key===KEY||e.key===null)location.reload();});
  // con contraseña puesta, la llave se borra de la memoria a los 5 minutos sin uso
  let idle=null;const bump=()=>{clearTimeout(idle);idle=setTimeout(()=>{if(rec&&rec.locked)forget();hideWords();},300000);};
  for(const ev of ['pointerdown','keydown'])addEventListener(ev,bump,true);bump();
})();
})();
