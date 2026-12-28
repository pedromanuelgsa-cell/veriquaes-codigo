/* VeriQuaes Enviar: archivos entre dispositivos por WebRTC, cifrados de punta a punta (AES-GCM 256).
   La llave se crea en el navegador y viaja solo dentro del QR/enlace (después del #, que nunca se envía a un servidor).
   El servidor público de emparejamiento (PeerJS, 0.peerjs.com) solo pasa mensajes ya cifrados con esa llave
   y se cierra apenas los dispositivos se conectan. Sin bibliotecas de terceros. */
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
const fmt=n=>{const u=T.units;let i=0;while(n>=1024&&i<u.length-1){n/=1024;i++;}return (i?n.toFixed(n<10?1:0):n)+' '+u[i];};

let role=null,peerId=null,ws=null,hb=null,pc=null,dc=null,kSig=null,kTx=null,kRx=null,txN=0,rxN=0,txq=Promise.resolve(),rxq=Promise.resolve(),
    tOut=null,linked=false,closing=false,fid=0,CH=16384;
const rx={},tx={},sendQueue=[];let sending=false;

/* ---------- llaves ---------- */
async function keys(master){
  const base=await S.importKey('raw',master,'HKDF',false,['deriveKey']);
  const d=info=>S.deriveKey({name:'HKDF',hash:'SHA-256',salt:te.encode('veriquaes-enviar-v1'),info:te.encode(info)},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  const [s,a,b]=await Promise.all([d('sig'),d('host>guest'),d('guest>host')]);
  kSig=s;kTx=role==='host'?a:b;kRx=role==='host'?b:a;txN=0;rxN=0;
}
const ivN=n=>{const iv=new Uint8Array(12),v=new DataView(iv.buffer);v.setUint32(4,Math.floor(n/4294967296));v.setUint32(8,n>>>0);return iv;};
async function sealSig(type,obj){const iv=rnd(12);const ct=new Uint8Array(await S.encrypt({name:'AES-GCM',iv,additionalData:te.encode(type)},kSig,te.encode(JSON.stringify(obj))));const o=new Uint8Array(12+ct.length);o.set(iv);o.set(ct,12);return b64u(o);}
async function openSig(type,c){const u=ub64(String(c||''));return JSON.parse(td.decode(await S.decrypt({name:'AES-GCM',iv:u.subarray(0,12),additionalData:te.encode(type)},kSig,u.subarray(12))));}

/* ---------- interfaz ---------- */
function status(msg,cls){const s=$('est');s.textContent=msg;s.className='est'+(cls?' '+cls:'');}
function view(v){for(const id of ['v-idle','v-host','v-link'])$(id).hidden=id!=='v-'+v;$('v-files').hidden=v!=='link';$('stop').hidden=v==='idle';}
function linkFor(id,master){return location.origin+location.pathname+'#c='+id+'.'+b64u(master);}
function showQR(link){
  $('lnk').textContent=link;
  try{$('qr').innerHTML=VQR.svg(VQR.encode(link,'M'),4);}catch(_){$('qr').textContent='';}
}

/* ---------- emparejamiento ---------- */
function openWS(id){
  return new Promise((res,rej)=>{
    const tok=hex(rnd(8));let ok=false;
    try{ws=new WebSocket(SIG+'?key=peerjs&id='+id+'&token='+tok+'&version=1.5.5');}catch(e){return rej(e);}
    const to=setTimeout(()=>{if(!ok){rej(new Error('timeout'));try{ws.close();}catch(_){}}},15000);
    ws.onmessage=ev=>{let m;try{m=JSON.parse(ev.data);}catch(_){return;}
      if(m.type==='OPEN'){ok=true;clearTimeout(to);hb=setInterval(()=>{if(ws&&ws.readyState===1)ws.send('{"type":"HEARTBEAT"}');},5000);res();}
      else if(m.type==='ERROR'||m.type==='ID-TAKEN'){clearTimeout(to);if(!ok)rej(new Error(m.type));else fail(T.st_server);}
      else onSig(m);};
    ws.onerror=()=>{if(!ok){clearTimeout(to);rej(new Error('ws'));}};
    ws.onclose=()=>{clearInterval(hb);hb=null;if(!ok){clearTimeout(to);rej(new Error('closed'));}else if(!linked&&!closing&&role)fail(T.st_server);};
  });
}
function closeWS(){clearInterval(hb);hb=null;if(ws){const w=ws;ws=null;w.onclose=null;try{w.close();}catch(_){}}}
async function sendSig(type,dst,obj){ws.send(JSON.stringify({type,dst,payload:{c:await sealSig(type,obj)}}));}
function gathered(){return new Promise(r=>{if(pc.iceGatheringState==='complete')return r();const t=setTimeout(r,4000);pc.addEventListener('icegatheringstatechange',()=>{if(pc&&pc.iceGatheringState==='complete'){clearTimeout(t);r();}});});}
function newPC(){
  pc=new RTCPeerConnection({iceServers:ICE});
  pc.onconnectionstatechange=()=>{if(!pc)return;const s=pc.connectionState;if(s==='failed'||(s==='disconnected'&&linked)){linked?lost(T.st_lost):fail(T.st_fail);}};
}
async function onSig(m){
  try{
    if(m.type==='OFFER'&&role==='host'&&!pc){
      const o=await openSig('OFFER',m.payload&&m.payload.c); // si no tiene la llave, falla y se ignora
      if(pc)return;peerId=m.src;newPC();
      pc.ondatachannel=e=>setupDC(e.channel);
      await pc.setRemoteDescription({type:'offer',sdp:String(o.sdp)});
      await pc.setLocalDescription(await pc.createAnswer());
      await gathered();
      await sendSig('ANSWER',peerId,{sdp:pc.localDescription.sdp});
      status(T.st_conn);armTimeout();
    }else if(m.type==='ANSWER'&&role==='guest'&&m.src===peerId&&pc&&!pc.remoteDescription){
      const o=await openSig('ANSWER',m.payload&&m.payload.c);
      await pc.setRemoteDescription({type:'answer',sdp:String(o.sdp)});
      status(T.st_conn);
    }else if((m.type==='EXPIRE'||m.type==='LEAVE')&&role==='guest'&&m.src===peerId&&!linked){fail(T.st_gone);}
  }catch(_){/* mensaje ajeno o alterado: se ignora */}
}
function armTimeout(){clearTimeout(tOut);tOut=setTimeout(()=>{if(!linked)fail(T.st_fail);},30000);}

async function host(){
  if(!support())return;
  reset();role='host';status(T.st_sig);$('crear').disabled=true;
  const master=rnd(32),id='vq'+hex(rnd(12));
  try{await keys(master);await openWS(id);}catch(_){$('crear').disabled=false;return fail(T.st_server);}
  $('crear').disabled=false;
  const link=linkFor(id,master);showQR(link);view('host');status(T.st_wait);
}
async function join(id,key){
  if(!support())return;
  reset();role='guest';peerId=id;view('idle');$('stop').hidden=false;status(T.st_sig);
  let master;try{master=ub64(key);if(master.length!==32)throw 0;}catch(_){role=null;return status(T.bad_link,'bad');}
  try{await keys(master);await openWS('vq'+hex(rnd(12)));}catch(_){return fail(T.st_server);}
  newPC();setupDC(pc.createDataChannel('vq',{ordered:true}));
  await pc.setLocalDescription(await pc.createOffer());
  await gathered();
  if(!ws)return;
  await sendSig('OFFER',peerId,{sdp:pc.localDescription.sdp});
  status(T.st_conn);armTimeout();
}
function support(){
  if(!window.RTCPeerConnection||!window.crypto||!crypto.subtle||!window.WebSocket){status(T.no_support,'bad');return false;}
  return true;
}

/* ---------- canal de datos ---------- */
function setupDC(ch){
  dc=ch;dc.binaryType='arraybuffer';dc.bufferedAmountLowThreshold=1<<20;
  dc.onopen=()=>{
    linked=true;clearTimeout(tOut);closeWS(); // el servidor de emparejamiento ya no hace falta
    const mm=pc&&pc.sctp&&pc.sctp.maxMessageSize;CH=Math.max(16384,Math.min(65536,(mm||65536)-64));
    view('link');status(T.st_ok,'ok');$('pick').focus();
  };
  dc.onmessage=e=>{const d=e.data;rxq=rxq.then(()=>onFrame(d)).catch(()=>lost(T.st_bad));};
  dc.onclose=()=>{if(linked&&!closing)lost(T.st_lost);};
}
function room(){return new Promise(r=>{if(!dc||dc.readyState!=='open'||dc.bufferedAmount<(8<<20))return r();dc.onbufferedamountlow=()=>{dc.onbufferedamountlow=null;r();};});}
function send(kind,id,body){
  return txq=txq.then(async()=>{
    if(!dc||dc.readyState!=='open')throw new Error('closed');
    const pt=new Uint8Array(5+body.length);pt[0]=kind;new DataView(pt.buffer).setUint32(1,id);pt.set(body,5);
    const ct=await S.encrypt({name:'AES-GCM',iv:ivN(txN++)},kTx,pt);
    await room();dc.send(ct);
  });
}
const ctl=(id,o)=>send(1,id,te.encode(JSON.stringify(o)));
async function onFrame(data){
  const pt=new Uint8Array(await S.decrypt({name:'AES-GCM',iv:ivN(rxN++)},kRx,data));
  const id=new DataView(pt.buffer).getUint32(1),body=pt.subarray(5);
  if(pt[0]===2){const r=rx[id];if(!r||r.done)return;r.parts.push(body);r.got+=body.length;bar(r);return;}
  const m=JSON.parse(td.decode(body));
  if(m.t==='f'){
    const name=String(m.n||'archivo').replace(/[\u0000-\u001f\u007f/\\]/g,'_').slice(0,200)||'archivo';
    const r=rx[id]={name,size:Math.max(0,+m.s||0),mime:/^[\w.+-]+\/[\w.+-]+$/.test(m.m||'')?m.m:'application/octet-stream',parts:[],got:0,done:false};
    row(r,'down');
  }else if(m.t==='e'){const r=rx[id];if(!r)return;r.done=true;finish(r);}
  else if(m.t==='x'){const r=rx[id];if(!r)return;r.done=true;r.parts=[];r.st.textContent=T.canceled;r.el.classList.add('off');}
  else if(m.t==='bye'){lost(T.st_peer_left);}
}

/* ---------- lista de archivos ---------- */
function row(r,dir){
  const li=document.createElement('li');li.className='fi';
  li.innerHTML='<span class="dir" aria-hidden="true"></span><div class="fb"><b></b><span class="meta"></span><div class="meter"><i></i></div><span class="fs"></span></div><div class="fa"></div>';
  li.querySelector('.dir').textContent=dir==='up'?'↑':'↓';
  li.querySelector('b').textContent=r.name;
  li.querySelector('.meta').textContent=(dir==='up'?T.sent_lbl:T.recv_lbl)+' · '+fmt(r.size);
  r.el=li;r.bar=li.querySelector('.meter i');r.st=li.querySelector('.fs');r.act=li.querySelector('.fa');
  r.st.textContent=dir==='up'?T.waiting:T.receiving;
  $('lista').prepend(li);$('lista').hidden=false;
}
function bar(r){const p=r.size?Math.min(100,r.got/r.size*100):100;r.bar.style.width=p.toFixed(1)+'%';if(!r.done)r.st.textContent=(r.up?T.sending:T.receiving)+' · '+Math.floor(p)+'%';}
function finish(r){
  if(r.got!==r.size){r.st.textContent=T.incomplete;r.el.classList.add('off');r.parts=[];return;}
  /* el tipo lo elige quien manda el archivo: si fuera una página web, al abrirla correría con permisos de VeriQuaes */
  const blob=new Blob(r.parts,{type:(/^(image\/(jpeg|png|gif|webp|avif|bmp)|video\/(mp4|webm|quicktime)|audio\/[\w.+-]+)$/.test(r.mime||'')?r.mime:'application/octet-stream')});r.parts=[];const url=URL.createObjectURL(blob);
  r.got=r.size;bar(r);r.st.textContent=T.done_recv;
  const a=document.createElement('a');a.className='btn gold';a.href=url;a.download=r.name;a.textContent=T.save;r.act.append(a);
  if(/^image\/(jpeg|png|gif|webp|avif|bmp)$/.test(r.mime)){const im=document.createElement('img');im.src=url;im.alt='';im.className='thumb';r.el.querySelector('.fb').prepend(im);}
}
function addFiles(files){
  if(!linked)return;
  for(const f of files){const r={file:f,name:f.name||'archivo',size:f.size,mime:f.type||'application/octet-stream',got:0,up:true,id:++fid,done:false,stop:false};
    row(r,'up');tx[r.id]=r;
    const b=document.createElement('button');b.type='button';b.className='btn';b.textContent=T.cancel;b.onclick=()=>{r.stop=true;b.remove();};r.act.append(b);r.cbtn=b;
    sendQueue.push(r);}
  pump();
}
async function pump(){
  if(sending)return;sending=true;
  try{
    while(sendQueue.length&&linked){
      const r=sendQueue.shift();if(r.stop){r.st.textContent=T.canceled;r.el.classList.add('off');continue;}
      await ctl(r.id,{t:'f',n:r.name,s:r.size,m:r.mime});
      let o=0;
      while(o<r.size&&!r.stop&&linked){
        const buf=new Uint8Array(await r.file.slice(o,o+CH).arrayBuffer());
        await send(2,r.id,buf);o+=buf.length;r.got=o;bar(r);
      }
      if(r.stop){await ctl(r.id,{t:'x'});r.st.textContent=T.canceled;r.el.classList.add('off');continue;}
      await ctl(r.id,{t:'e'});await txq;r.done=true;r.got=r.size;bar(r);r.st.textContent=T.done_sent;if(r.cbtn)r.cbtn.remove();
    }
  }catch(_){if(linked)lost(T.st_lost);}
  sending=false;
}

/* ---------- fin ---------- */
function teardown(){
  closing=true;clearTimeout(tOut);closeWS();
  try{if(dc)dc.close();}catch(_){}try{if(pc)pc.close();}catch(_){}
  dc=null;pc=null;linked=false;role=null;peerId=null;kSig=kTx=kRx=null;txq=Promise.resolve();rxq=Promise.resolve();
  for(const r of sendQueue)r.stop=true;sendQueue.length=0;
  for(const k in rx)if(!rx[k].done){rx[k].done=true;rx[k].parts=[];rx[k].st.textContent=T.incomplete;rx[k].el.classList.add('off');}
  for(const k in tx)if(!tx[k].done){tx[k].done=true;tx[k].stop=true;tx[k].st.textContent=T.incomplete;tx[k].el.classList.add('off');if(tx[k].cbtn)tx[k].cbtn.remove();}
  closing=false;
}
function reset(){teardown();$('qr').innerHTML='';$('lnk').textContent='';}
function fail(msg){teardown();view('idle');status(msg,'bad');}
function lost(msg){teardown();view('idle');status(msg,'bad');}
async function stop(){
  if(linked&&dc&&dc.readyState==='open'){try{await Promise.race([ctl(0,{t:'bye'}),new Promise(r=>setTimeout(r,500))]);}catch(_){}}
  teardown();view('idle');status(T.st_closed);
}

/* ---------- eventos ---------- */
$('crear').onclick=host;
$('stop').onclick=stop;
$('unir').onsubmit=ev=>{ev.preventDefault();const m=/c=([A-Za-z0-9]{6,64})\.([A-Za-z0-9_-]{43})/.exec($('pegar').value);if(!m)return status(T.bad_link,'bad');$('pegar').value='';join(m[1],m[2]);};
$('copiar').onclick=async()=>{try{await navigator.clipboard.writeText($('lnk').textContent);$('copiar').textContent=T.copied;setTimeout(()=>$('copiar').textContent=T.copy,1600);}catch(_){}};
if(navigator.share){$('compartir').hidden=false;$('compartir').onclick=()=>navigator.share({url:$('lnk').textContent}).catch(()=>{});}
$('pick').onchange=e=>{addFiles(Array.from(e.target.files));e.target.value='';};
const dz=$('zona');
dz.addEventListener('dragover',e=>{e.preventDefault();dz.classList.add('over');});
dz.addEventListener('dragleave',()=>dz.classList.remove('over'));
dz.addEventListener('drop',e=>{e.preventDefault();dz.classList.remove('over');if(e.dataTransfer&&e.dataTransfer.files)addFiles(Array.from(e.dataTransfer.files));});
addEventListener('beforeunload',e=>{if(linked&&(sending||Object.values(rx).some(r=>!r.done))){e.preventDefault();e.returnValue='';}});
addEventListener('pagehide',()=>{if(linked&&dc&&dc.readyState==='open'){try{ctl(0,{t:'bye'});}catch(_){}}});
function fromHash(){
  const m=/^#c=([A-Za-z0-9]{6,64})\.([A-Za-z0-9_-]{43})$/.exec(location.hash);if(!m)return;
  history.replaceState(null,'',location.pathname+location.search); // la llave no queda en la barra ni en el historial
  join(m[1],m[2]);
}
addEventListener('hashchange',fromHash);
view('idle');fromHash();
})();
