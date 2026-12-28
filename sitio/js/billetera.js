/* VeriQuaes Billetera VQ: Bitcoin, Ethereum, Solana, TRON y sus monedas con las mismas 24 palabras de tu Identidad VQ.
   - Las llaves salen de tu frase BIP-39 con rutas estándar (BIP84 para Bitcoin, BIP44 m/44'/60'/0'/0/0 para Ethereum y
     redes compatibles), así que las mismas palabras abren tus fondos en Electrum, Sparrow, BlueWallet, MetaMask o Rabby.
   - Todo se firma en este dispositivo. Las llaves privadas viven en memoria solo mientras firmás y después se borran.
   - Para mandar o recibir hace falta contraseña (la llave queda cifrada) y haber confirmado las 24 palabras.
   - Para ver saldos y mandar transacciones se usan servidores públicos gratuitos (mempool.space o blockstream.info para
     Bitcoin, nodos públicos para las redes EVM). Ven tus direcciones, nunca tus llaves.
   Librerías: @scure/bip39, @scure/bip32, @scure/btc-signer, @noble/curves, @noble/hashes (auditadas, MIT). */
(function(){
'use strict';
const W=window.VQW;

/* ================= núcleo (sin interfaz; probado aparte) ================= */
const enc=new TextEncoder();
const hex=u=>Array.from(u,b=>b.toString(16).padStart(2,'0')).join('');
const unhex=s=>{s=String(s).replace(/^0x/,'');if(s.length%2)s='0'+s;const o=new Uint8Array(s.length/2);for(let i=0;i<o.length;i++){const v=parseInt(s.substr(i*2,2),16);if(Number.isNaN(v))throw new Error('hex');o[i]=v;}return o;};
const cat=(...a)=>{let n=0;for(const x of a)n+=x.length;const o=new Uint8Array(n);let i=0;for(const x of a){o.set(x,i);i+=x.length;}return o;};
const ub64=s=>{s=String(s||'').replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';const b=atob(s),u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u;};
function big2bytes(n){n=BigInt(n);if(n<0n)throw new Error('neg');if(n===0n)return new Uint8Array(0);let h=n.toString(16);if(h.length%2)h='0'+h;return unhex(h);}
function rlp(x){
  if(Array.isArray(x)){const body=cat(...x.map(rlp));return cat(rlpLen(body.length,0xc0),body);}
  if(typeof x==='bigint'||typeof x==='number')x=big2bytes(x);
  if(!(x instanceof Uint8Array))throw new Error('rlp');
  if(x.length===1&&x[0]<0x80)return x;
  return cat(rlpLen(x.length,0x80),x);
}
function rlpLen(n,off){if(n<56)return Uint8Array.of(off+n);const b=big2bytes(n);return cat(Uint8Array.of(off+55+b.length),b);}
function keccak(u){return W.keccak_256(u);}
function checksum(addr){const a=addr.toLowerCase().replace(/^0x/,'');const h=hex(keccak(enc.encode(a)));let o='0x';for(let i=0;i<40;i++)o+=parseInt(h[i],16)>=8?a[i].toUpperCase():a[i];return o;}
function evmAddrFromPub(pub33){const P=W.secp256k1.Point.fromBytes(pub33).toBytes(false);return checksum(hex(keccak(P.subarray(1)).subarray(12)));}
function isEvmAddr(s){if(!/^0x[0-9a-fA-F]{40}$/.test(s))return false;const b=s.slice(2);if(b===b.toLowerCase()||b===b.toUpperCase())return true;return checksum(s)===s;}
function signEvm(tx,priv){
  // tx: {type:0|2, chainId, nonce, gas, to, value, data, gasPrice | maxFeePerGas+maxPriorityFeePerGas}
  const to=unhex(tx.to),data=unhex(tx.data||'0x');if(to.length!==20)throw new Error('to');
  let payload,pre;
  if(tx.type===2){payload=[BigInt(tx.chainId),BigInt(tx.nonce),BigInt(tx.maxPriorityFeePerGas),BigInt(tx.maxFeePerGas),BigInt(tx.gas),to,BigInt(tx.value),data,[]];pre=Uint8Array.of(2);}
  else{payload=[BigInt(tx.nonce),BigInt(tx.gasPrice),BigInt(tx.gas),to,BigInt(tx.value),data];pre=new Uint8Array(0);}
  const unsigned=tx.type===2?cat(pre,rlp(payload)):rlp([...payload,BigInt(tx.chainId),0n,0n]);
  const h=keccak(unsigned);
  const raw=W.secp256k1.sign(h,priv,{prehash:false,format:'recovered',lowS:true});
  const rec=raw[0],r=raw.subarray(1,33),s=raw.subarray(33,65);
  const R=big2bytes(BigInt('0x'+hex(r))),S=big2bytes(BigInt('0x'+hex(s)));
  const signed=tx.type===2?cat(pre,rlp([...payload,BigInt(rec),R,S])):rlp([...payload,BigInt(rec)+BigInt(tx.chainId)*2n+35n,R,S]);
  return {raw:'0x'+hex(signed),hash:'0x'+hex(keccak(signed))};
}
const ZPUB={private:0x04b2430c,public:0x04b24746};
/* ---- Solana y TRON ---- */
const b58=W&&W.base58;
/* Solana: SLIP-0010 ed25519, m/44'/501'/0'/0' (la misma cuenta que muestran Phantom y Solflare) */
function solKey(seed){let I=W.hmac(W.sha512,enc.encode('ed25519 seed'),seed);for(const i of [44,501,0,0]){const x=new Uint8Array(4);new DataView(x.buffer).setUint32(0,(i+0x80000000)>>>0);const d=cat(Uint8Array.of(0),I.subarray(0,32),x);I=W.hmac(W.sha512,I.subarray(32),d);d.fill(0);}return I.slice(0,32);}
function solDec(a){try{const u=b58.decode(String(a).trim());return u.length===32?u:null;}catch(_){return null;}}
function onCurve(u){try{W.ed25519.Point.fromBytes(u);return true;}catch(_){return false;}}
const SYS='11111111111111111111111111111111',TOKP='TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',ATAP='ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL',CBP='ComputeBudget111111111111111111111111111111';
/* cuenta del token (ATA) de un dueño: dirección derivada, siempre fuera de la curva */
function solAta(owner,mint){for(let b=255;b>=0;b--){const h=W.sha256(cat(solDec(owner),solDec(TOKP),solDec(mint),Uint8Array.of(b),solDec(ATAP),enc.encode('ProgramDerivedAddress')));if(!onCurve(h))return b58.encode(h);}throw new Error('ata');}
const le=(v,n)=>{const o=new Uint8Array(n);v=BigInt(v);for(let i=0;i<n;i++){o[i]=Number(v&255n);v>>=8n;}if(v)throw new Error('le');return o;};
const cu16=n=>{const o=[];for(;;){const b=n&127;n>>=7;if(n)o.push(b|128);else{o.push(b);return Uint8Array.from(o);}}};
/* mensaje "legacy". ins: [{p:programa, k:[[dirección, firma, escribe]…], d:datos}]. Un solo firmante: from */
function solMsg(from,ins,blockhash){
  const m=new Map([[from,{s:true,w:true}]]);
  for(const i of ins)for(const [a,sg,w] of i.k){const e=m.get(a)||{s:false,w:false};e.s=e.s||sg;e.w=e.w||w;m.set(a,e);}
  for(const i of ins)if(!m.has(i.p))m.set(i.p,{s:false,w:false});
  const g=(sg,w)=>[...m].filter(([a,e])=>e.s===sg&&e.w===w).map(([a])=>a);
  const ks=[...g(true,true),...g(true,false),...g(false,true),...g(false,false)];if(ks[0]!==from||g(true,true).length+g(true,false).length!==1)throw new Error('sol');
  return cat(Uint8Array.of(1,0,g(false,false).length),cu16(ks.length),...ks.map(solDec),solDec(blockhash),cu16(ins.length),
    ...ins.map(i=>cat(Uint8Array.of(ks.indexOf(i.p)),cu16(i.k.length),Uint8Array.from(i.k.map(x=>ks.indexOf(x[0]))),cu16(i.d.length),i.d)));
}
const SOL_CU={nat:2000,tok:90000},SOL_PRICE=100000; // unidades de cómputo y micro-lamports por unidad
function solIns(P){ // P:{from,to,amount,mint?,dec?,newAta?}
  const ins=[{p:CBP,k:[],d:cat(Uint8Array.of(2),le(P.mint?SOL_CU.tok:SOL_CU.nat,4))},{p:CBP,k:[],d:cat(Uint8Array.of(3),le(SOL_PRICE,8))}];
  if(!P.mint){ins.push({p:SYS,k:[[P.from,true,true],[P.to,false,true]],d:cat(le(2,4),le(P.amount,8))});return ins;}
  const a=solAta(P.from,P.mint),b=solAta(P.to,P.mint);
  if(P.newAta)ins.push({p:ATAP,k:[[P.from,true,true],[b,false,true],[P.to,false,false],[P.mint,false,false],[SYS,false,false],[TOKP,false,false]],d:Uint8Array.of(1)});
  ins.push({p:TOKP,k:[[a,false,true],[P.mint,false,false],[b,false,true],[P.from,true,false]],d:cat(Uint8Array.of(12),le(P.amount,8),Uint8Array.of(P.dec))});
  return ins;
}
function signSol(P,blockhash,priv){const m=solMsg(P.from,solIns(P),blockhash);const sg=W.ed25519.sign(m,priv);if(b58.encode(W.ed25519.getPublicKey(priv))!==P.from)throw new Error('llave');return {raw:cat(Uint8Array.of(1),sg,m),id:b58.encode(sg)};}
/* TRON: misma curva que Ethereum, m/44'/195'/0'/0/0, dirección Base58Check con prefijo 0x41 */
function trxAddr(pub33){const h=cat(Uint8Array.of(0x41),unhex(evmAddrFromPub(pub33)));return b58.encode(cat(h,W.sha256(W.sha256(h)).subarray(0,4)));}
function trxDec(a){try{const u=b58.decode(String(a).trim());if(u.length!==25||u[0]!==0x41)return null;const c=W.sha256(W.sha256(u.subarray(0,21)));for(let i=0;i<4;i++)if(c[i]!==u[21+i])return null;return u.slice(0,21);}catch(_){return null;}}
const pv=n=>{n=BigInt(n);const o=[];do{let b=Number(n&127n);n>>=7n;if(n)b|=128;o.push(b);}while(n);return Uint8Array.from(o);};
const pbB=(f,u)=>cat(pv(f<<3|2),pv(u.length),u),pbV=(f,v)=>BigInt(v)===0n?new Uint8Array(0):cat(pv(f<<3),pv(v));
/* La transacción se arma acá, byte por byte: el servidor solo da el número de bloque, nunca el contenido a firmar */
function trxRaw(P,blk){ // P:{from,to,amount,ca?,feeLimit?}  blk:{id,num,ts}
  const own=trxDec(P.from),to=trxDec(P.to);let type,url,val;
  if(P.ca){type=31;url='type.googleapis.com/protocol.TriggerSmartContract';val=cat(pbB(1,own),pbB(2,trxDec(P.ca)),pbB(4,unhex(trxData(P.to,P.amount))));}
  else{type=1;url='type.googleapis.com/protocol.TransferContract';val=cat(pbB(1,own),pbB(2,to),pbV(3,P.amount));}
  const c=cat(pbV(1,type),pbB(2,cat(pbB(1,enc.encode(url)),pbB(2,val))));const id=unhex(blk.id);
  return cat(pbB(1,id.slice(6,8)),pbB(4,id.slice(8,16)),pbV(8,blk.ts+600000),pbB(11,c),pbV(14,blk.ts),P.ca?pbV(18,P.feeLimit):new Uint8Array(0));
}
const trxWord=a=>hex(trxDec(a).subarray(1)).padStart(64,'0');
const trxData=(to,amt)=>'a9059cbb'+trxWord(to)+BigInt(amt).toString(16).padStart(64,'0');
function signTrx(P,blk,priv){const raw=trxRaw(P,blk),h=W.sha256(raw);const g=W.secp256k1.sign(h,priv,{prehash:false,format:'recovered',lowS:true});const sg=cat(g.subarray(1,65),Uint8Array.of(27+g[0]));return {hex:hex(cat(pbB(1,raw),pbB(2,sg))),id:hex(h),raw:hex(raw)};}
async function deriveAll(E){
  const words=W.entropyToMnemonic(E);const seed=await W.mnemonicToSeed(words,'');
  const root=W.HDKey.fromMasterSeed(seed),zroot=W.HDKey.fromMasterSeed(seed,ZPUB);const solPriv=solKey(seed);seed.fill(0);
  const kt=root.derive("m/44'/195'/0'/0/0"),acct=root.derive("m/84'/0'/0'"),zacct=zroot.derive("m/84'/0'/0'"),ke=root.derive("m/44'/60'/0'/0/0");
  const sol=b58.encode(W.ed25519.getPublicKey(solPriv)),trx=trxAddr(kt.publicKey),xbtc=acct.publicExtendedKey,zbtc=zacct.publicExtendedKey,evm=evmAddrFromPub(ke.publicKey);
  for(const k of [zroot,kt,acct,zacct,ke])k.wipePrivateData();
  return {root,solPriv,sol,trx,xbtc,zbtc,evm,fp:hex(acct.parentFingerprint?big2bytes(acct.parentFingerprint).slice(-4):new Uint8Array(4))};
}
function btcAddr(xpub,chain,i){const k=W.HDKey.fromExtendedKey(xpub).deriveChild(chain).deriveChild(i);return W.btc.p2wpkh(k.publicKey).address;}
function vbytes(nIn,nOut){return Math.ceil(10.5+68*nIn+31*nOut);}
const DUST=294n;
/* utxos: [{txid,vout,value(bigint),chain,i}] ; amount=-1n => enviar todo */
function planBtc(utxos,amount,feeRate,toVb,must){
  // must = "txid:vout" que tiene que entrar sí o sí (reemplaza a un envío anterior dudoso: la red solo puede aceptar uno de los dos)
  const id=u=>u.txid+':'+u.vout;const outVb=toVb||31;const us=[...utxos].sort((a,b)=>id(a)===must?-1:id(b)===must?1:b.value>a.value?1:b.value<a.value?-1:0);
  const fee=(nIn,nOut)=>BigInt(Math.ceil(feeRate*(vbytes(nIn,0)+outVb+31*(nOut-1))));
  if(amount<0n){const tot=us.reduce((s,u)=>s+u.value,0n);const f=fee(us.length,1);const v=tot-f;if(v<DUST)throw new Error('funds');return {ins:us,send:v,fee:f,change:0n};}
  let sum=0n;const ins=[];
  for(const u of us){ins.push(u);sum+=u.value;
    const f2=fee(ins.length,2);if(sum>=amount+f2&&sum-amount-f2>=DUST)return {ins,send:amount,fee:f2,change:sum-amount-f2};
    const f1=fee(ins.length,1);if(sum>=amount+f1)return {ins,send:amount,fee:sum-amount,change:0n};}
  throw new Error('funds');
}
/* El servidor dice cuánto vale cada entrada. Si mintiera, la comisión real sería otra: se baja la transacción original y se comprueba acá. */
function btcInputOk(u,rawHex,pub){
  const tx=W.btc.Transaction.fromRaw(unhex(rawHex),{allowUnknownInputs:true,allowUnknownOutputs:true,disableScriptCheck:true,allowLegacyWitnessUtxo:true});
  if(tx.id!==u.txid||u.vout>=tx.outputsLength)return false;const o=tx.getOutput(u.vout);
  return o.amount===u.value&&hex(o.script)===hex(W.btc.p2wpkh(pub,W.btc.NETWORK).script);
}
function buildBtc(plan,to,changeAddr,keyFor){
  const N=W.btc.NETWORK;const tx=new W.btc.Transaction({allowUnknownOutputs:false});
  for(const u of plan.ins){const k=keyFor(u.chain,u.i);tx.addInput({txid:u.txid,index:u.vout,sequence:0xfffffffd,witnessUtxo:{script:W.btc.p2wpkh(k.publicKey,N).script,amount:u.value}});}
  tx.addOutputAddress(to,plan.send,N);
  if(plan.change>0n)tx.addOutputAddress(changeAddr,plan.change,N);
  plan.ins.forEach((u,idx)=>{const k=keyFor(u.chain,u.i);tx.signIdx(k.privateKey,idx);k.wipePrivateData();});
  tx.finalize();return {hex:tx.hex,txid:tx.id,vsize:tx.vsize};
}
function btcValid(a){try{W.btc.Address(W.btc.NETWORK).decode(String(a).trim());return true;}catch(_){return false;}}
/* "1.500" o "1,500": puede ser mil quinientos o uno y medio. Con plata no se adivina: se pide de nuevo. */
const ambNum=s=>/^[1-9]\d{0,2}([.,]\d{3})+$/.test(String(s||'').replace(/\s/g,''));
function parseUnits(s,dec){
  s=String(s||'').trim().replace(/\s/g,'');if(s.includes(',')&&!s.includes('.'))s=s.replace(',','.');
  if(!/^\d*\.?\d*$/.test(s)||s===''||s==='.')throw new Error('amount');
  let [a,b='']=s.split('.');if(b.length>dec)throw new Error('decimals');
  return BigInt((a||'0')+b.padEnd(dec,'0'));
}
function formatUnits(v,dec,max){v=BigInt(v);const neg=v<0n;if(neg)v=-v;const s=v.toString().padStart(dec+1,'0');let a=s.slice(0,s.length-dec),b=s.slice(s.length-dec);if(max!=null&&b.length>max)b=b.slice(0,max);b=b.replace(/0+$/,'');return (neg?'-':'')+a+(b?'.'+b:'');}
window.VQWcore={solAta,solMsg,solIns,signSol,solDec,onCurve,trxDec,trxAddr,trxRaw,signTrx,trxData,rlp,checksum,evmAddrFromPub,isEvmAddr,signEvm,deriveAll,btcAddr,planBtc,btcInputOk,buildBtc,btcValid,parseUnits,formatUnits,vbytes,hex,unhex};

/* ================= interfaz ================= */
const vqt=document.getElementById('vqt');if(!vqt)return;
const T=JSON.parse(vqt.textContent);
const $=id=>document.getElementById(id);
const S=crypto.subtle;
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const lang=document.documentElement.lang+'-u-nu-latn';
function msg(el,t,cls){const e=$(el);if(!e)return;e.textContent=t||'';e.className='ok'+(cls?' '+cls:'');}
const IDKEY='vq-id-v1',WKEY='vq-billetera-v1';
async function copyBtn(b,txt){try{await navigator.clipboard.writeText(txt);const o=b.textContent;b.textContent=T.copied;setTimeout(()=>b.textContent=o,1500);}catch(_){}}
for(const q of document.querySelectorAll('[data-qr]')){try{q.innerHTML=VQR.svg(VQR.encode(q.dataset.qr,'M'),4);}catch(_){q.remove();}}
for(const b of document.querySelectorAll('[data-cp]'))b.onclick=()=>copyBtn(b,b.dataset.cp);

const NETS={
  polygon:{id:137,name:'Polygon',nat:'POL',type:2,minTip:30000000000n,exp:'https://polygonscan.com',usdt:'0xc2132D05D31c914a87C6611C10748AEb04B58e8F',ud:6,
    rpc:['https://polygon.drpc.org','https://polygon.gateway.tenderly.co','https://1rpc.io/matic']},
  bsc:{id:56,name:'BNB Smart Chain',nat:'BNB',type:0,exp:'https://bscscan.com',usdt:'0x55d398326f99059fF775485246999027B3197955',ud:18,
    rpc:['https://bsc-dataseed.bnbchain.org','https://bsc.drpc.org','https://1rpc.io/bnb']},
  arbitrum:{id:42161,name:'Arbitrum One',nat:'ETH',type:2,exp:'https://arbiscan.io',usdt:'0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9',ud:6,
    rpc:['https://arb1.arbitrum.io/rpc','https://arbitrum.drpc.org','https://1rpc.io/arb']},
  ethereum:{id:1,name:'Ethereum',nat:'ETH',type:2,exp:'https://etherscan.io',usdt:'0xdAC17F958D2ee523a2206206994597C13D831ec7',ud:6,
    rpc:['https://eth.drpc.org','https://mainnet.gateway.tenderly.co','https://1rpc.io/eth']},
  tron:{kind:'trx',name:'TRON',nat:'TRX',nd:6,exp:'https://tronscan.org/#',rpc:['https://api.trongrid.io','https://tron-mainnet.gateway.tatum.io']},
  solana:{kind:'sol',name:'Solana',nat:'SOL',nd:9,exp:'https://explorer.solana.com',rpc:['https://solana.api.onfinality.io/public','https://api.mainnet-beta.solana.com','https://solana-mainnet.gateway.tatum.io','https://solana-rpc.publicnode.com']}
};
const kindOf=n=>n==='btc'?'btc':NETS[n].kind||'evm';
const addrOf=n=>({evm:Wd.evm,sol:Wd.sol,trx:Wd.trx})[kindOf(n)];
const netOn=n=>!Wd.hide[n]&&(n==='btc'||!!addrOf(n));
const BTC_APIS={mempool:['https://mempool.space/api','https://mempool.space'],blockstream:['https://blockstream.info/api','https://blockstream.info']};
/* Contratos comprobados el 22 dic 2026. En fuente del emisor o de la red: USDT, USDC, LINK, UNI, PEPE, DAI (sky-ecosystem y Polygon) y las
   versiones de BNB Chain (bnb-chain/bcfusion). SHIB: Etherscan y listas públicas (Uniswap y Aave o Polygon). En BNB Chain, USDT y USDC son la versión de Binance, no del emisor. leg = versión vieja puenteada:
   no se ofrece para recibir, solo se muestra si alguien la mandó. */
const TK=(coin,net,ca,dec,x)=>Object.assign({k:coin.toLowerCase()+'-'+net,coin,net,sym:coin,tok:true,ca,dec,px:coin},x||{});
const ASSETS=[
  {k:'btc',coin:'BTC',net:'btc',sym:'BTC',dec:8,px:'BTC'},
  {k:'eth',coin:'ETH',net:'ethereum',sym:'ETH',dec:18,px:'ETH'},{k:'eth-arbitrum',coin:'ETH',net:'arbitrum',sym:'ETH',dec:18,px:'ETH'},
  ...['polygon','bsc','arbitrum','ethereum'].map(n=>TK('USDT',n,NETS[n].usdt,NETS[n].ud)),
  TK('USDT','tron','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',6),TK('USDT','solana','Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB',6),
  {k:'pol',coin:'POL',net:'polygon',sym:'POL',dec:18,px:'POL'},
  TK('USDC','polygon','0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359',6),TK('USDC','bsc','0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d',18),
  TK('USDC','arbitrum','0xaf88d065e77c8cC2239327C5EDb3A432268e5831',6),TK('USDC','ethereum','0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',6),TK('USDC','solana','EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',6),
  TK('USDC','polygon','0x2791Bca1f2de4661ED88A30C99A7a9449Aa84174',6,{k:'usdce-polygon',sym:'USDC.e',leg:true}),
  TK('USDC','arbitrum','0xFF970A61A04b1cA14834A43f5dE4533eBDDB5CC8',6,{k:'usdce-arbitrum',sym:'USDC.e',leg:true}),
  {k:'bnb',coin:'BNB',net:'bsc',sym:'BNB',dec:18,px:'BNB'},
  {k:'sol',coin:'SOL',net:'solana',sym:'SOL',dec:9,px:'SOL'},{k:'trx',coin:'TRX',net:'tron',sym:'TRX',dec:6,px:'TRX'},
  TK('LINK','ethereum','0x514910771AF9Ca656af840dff83E8264EcF986CA',18),TK('LINK','arbitrum','0xf97f4df75117a78c1A5a0DBb814Af92458539FB4',18),
  TK('DAI','polygon','0x8f3Cf7ad23Cd3CaDbD9735AFf958023239c6A063',18),TK('DAI','arbitrum','0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1',18),TK('DAI','ethereum','0x6B175474E89094C44Da98b954EedeAC495271d0F',18),
  TK('UNI','ethereum','0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984',18),
  TK('SHIB','ethereum','0x95aD61b0a150d79219dCF64E1E6Cc01f0B64C4cE',18),
  TK('PEPE','ethereum','0x6982508145454Ce325dDbE47a25d4ec3d2311933',18)
];
/* moneda → nombre, color e inicial del ícono propio. La primera red de cada moneda en ASSETS es la recomendada. */
const COINS={BTC:['Bitcoin','#c9781a','₿'],ETH:['Ethereum','#5a6bb8','Ξ'],USDT:['Tether · '+T.w.usd,'#2b8a6b','$T'],POL:['Polygon','#7446c9','POL'],USDC:['USD Coin · '+T.w.usd,'#2f6fbd','$C'],BNB:['BNB','#a8820e','BNB'],SOL:['Solana','#6d4bd8','SOL'],TRX:['TRON','#b8242c','TRX'],LINK:['Chainlink','#3355c4','LNK'],DAI:['Dai · '+T.w.usd,'#b97a12','$D'],UNI:['Uniswap','#b83a78','UNI'],SHIB:['Shiba Inu','#c04a24','SHB'],PEPE:['Pepe','#3f8436','PEP'],VQ:[T.w.vqn,'#7a5a06','VQ']};
/* Cripto VQ: si /js/cripto-vq.json trae la dirección del token, se suma su red y su saldo */
const VQNETS={sepolia:{id:11155111,name:'Sepolia',nat:'ETH',type:2,exp:'https://sepolia.etherscan.io',rpc:['https://sepolia.drpc.org','https://sepolia.gateway.tenderly.co','https://1rpc.io/sepolia']},
  basesep:{id:84532,name:'Base Sepolia',nat:'ETH',type:2,exp:'https://sepolia.basescan.org',rpc:['https://sepolia.base.org','https://base-sepolia.drpc.org']},
  amoy:{id:80002,name:'Polygon Amoy',nat:'POL',type:2,minTip:30000000000n,exp:'https://amoy.polygonscan.com',rpc:['https://polygon-amoy.drpc.org','https://polygon-amoy.gateway.tenderly.co']}};
async function loadVQ(){
  try{const r=await fetch('/js/cripto-vq.json',{cache:'no-store'});if(!r.ok)return;const j=await r.json();
    const vl=document.getElementById('vqlink');if(vl)vl.hidden=false;
    const tok=String(j.token||'').trim();if(!/^0x[0-9a-fA-F]{40}$/.test(tok))return;
    let net=j.red;
    if(VQNETS[net]){const N=Object.assign({},VQNETS[net]);if(j.chainId)N.id=+j.chainId;if(j.explorador)N.exp=String(j.explorador).replace(/\/$/,'');N.test=j.testnet!==false;N.ud=+j.decimales||18;NETS[net]=N;if(!NET_ORDER.includes(net))NET_ORDER.push(net);}
    else if(!NETS[net])return;
    ASSETS.push({k:'vq',coin:'VQ',net,sym:j.simbolo||'VQ',tok:true,dec:+j.decimales||18,ca:tok,vq:true});
  }catch(_){}
}
const NET_ORDER=['btc','polygon','bsc','arbitrum','ethereum','tron','solana'];
const netName=n=>n==='btc'?'Bitcoin':NETS[n].name;

let rec=null,Wd=null,bal={},btcScan=null,prices={},chg={},busy=false,cur=ASSETS[0];
function loadW(){try{Wd=JSON.parse(localStorage.getItem(WKEY)||'null');}catch(_){Wd=null;}
  if(!Wd||Wd.v!==1)Wd={v:1};Wd.rpc=Wd.rpc||{};Wd.hide=Wd.hide||{};Wd.sent=Wd.sent||[];Wd.btcApi=Wd.btcApi||'mempool';}
function saveW(){try{localStorage.setItem(WKEY,JSON.stringify(Wd));}catch(_){}}
const b64u=u=>btoa(String.fromCharCode(...u)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
function loadRec(){try{rec=JSON.parse(localStorage.getItem(IDKEY)||'null');}catch(_){rec=null;}if(rec&&!rec.pub)rec=null;}

/* ---------- contraseña / identidad ---------- */
async function pwKey(pw,salt,it){const b=await S.importKey('raw',enc.encode(pw),'PBKDF2',false,['deriveKey']);return S.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:it},b,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);}
function askPw(err){return new Promise(res=>{const d=$('dlg');$('pw1').value='';$('dlg-m').textContent=err||'';d.showModal();$('pw1').focus();
  $('dlg-f').onsubmit=e=>{e.preventDefault();d.close();const v=$('pw1').value;$('pw1').value='';res(v);};$('dlg-x').onclick=()=>{d.close();res(null);};d.oncancel=()=>res(null);});}
async function getE(){
  loadRec();if(!rec)throw new Error(T.e_noid);
  if(!rec.locked)return ub64(rec.e);
  let err='';for(;;){const pw=await askPw(err);if(pw===null)return null;
    try{const k=await pwKey(pw,ub64(rec.salt),+rec.it||600000);return new Uint8Array(await S.decrypt({name:'AES-GCM',iv:ub64(rec.iv)},k,ub64(rec.ct)));}catch(_){err=T.pw_wrong;}}
}
async function ensurePublic(all){
  // quien ya usaba la billetera no tiene guardadas las direcciones de Solana y TRON: sin contraseña se suman solas; con contraseña, cuando toca «Activar»
  if(!all&&Wd.pub===rec.pub&&Wd.xbtc&&Wd.evm&&Wd.zbtc&&((Wd.sol&&Wd.trx)||rec.locked))return true;
  const E=await getE();if(!E)return false;
  const d=await deriveAll(E);E.fill(0);d.root.wipePrivateData();d.solPriv.fill(0);
  Object.assign(Wd,{pub:rec.pub,sol:d.sol,trx:d.trx,xbtc:d.xbtc,zbtc:d.zbtc,evm:d.evm,used:(Wd.xbtc===d.xbtc&&Wd.used)||{0:-1,1:-1}});saveW();return true;
}
async function withKeys(fn){
  const E=await getE();if(!E)return null;
  const d=await deriveAll(E);E.fill(0);
  if(d.xbtc!==Wd.xbtc||d.evm!==Wd.evm||(Wd.sol&&d.sol!==Wd.sol)||(Wd.trx&&d.trx!==Wd.trx)){d.root.wipePrivateData();d.solPriv.fill(0);throw new Error(T.e_mismatch);}
  try{return await fn(d.root,d.solPriv);}finally{d.root.wipePrivateData();d.solPriv.fill(0);}
}

/* ---------- protección: palabras anotadas y contraseña ----------
   Para mandar o recibir hace falta que la llave esté cifrada con contraseña y que las 24 palabras estén anotadas.
   La llave sin cifrar se borra solo después de comprobar que la copia cifrada se abre con esa contraseña. */
let verified=false,protNext=null,pq=[],hideT=null,pE=null;
async function protE(){if(!pE)pE=await getE();return pE&&pE.slice();} // la contraseña se pide una sola vez en estos pasos
const dropE=()=>{if(pE)pE.fill(0);pE=null;};
const pick=n=>{const a=new Uint32Array(1);const lim=Math.floor(4294967296/n)*n;do crypto.getRandomValues(a);while(a[0]>=lim);return a[0]%n;};
/* devuelve '' si sirve, o el motivo */
function pwBad(p){
  if(p.length<10)return T.s.pw_short;
  const c=p.toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g,'');
  if(new Set(c).size<5||/^[\d\s.\/-]+$/.test(c))return T.s.pw_weak;
  let q=c.replace(/veriquaes|billetera|wallet|bitcoin|contrasena|password|passwort|motdepasse|senha|clave|secret[oa]?|qwert[yz]u?i?o?p?|azerty|asdfg?h?j?k?l?|abcdef?|admin|iloveyou|tequiero|teamo|0?123456?7?8?9?0?|1234|(19|20)\d\d/g,'');
  const al=String((rec&&rec.alias)||'').toLowerCase().trim();if(al.length>2)q=q.split(al).join('');
  return q.replace(/[^\p{L}\p{N}]/gu,'').length<5?T.s.pw_weak:'';
}
async function sealRec(E,pw){
  const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12)),it=600000;
  const ct=new Uint8Array(await S.encrypt({name:'AES-GCM',iv},await pwKey(pw,salt,it),E));
  const box={kdf:'PBKDF2-SHA256',it,salt:b64u(salt),iv:b64u(iv),ct:b64u(ct)};
  const prev=localStorage.getItem(IDKEY),now=JSON.parse(prev||'null');
  if(!now||now.pub!==rec.pub||now.locked)throw new Error(T.e_mismatch);
  const open=async o=>hex(new Uint8Array(await S.decrypt({name:'AES-GCM',iv:ub64(o.iv)},await pwKey(pw,ub64(o.salt),o.it),ub64(o.ct))))===hex(E);
  if(hex(ub64(now.e))!==hex(E)||!await open(box))throw new Error(T.s.e_seal);
  const n=Object.assign({},now,box,{locked:true,backed:true});delete n.e;
  localStorage.setItem(IDKEY,JSON.stringify(n));
  let good=false;try{good=await open(JSON.parse(localStorage.getItem(IDKEY)));}catch(_){}
  if(!good){localStorage.setItem(IDKEY,prev);throw new Error(T.s.e_seal);}
  loadRec();
}
/* Las direcciones guardadas en el navegador se vuelven a calcular con tu llave una vez por visita, antes de mostrarlas para cobrar. */
async function verifyAddrs(E){
  E=E||await getE();if(!E)return false;const d=await deriveAll(E);E.fill(0);d.root.wipePrivateData();d.solPriv.fill(0);
  const same=['evm','sol','trx','xbtc'].every(k=>!Wd[k]||Wd[k]===d[k]);
  Object.assign(Wd,{pub:rec.pub,sol:d.sol,trx:d.trx,xbtc:d.xbtc,zbtc:d.zbtc,evm:d.evm});if(!same){Wd.used={0:-1,1:-1};bal={};btcScan=null;}
  saveW();verified=true;$('actw').hidden=true;$('cz').textContent=Wd.zbtc;$('cevm').textContent=Wd.evm;
  if(!same){$('badadr').hidden=false;refresh();}
  return true;
}
/* entrar a Recibir o Enviar */
async function enter(v,then){
  loadRec();if(!rec)return location.reload();
  if(!rec.locked||(v==='recv'&&!rec.backed)){protNext=()=>enter(v,then);trail.push(view);show('prot');return;}
  if(v==='recv'&&!verified){try{if(!await verifyAddrs())return;}catch(e){msg('gm',e.message,'bad');return;}}
  go(v);if(then)then();
}
function protStep(n){for(const i of [1,2,3])$('pr-'+i).hidden=i!==n;$('prst').textContent=T.s.step.replace('{n}',n).replace('{t}',rec.locked?2:3);if(n!==1)hideWords();if(WIN)scrollTo(0,0);}
function hideWords(){clearTimeout(hideT);$('prw').innerHTML='';$('prw').hidden=true;$('prsee').hidden=false;$('prnext').hidden=true;$('prhave').hidden=false;}
async function seeWords(){
  let E;try{E=await protE();}catch(e){msg('prm1',e.message,'bad');return;}if(!E)return;
  $('prw').innerHTML=W.entropyToMnemonic(E).split(' ').map((w,i)=>`<li><span>${i+1}</span>${esc(w)}</li>`).join('');E.fill(0);
  $('prw').hidden=false;$('prsee').hidden=true;$('prhave').hidden=true;$('prnext').hidden=false;msg('prm1','');clearTimeout(hideT);hideT=setTimeout(hideWords,300000);
}
function askWords(){
  pq=[];while(pq.length<3){const n=pick(24);if(!pq.includes(n))pq.push(n);}pq.sort((a,b)=>a-b);
  $('prq').innerHTML=pq.map((n,i)=>`<label class="l" for="prq${i}">${esc(T.s.word.replace('{n}',n+1))}</label><input class="fld mono" id="prq${i}" dir="ltr" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false">`).join('');
  msg('prm2','');protStep(2);$('prq0').focus();
}
async function checkWords(e){
  e.preventDefault();let E;try{E=await protE();}catch(x){msg('prm2',x.message,'bad');return;}if(!E)return;
  const ws=W.entropyToMnemonic(E).split(' ');
  // las 4 primeras letras alcanzan para reconocer una palabra de la lista
  const ok=pq.every((n,i)=>{const v=$('prq'+i).value.trim().toLowerCase();return v===ws[n]||(v.length>=4&&ws[n].startsWith(v));});
  if(!ok){E.fill(0);msg('prm2',T.s.q_bad,'bad');return;}
  for(let i=0;i<3;i++)$('prq'+i).value='';
  if(rec.locked){const now=JSON.parse(localStorage.getItem(IDKEY)||'null');if(!now||now.pub!==rec.pub)return location.reload();now.backed=true;localStorage.setItem(IDKEY,JSON.stringify(now));loadRec();try{await verifyAddrs(E);}catch(_){}protDone();return;}
  E.fill(0);msg('prm3','');protStep(3);$('prp1').focus();
}
async function setPw(e){
  e.preventDefault();const p=$('prp1').value;const bad=pwBad(p)||(p!==$('prp2').value?T.s.pw_diff:'')||(!$('prok').checked?T.s.pw_tick:'');
  if(bad){msg('prm3',bad,'bad');return;}
  $('prgo').disabled=true;msg('prm3',T.s.sealing);
  try{loadRec();if(!rec.locked){const E=ub64(rec.e);await sealRec(E,p);await verifyAddrs(E);}$('prp1').value=$('prp2').value='';$('prok').checked=false;protDone();}
  catch(x){msg('prm3',x.message||T.s.e_seal,'bad');}finally{$('prgo').disabled=false;}
}
function protDone(){persist();protBanner();view=trail.pop()||'home';const f=protNext;protNext=null;if(f)f();else{show(view);}}
/* le pide al navegador que no borre lo guardado cuando falta espacio */
function persist(){try{if(navigator.storage&&navigator.storage.persist)navigator.storage.persist().catch(()=>{});}catch(_){}}
function protBanner(){const l=rec&&rec.locked,b=rec&&rec.backed;$('nobk').hidden=!!(l&&b);$('nbh').textContent=l?T.s.nb_h:T.s.pr_h;$('nbp').textContent=l?T.s.nb_p:T.s.pr_p;$('nbb').textContent=l?T.s.nb_b:T.s.pr_b;}

/* ---------- red ---------- */
/* st = código de respuesta; sin st = no hubo respuesta (corte o demora): en ese caso no se sabe si el servidor llegó a recibir el pedido */
async function getJSON(url,opt){
  const c=new AbortController(),t=setTimeout(()=>c.abort(),20000);let r,b;
  try{r=await fetch(url,Object.assign({cache:'no-store',referrerPolicy:'no-referrer',credentials:'omit',signal:c.signal},opt||{}));b=await r.text();}
  catch(_){throw new Error(T.s.net);}finally{clearTimeout(t);}
  if(!r.ok)throw Object.assign(new Error((b||r.statusText||('HTTP '+r.status)).slice(0,200)),{st:r.status});
  return {text:async()=>b,json:async()=>JSON.parse(b)};
}
function btcBases(){const a=Wd.btcApi==='blockstream'?['blockstream','mempool']:['mempool','blockstream'];return a.map(k=>BTC_APIS[k]);}
async function btcGet(path,asText){let last;for(const [b] of btcBases()){try{const r=await getJSON(b+path);return asText?await r.text():await r.json();}catch(e){last=e;}}throw last||new Error('net');}
function rpcs(n){const c=(Wd.rpc[n]||'').trim();return c?[c,...NETS[n].rpc]:NETS[n].rpc;}
let rid=1;
async function rpc1(u,method,params){
  const r=await getJSON(u,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:rid++,method,params:params||[]})});
  const j=await r.json();if(j.error)throw Object.assign(new Error(String(j.error.message||'rpc').slice(0,200)),{rpcErr:true});return j.result;
}
const LIM=/rate.?limit|too many|free (tier|plan)|quota|temporar(y|ily)|timed? ?out|api.?key|personal token|internal error|unavailable/i;
async function rpc(n,method,params){
  let last;for(const u of rpcs(n)){try{return await rpc1(u,method,params);}catch(e){last=e;if(e.rpcErr&&!LIM.test(e.message)&&(n!=='solana'||/could not find account/i.test(e.message)))throw e;}}
  throw last||new Error('net');
}
/* ---------- mandar sin pagar dos veces ----------
   push() manda la MISMA transacción firmada a los servidores. Devuelve 'ok' (alguno la aceptó o ya la tenía) o 'unk' (no se sabe).
   Tira error solo si todos contestaron que no. El número de envío siempre se calcula acá: nunca se usa el que dice el servidor. */
const DUP=/already (known|imported|in (block ?chain|(the )?mempool)|been processed|exists)|known transaction|txn-already|DUP_TRANSACTION/i;
async function push(n,s){
  let err=null,amb=false;const urls=n==='btc'?btcBases().map(x=>x[0]):rpcs(n);
  for(const u of urls){try{
      if(n==='btc')await getJSON(u+'/tx',{method:'POST',body:s.raw});
      else if(kindOf(n)==='trx'){const r=await (await getJSON(u.replace(/\/$/,'')+'/wallet/broadcasthex',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({transaction:s.raw})})).json();
        if(!r||!r.result&&!DUP.test(r.code||''))throw Object.assign(new Error(tronErr(r||{})),{rpcErr:true});}
      else if(kindOf(n)==='sol')await rpc1(u,'sendTransaction',[s.raw,{encoding:'base64',preflightCommitment:'confirmed'}]);
      else await rpc1(u,'eth_sendRawTransaction',[s.raw]);
      return 'ok';
    }catch(e){if(DUP.test(e.message))return 'ok';if(!e.rpcErr&&!(e.st>=400&&e.st<500))amb=true;else err=e;}}
  if(amb||/nonce too low|missingorspent|missing inputs|blockhash not found/i.test(err&&err.message||'')){const f=await lookup(n,s).catch(()=>'unk');if(f==='ok'||f==='fail')return f;if(amb)return 'unk';}
  throw err||new Error('net');
}
/* ¿está en la red? 'ok' | 'fail' (entró pero falló) | 'no' (ya no puede entrar) | 'unk' */
async function lookup(n,s){
  const id=s.txid,k=kindOf(n);
  if(k==='btc'){for(const [b] of btcBases())try{const j=await (await getJSON(b+'/tx/'+id)).json();if(j&&j.txid===id)return 'ok';}catch(_){}return 'unk';}
  if(k==='sol'){const v=(await rpc(n,'getSignatureStatuses',[[id],{searchTransactionHistory:true}])).value[0];if(v)return v.err?'fail':'ok';
    return s.lvb&&await rpc(n,'getBlockHeight',[{commitment:'finalized'}])>s.lvb+20?'no':'unk';}
  if(k==='trx'){const r=await tron('gettransactionbyid',{value:id});if(r&&r.txID===id)return r.ret&&r.ret[0]&&r.ret[0].contractRet&&r.ret[0].contractRet!=='SUCCESS'?'fail':'ok';return s.exp&&Date.now()>s.exp+90000?'no':'unk';}
  const rc=await rpc(n,'eth_getTransactionReceipt',[id]);if(rc)return rc.status==='0x0'?'fail':'ok';
  return await rpc(n,'eth_getTransactionByHash',[id])?'ok':'unk';
}
/* envíos anteriores de esta red cuyo resultado no se conoce */
async function settle(n){
  const L=Wd.sent.filter(x=>x.st==='unk'&&(ASSETS.find(a=>a.k===x.k)||{}).net===n);
  for(const x of L){const r=await lookup(n,x).catch(()=>'unk');if(r!=='unk'){x.st=r;saveW();}}
  return L.filter(x=>x.st==='unk');
}
async function tron(path,body){let last;for(const u of rpcs('tron')){try{
    const j=await (await getJSON(u.replace(/\/$/,'')+'/wallet/'+path,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(Object.assign({visible:true},body||{}))})).json();
    if(!j||typeof j!=='object'||j.Error||j.error)throw new Error(String((j&&(j.Error||j.error))||'tron').slice(0,200));return j;}catch(e){last=e;}}throw last||new Error('net');}
const tronErr=j=>{try{return new TextDecoder().decode(unhex(j.message||''))||j.code||'TRON';}catch(_){return String(j.message||j.code||'TRON');}};
const pad32=a=>a.toLowerCase().replace(/^0x/,'').padStart(64,'0');

/* ---------- saldos ---------- */
async function scanBtc(){
  const x=Wd.xbtc,out={addrs:[],utxos:[],total:0n,pend:0n,next:{0:0,1:0}};const GAP={0:10,1:5};
  for(const ch of [0,1]){
    let i=0,lastUsed=-1;const start=Math.min(Math.max(+((Wd.used||{})[ch]??-1)||0,-1),5000);
    while(i<=Math.max(start,lastUsed)+GAP[ch]){if(i>start+400)throw new Error(T.s.liar);
      const batch=[];for(let j=0;j<5;j++,i++)batch.push(i);
      const rs=await Promise.all(batch.map(async k=>{const a=btcAddr(x,ch,k);const s=await btcGet('/address/'+a);return {a,k,s};}));
      for(const {a,k,s} of rs){
        const c=s.chain_stats,m=s.mempool_stats;const n=c.tx_count+m.tx_count;
        if(n>0){lastUsed=Math.max(lastUsed,k);out.addrs.push({a,ch,k});
          out.total+=BigInt(c.funded_txo_sum-c.spent_txo_sum);out.pend+=BigInt(m.funded_txo_sum-m.spent_txo_sum);
          if(c.funded_txo_sum+m.funded_txo_sum>c.spent_txo_sum+m.spent_txo_sum){
            const us=await btcGet('/address/'+a+'/utxo');for(const u of us)out.utxos.push({txid:u.txid,vout:u.vout,value:BigInt(u.value),chain:ch,i:k,conf:!!(u.status&&u.status.confirmed)});}}
      }
    }
    out.next[ch]=lastUsed+1;Wd.used=Wd.used||{};Wd.used[ch]=lastUsed;
  }
  saveW();btcScan=out;return out;
}
async function evmBal(n){
  const a=Wd.evm;const ts=ASSETS.filter(x=>x.net===n&&x.tok);
  const [nat,...tk]=await Promise.all([rpc(n,'eth_getBalance',[a,'latest']),...ts.map(x=>rpc(n,'eth_call',[{to:x.ca,data:'0x70a08231'+pad32(a)},'latest']).catch(()=>null))]);
  // respuesta vacía o error = no se sabe (null), nunca cero
  const tok={};ts.forEach((x,i)=>{const v=tk[i];tok[x.k]=/^0x[0-9a-f]{64}/i.test(v||'')?BigInt(v.slice(0,66)):null;});
  return {nat:BigInt(nat),tok};
}
async function solBal(){
  const ts=ASSETS.filter(x=>x.net==='solana'&&x.tok),C={commitment:'confirmed'};
  const [nat,...tk]=await Promise.all([rpc('solana','getBalance',[Wd.sol,C]),...ts.map(x=>rpc('solana','getTokenAccountBalance',[solAta(Wd.sol,x.ca),C]).then(r=>BigInt(r.value.amount)).catch(e=>/could not find account/i.test(e.message)?0n:null))]);
  const tok={};ts.forEach((x,i)=>{tok[x.k]=tk[i];});return {nat:BigInt(nat.value),tok};
}
async function tronBal(){
  const ts=ASSETS.filter(x=>x.net==='tron'&&x.tok);
  const [ac,...tk]=await Promise.all([tron('getaccount',{address:Wd.trx}),...ts.map(x=>tron('triggerconstantcontract',{owner_address:Wd.trx,contract_address:x.ca,function_selector:'balanceOf(address)',parameter:trxWord(Wd.trx)}).catch(()=>null))]);
  // cuenta sin usar todavía = {} ; cualquier otra respuesta sin dirección no es confiable
  if(Object.keys(ac).length&&!ac.address)throw new Error('tron');
  const tok={};ts.forEach((x,i)=>{const r=tk[i],v=r&&r.result&&r.result.result&&r.constant_result&&r.constant_result[0];tok[x.k]=/^[0-9a-f]{64}$/i.test(v||'')?BigInt('0x'+v):null;});
  return {nat:BigInt(ac.balance||0),tok};
}
const netBal=n=>{const k=kindOf(n);return k==='btc'?scanBtc():k==='sol'?solBal():k==='trx'?tronBal():evmBal(n);};
async function loadPrices(){
  const q='/api/v3/ticker/24hr?type=MINI&symbols='+encodeURIComponent(JSON.stringify(['BTC','ETH','POL','BNB','SOL','TRX','LINK','UNI','SHIB','PEPE','USDC','DAI'].map(x=>x+'USDT')));
  for(const h of ['https://api.binance.com','https://data-api.binance.vision'])try{
    const j=await (await getJSON(h+q)).json();const p={USDT:1},c={};
    for(const x of j){const k=x.symbol.slice(0,-4),v=+x.lastPrice,o=+x.openPrice;if(v>0){p[k]=v;if(o>0)c[k]=(v/o-1)*100;}}
    prices=p;chg=c;return;}catch(_){}
  prices={USDT:1};chg={};
}
const nf=(v,max)=>{const n=Number(v);return Number.isFinite(n)?n.toLocaleString(lang,{maximumFractionDigits:max}):String(v);};
const usd=v=>(v>0&&v<0.01?'< US$ ':'≈ US$ ')+Math.max(Number(v),v>0?0.01:0).toLocaleString(lang,{minimumFractionDigits:2,maximumFractionDigits:2});
function amountOf(a){const b=bal[a.net];if(!b||b.err)return null;if(a.net==='btc')return b.total+b.pend;return a.tok?(b.tok[a.k]??null):b.nat;}
function visibleNets(){return NET_ORDER.filter(netOn);}
async function refresh(){
  if(busy)return;busy=true;$('rf').disabled=true;msg('balm',T.loading);
  const jobs=visibleNets().map(async n=>{try{bal[n]=await netBal(n);}catch(e){bal[n]={err:e.message||'net'};}renderBal();});
  await Promise.all([...jobs,loadPrices().then(renderBal)]);
  busy=false;$('rf').disabled=false;
  const bad=visibleNets().filter(n=>bal[n]&&bal[n].err);
  msg('balm',bad.length?T.e_some.replace('{n}',bad.map(netName).join(', ')):T.updated.replace('{t}',new Date().toLocaleTimeString(lang,{timeStyle:'short'})),bad.length?'bad':'');
  if(view==='coin')renderCoin();if(view==='send')savail();
}
const isTest=a=>!!(NETS[a.net]&&NETS[a.net].test);
const coinAssets=c=>ASSETS.filter(a=>a.coin===c&&netOn(a.net));
const coins=()=>[...new Set(ASSETS.filter(a=>netOn(a.net)).map(a=>a.coin))];
const icon=c=>{const [,col,t]=COINS[c]||['','#7a5a06',c.slice(0,3)];return `<span class="ci" style="--c:${col}" aria-hidden="true">${esc(t)}</span>`;};
const coinName=c=>(COINS[c]||[c])[0];
/* suma de una moneda en todas sus redes. miss = redes que no contestaron; wait = todavía consultando */
function coinSum(c){let sum=0,miss=[],wait=false,known=0;
  for(const a of coinAssets(c)){const v=amountOf(a);if(v!=null){sum+=Number(formatUnits(v,a.dec));known++;}else if(!bal[a.net])wait=true;else if(!a.leg||!bal[a.net].err)miss.push(netName(a.net));}
  return {sum,miss,wait,known,usd:prices[c]!=null&&known?sum*prices[c]:null};}
const dp=v=>v>=1000?2:v>=1?4:8;
function coinRow(c,attr){const q=coinSum(c),A=coinAssets(c),t=isTest(A[0]);
  const val=q.known&&(q.sum>0||!q.miss.length&&!q.wait)?nf(q.sum,dp(q.sum)):q.wait?'…':'—';
  let sub;if(t)sub=q.miss.length?T.w.nores:T.w.noval;else if(q.miss.length)sub=q.sum>0?T.w.part:T.w.nores;else if(q.wait)sub='';else sub=q.usd!=null?usd(q.usd):q.sum>0?T.w.nopx:'';
  const p=prices[c],ch=chg[c];
  const left=t?esc(T.tag_test):p!=null&&c!=='USDT'?`US$ ${esc(p.toLocaleString(lang,{maximumFractionDigits:p>=1?2:8}))}${ch!=null&&Math.abs(ch)>=0.05?` <span class="${ch>0?'up':'dn'}">${ch>0?'+':'−'}${esc(Math.abs(ch).toLocaleString(lang,{maximumFractionDigits:1}))}%</span>`:''}`:esc(coinName(c));
  return `<li><button class="wr" type="button" ${attr}="${esc(c)}">${icon(c)}<span><b>${esc(c)}</b><small>${left}</small></span><span class="r"><b class="num">${esc(val)}</b><small class="num${q.miss.length?' bad':''}">${esc(sub)}</small></span></button></li>`;}
function renderBal(){
  let tot=0,any=false,part=false,wait=false;const cs=coins(),real=cs.filter(c=>!isTest(coinAssets(c)[0])),test=cs.filter(c=>isTest(coinAssets(c)[0]));
  for(const c of real){const q=coinSum(c);if(q.usd!=null){tot+=q.usd;any=true;}if(q.wait)wait=true;if(q.miss.length||(q.sum>0&&prices[c]==null))part=true;}
  $('bals').innerHTML=real.map(c=>coinRow(c,'data-c')).join('');$('balt').innerHTML=test.map(c=>coinRow(c,'data-c')).join('');$('testw').hidden=!test.length;
  $('total').textContent=!any?(wait?'…':'—'):(part||wait?T.w.atleast+' ':'')+usd(tot);
}
function renderCoin(){
  const c=cur.coin,q=coinSum(c);$('cic').innerHTML=icon(c);$('cam').textContent=(q.known&&(q.sum>0||!q.miss.length&&!q.wait)?nf(q.sum,8):q.wait?'…':'—')+' '+c;
  $('cus').textContent=isTest(cur)?T.tag_test:q.miss.length?T.w.part:q.usd!=null?usd(q.usd):q.known?T.w.nopx:'';
  $('cnl').innerHTML=coinAssets(c).filter(a=>!a.leg||amountOf(a)>0n).map(a=>{const v=amountOf(a);return `<li><div class="wr" style="grid-template-columns:1fr auto"><span><b>${esc(netName(a.net))}${a.leg?' · '+esc(a.sym):''}</b><small>${esc(a.leg?T.w.leg:T.w.hint[a.net]||T['tag_'+a.net]||T.tag_test)}</small></span><span class="r"><b class="num">${v==null?(bal[a.net]?'—':'…'):esc(nf(formatUnits(v,a.dec),8))}</b>${v==null&&bal[a.net]?`<small class="bad">${esc(T.w.nores)}</small>`:''}</span></div></li>`;}).join('');
  $('c-send').disabled=q.known>0&&q.sum===0&&!q.miss.length;
}

/* ---------- recibir ---------- */
function recvAddr(a){if(a.net==='btc'){const i=btcScan?btcScan.next[0]:Math.max(+((Wd.used||{})[0]??-1)+1,0);return {addr:btcAddr(Wd.xbtc,0,i),uri:'bitcoin:'+btcAddr(Wd.xbtc,0,i),path:"m/84'/0'/0'/0/"+i};}
  const d=addrOf(a.net);return {addr:d,uri:d};}
const netAlias=n=>T.w.alias[n]||netName(n);
function netList(el,list,on){$(el).innerHTML=list.map(a=>`<button type="button" data-k="${esc(a.k)}" aria-pressed="${a===cur}"><b>${esc(netName(a.net))}${a.leg?' · '+esc(a.sym):''}</b><small>${esc(on(a))}</small></button>`).join('');}
const recvList=()=>coinAssets(cur.coin).filter(a=>!a.leg);
function shareMsg(a,r){return (isTest(a)?T.w.msgt:a.net==='btc'?T.w.msgb:kindOf(a.net)!=='evm'?T.w.msgo:T.w.msg).split('{a}').join(a.sym).split('{n}').join(netName(a.net)).replace('{al}',netAlias(a.net)).replace('{d}',r.addr);}
function renderRecv(){
  const a=cur,r=recvAddr(a),L=recvList();
  $('rnet').textContent=netName(a.net);$('rals').textContent=T.w.alias[a.net]?T.w.aka.replace('{al}',T.w.alias[a.net]):'';
  $('rrec').hidden=a!==L[0]||L.length<2;$('rchg').hidden=L.length<2;$('rnl').hidden=true;$('rchg').setAttribute('aria-expanded','false');
  netList('rnl',L,x=>(x===L[0]?T.w.rec+' · ':'')+(T.w.hint[x.net]||T.tag_test));
  $('raddr').innerHTML=(r.addr.match(/.{1,4}/g)||[]).map(x=>`<i>${esc(x)}</i>`).join('');
  try{$('rqr').innerHTML=VQR.svg(VQR.encode(r.uri,'M'),4);}catch(_){$('rqr').innerHTML='';}
  $('rwarn').textContent=(isTest(a)?T.w.wt:a.net==='btc'?T.w.wb:kindOf(a.net)!=='evm'?T.w.wo:T.w.we).split('{a}').join(a.sym).split('{n}').join(netName(a.net));
  $('rnote').textContent=a.net==='btc'?T.recv_btc:a.tok&&!isTest(a)?T.recv_tok.split('USDT').join(a.sym).replace('{g}',NETS[a.net].nat).replace('{n}',netName(a.net))+(a.net==='tron'?' '+T.w.trxfee:''):a.net==='tron'?T.w.trxnew:'';
}

/* ---------- enviar ---------- */
let pending=null;
function savail(){const a=cur,v=amountOf(a);$('savail').textContent=v==null?(bal[a.net]?T.w.nores:''):T.avail.replace('{v}',nf(formatUnits(v,a.dec),8)+' '+a.sym);}
function renderSendInfo(){
  const a=cur,L=coinAssets(a.coin).filter(x=>!x.leg||amountOf(x)>0n);savail();
  $('snet').textContent=netName(a.net)+(a.leg?' · '+a.sym:'');$('schg').hidden=L.length<2;$('snl').hidden=true;$('schg').setAttribute('aria-expanded','false');
  netList('snl',L,x=>{const v=amountOf(x);return v==null?T.w.nores:T.avail.replace('{v}',nf(formatUnits(v,x.dec),8)+' '+x.sym);});
  $('sfeew').hidden=a.net!=='btc';$('sto').placeholder=({btc:'bc1q…',evm:'0x…',trx:'T…',sol:T.w.solph})[kindOf(a.net)];
  $('snote').textContent=a.net==='btc'?'':(a.tok?T.send_tok.replace(/\{g\}/g,NETS[a.net].nat).replace('{n}',netName(a.net)):'');
  $('srev').hidden=true;$('sform').hidden=false;pending=null;
}
/* red equivocada: se reconoce el formato de la dirección y se dice cuál es */
function addrKind(t){return isEvmAddr(t)?'evm':trxDec(t)?'trx':btcValid(t)?'btc':solDec(t)?'sol':'';}
function wrongNet(t,k){const g=addrKind(t);return g&&g!==k?T.w.x_net.replace('{d}',T.w.kn[g]).replace('{n}',T.w.kn[k]):'';}
async function btcFeeRates(){
  try{const f=await btcGet('/v1/fees/recommended');return {fast:f.fastestFee,mid:f.halfHourFee,slow:Math.max(f.hourFee,f.minimumFee||1)};}
  catch(_){const f=await btcGet('/fee-estimates');return {fast:Math.ceil(f['1']||f['2']),mid:Math.ceil(f['3']||f['6']),slow:Math.max(1,Math.ceil(f['144']||f['25']||1))};}
}
async function evmFees(n){
  const N=NETS[n];
  if(N.type===0){const gp=BigInt(await rpc(n,'eth_gasPrice'));return {type:0,gasPrice:gp,per:gp};}
  const [blk,tipH]=await Promise.all([rpc(n,'eth_getBlockByNumber',['latest',false]),rpc(n,'eth_maxPriorityFeePerGas').catch(()=>null)]);
  const base=BigInt(blk.baseFeePerGas||'0x0');let tip=tipH?BigInt(tipH):(n==='ethereum'?1000000000n:0n);
  if(N.minTip&&tip<N.minTip)tip=N.minTip;
  const max=base*2n+tip;return {type:2,maxFeePerGas:max,maxPriorityFeePerGas:tip,per:max,est:base+tip};
}
const natTxt=(v,n)=>nf(formatUnits(v,NETS[n].nd),8)+' '+NETS[n].nat+(prices[NETS[n].nat]?' · '+usd(Number(formatUnits(v,NETS[n].nd))*prices[NETS[n].nat]):'');
function takeTok(a,b,amt,all){const tb=b.tok[a.k];if(tb==null)throw new Error(T.w.nores);const v=all?tb:amt;if(v<=0n||v>tb)throw new Error(T.e_funds);return v;}
async function planSol(a,to,amt,all){
  const C={commitment:'confirmed'},n='solana';const b=await solBal();bal[n]=b;
  const info=async x=>{const r=await rpc(n,'getAccountInfo',[x,{encoding:'base64',dataSlice:{offset:0,length:0},commitment:'confirmed'}]);if(!r||!('value' in r))throw new Error(T.w.nores);return r.value;};
  const ti=await info(to);if(ti&&ti.owner!==SYS)throw new Error(T.w.e_solpda);
  const rent=BigInt(await rpc(n,'getMinimumBalanceForRentExemption',[0]));
  let fee=5000n+BigInt(Math.ceil((a.tok?SOL_CU.tok:SOL_CU.nat)*SOL_PRICE/1e6)),send,note='';const S={from:Wd.sol,to};
  if(a.tok){send=takeTok(a,b,amt,all);const at=await info(solAta(to,a.ca));S.mint=a.ca;S.dec=a.dec;S.newAta=!at;
    if(!at){fee+=BigInt(await rpc(n,'getMinimumBalanceForRentExemption',[165]));note=T.w.solnew.replace('{a}',a.sym);}
    if(b.nat<fee||(b.nat>fee&&b.nat-fee<rent))throw new Error(T.w.e_gas2.replace('{g}','SOL').replace('{v}',nf(formatUnits(fee+rent,9),6)));}
  else{send=all?b.nat-fee:amt;if(send<=0n)throw new Error(T.e_funds);if(send+fee>b.nat)throw new Error(T.e_funds_gas.replace('{g}','SOL'));
    const left=b.nat-send-fee;if(left>0n&&left<rent)throw new Error(T.w.e_solleft.replace('{v}',nf(formatUnits(rent,9),6)));
    if(!ti&&send<rent)throw new Error(T.w.e_solmin.replace('{v}',nf(formatUnits(rent,9),6)));}
  S.amount=send;return {a,to,send,sol:S,feeN:fee,feeTxt:natTxt(fee,n)+note};
}
async function planTrx(a,to,amt,all){
  const n='tron';const [b,pr,rs,dst]=await Promise.all([tronBal(),tron('getchainparameters'),tron('getaccountresource',{address:Wd.trx}),tron('getaccount',{address:to})]);bal[n]=b;
  const K={};for(const x of pr.chainParameter||[])K[x.key]=BigInt(x.value||0);const need=k=>{if(K[k]==null)throw new Error(T.w.nores);return K[k];};
  const fresh=!dst.address,S={from:Wd.trx,to};let send,cost=0n,max=0n,note='';
  if(!fresh&&dst.type==='Contract')throw new Error(T.w.e_trxcon);
  if(a.tok){
    send=takeTok(a,b,amt,all);S.ca=a.ca;
    const r=await tron('triggerconstantcontract',{owner_address:Wd.trx,contract_address:a.ca,function_selector:'transfer(address,uint256)',parameter:trxData(to,send).slice(8)});
    if(!r.result||!r.result.result||!(r.energy_used>0)||(r.transaction&&r.transaction.ret&&r.transaction.ret[0]&&r.transaction.ret[0].ret==='FAILED'))throw new Error(T.w.nores);
    const en=BigInt(r.energy_used),have=BigInt(Math.max(0,(rs.EnergyLimit||0)-(rs.EnergyUsed||0))),ef=need('getEnergyFee');
    const enM=en*13n/10n;cost=(en>have?en-have:0n)*ef;max=(enM>have?enM-have:0n)*ef;S.feeLimit=enM*ef;
  }else{send=all?b.nat:amt;if(fresh){cost=max=need('getCreateNewAccountFeeInSystemContract');note=T.w.trxact;}}
  const size=BigInt(trxRaw(Object.assign({amount:send},S),{id:'00'.repeat(32),ts:Date.now()}).length+69+66),bf=need('getTransactionFee');
  const free=BigInt(Math.max((rs.freeNetLimit||0)-(rs.freeNetUsed||0),(rs.NetLimit||0)-(rs.NetUsed||0),0));
  const bw=!a.tok&&fresh?need('getCreateAccountFee'):free>=size?0n:size*bf;cost+=bw;max+=bw;
  if(a.tok){if(max>b.nat)throw new Error(T.w.e_gas2.replace('{g}','TRX').replace('{v}',nf(formatUnits(max,6),2)));}
  else{if(all)send=b.nat-max;if(send<=0n)throw new Error(T.e_funds);if(send+max>b.nat)throw new Error(T.e_funds_gas.replace('{g}','TRX'));}
  S.amount=send;return {a,to,send,trx:S,feeN:max,feeTxt:(cost?'~'+natTxt(cost,n):T.w.free)+(max>cost?' ('+T.w.max.replace('{v}',nf(formatUnits(max,6),2)+' TRX')+')':'')+note};
}
/* Solana puede descartar una transacción: se reenvía la misma (no se puede cobrar dos veces) hasta verla confirmada */
async function pushSol(s){
  let r=await push('solana',s);if(r==='fail')return r;
  for(let i=0;i<10;i++){await new Promise(z=>setTimeout(z,2500));
    try{const v=(await rpc('solana','getSignatureStatuses',[[s.txid]])).value[0];if(v){if(v.err)return 'fail';if(/confirmed|finalized/.test(v.confirmationStatus||''))return 'ok';}}catch(_){}
    rpc('solana','sendTransaction',[s.raw,{encoding:'base64',skipPreflight:true}]).catch(()=>{});}
  return 'unk';
}
/* cuánto se acepta pagar de comisión como máximo, para que un servidor que miente no pueda quemar la plata en comisiones */
const FEECAP={polygon:10n*10n**18n,bsc:2n*10n**16n,arbitrum:5n*10n**15n,ethereum:5n*10n**16n,tron:150n*10n**6n,solana:2n*10n**7n,btc:300000n};
const RATECAP=500;
const exact=(v,dec)=>{const [a,b]=formatUnits(v,dec).split('.');return BigInt(a).toLocaleString(lang)+(b?((1.1).toLocaleString(lang).match(/[^\d]/)||['.'])[0]+b:'');};
const addrHtml=a=>a.length<16?esc(a):`<b class="ahl">${esc(a.slice(0,6))}</b>${esc(a.slice(6,-6))}<b class="ahl">${esc(a.slice(-6))}</b>`;
async function review(e){
  e.preventDefault();if(busy)return;
  const a=cur;const to=$('sto').value.trim();const all=$('smax').checked;
  msg('sm','');$('srev').hidden=true;pending=null;
  try{
    const wn=wrongNet(to,kindOf(a.net));if(wn)throw new Error(wn);
    if(a.net==='btc'){if(!btcValid(to))throw new Error(T.e_addr_btc);}
    else{const kd=kindOf(a.net);if(kd==='evm'?!isEvmAddr(to):kd==='trx'?!trxDec(to):!solDec(to))throw new Error(kd==='evm'?T.e_addr_evm:kd==='trx'?T.w.e_trx:T.w.e_sol);
      if(kd==='evm'?to.toLowerCase()===Wd.evm.toLowerCase():to===addrOf(a.net))throw new Error(T.e_self);
      if(kd==='sol'&&!onCurve(solDec(to)))throw new Error(T.w.e_solpda);
      if(ASSETS.some(x=>x.ca&&x.ca.toLowerCase()===to.toLowerCase()))throw new Error(T.e_contract);}
    let amt=-1n;if(!all){try{if(ambNum($('samt').value))throw 1;amt=parseUnits($('samt').value,a.dec);}catch(e){throw new Error(e===1?T.e_amb:T.e_amount);}if(amt<=0n)throw new Error(T.e_amount);}
    busy=true;$('sgo').disabled=true;msg('sm',T.preparing);
    let P;const unk=(await settle(a.net))[0];const wait=()=>new Error(T.s.wait.replace('{a}',unk.amt+' '+(ASSETS.find(x=>x.k===unk.k)||a).sym).replace('{to}',unk.to));
    if(unk&&['sol','trx'].includes(kindOf(a.net)))throw wait();
    if(a.net==='btc'){
      const sc=await scanBtc();const rates=await btcFeeRates();const rate=+(rates[$('sfee').value]||rates.mid);
      if(!(rate>=1&&rate<=RATECAP))throw new Error(T.s.feecap);
      const must=unk&&unk.inp&&sc.utxos.some(u=>u.txid+':'+u.vout===unk.inp)?unk.inp:null;if(unk&&!must){if(Date.now()-unk.t<864e5)throw wait();unk.st='no';saveW();}
      if(!sc.utxos.length)throw new Error(T.e_funds);
      const outVb=/^bc1p/i.test(to)?43:/^bc1q/i.test(to)&&to.length>50?43:/^3/.test(to)?32:/^1/.test(to)?34:31;
      let plan;try{plan=planBtc(sc.utxos,amt,rate,outVb,must);}catch(_){throw new Error(T.e_funds);}
      if(plan.send<546n&&!/^bc1/i.test(to))throw new Error(T.e_dust);if(plan.send<DUST)throw new Error(T.e_dust);
      for(const u of plan.ins){const pub=W.HDKey.fromExtendedKey(Wd.xbtc).deriveChild(u.chain).deriveChild(u.i).publicKey;let good=false,got=false;
        for(const [b] of btcBases())try{const t=(await (await getJSON(b+'/tx/'+u.txid+'/hex')).text()).trim();got=true;if(btcInputOk(u,t,pub)){good=true;break;}}catch(_){}
        if(!good)throw new Error(got?T.s.liar:T.w.nores);}
      P={a,to,send:plan.send,fee:plan.fee,feeN:plan.fee,feeTxt:nf(formatUnits(plan.fee,8),8)+' BTC ('+rate+' sat/vB)',plan,rate,changeIdx:sc.next[1]};
    }else if(kindOf(a.net)==='sol')P=await planSol(a,to,amt,all);
    else if(kindOf(a.net)==='trx')P=await planTrx(a,to,amt,all);
    else{
      const n=a.net,N=NETS[n];const b=await evmBal(n);bal[n]=b;
      const fees=await evmFees(n);let nonce=BigInt(await rpc(n,'eth_getTransactionCount',[Wd.evm,'pending']));
      if(unk&&unk.nonce!=null&&nonce>BigInt(unk.nonce)){if(BigInt(await rpc(n,'eth_getTransactionCount',[Wd.evm,'latest']))<=BigInt(unk.nonce))nonce=BigInt(unk.nonce);} // mismo número: la red acepta uno solo de los dos
      let txTo,value,data,sendAmt;
      if(a.tok){const tb=b.tok[a.k];if(tb==null)throw new Error(T.w.nores);sendAmt=all?tb:amt;if(sendAmt<=0n||sendAmt>tb)throw new Error(T.e_funds);
        txTo=a.ca;value=0n;data='0xa9059cbb'+pad32(to)+sendAmt.toString(16).padStart(64,'0');}
      else{txTo=to;data='0x';value=all?0n:amt;sendAmt=amt;}
      const est=BigInt(await rpc(n,'eth_estimateGas',[{from:Wd.evm,to:txTo,value:'0x'+value.toString(16),data}]));
      const gas=a.tok?est*13n/10n:(n==='arbitrum'?est*13n/10n:est);
      const maxCost=gas*fees.per;
      if(!a.tok){if(all){sendAmt=b.nat-maxCost;if(sendAmt<=0n)throw new Error(T.e_gas.split('{g}').join(N.nat));value=sendAmt;}
        else if(sendAmt+maxCost>b.nat)throw new Error(T.e_funds_gas.replace('{g}',N.nat));}
      else if(maxCost>b.nat)throw new Error(T.e_gas.split('{g}').join(N.nat).replace('{n}',netName(n)));
      const tx=Object.assign({chainId:N.id,nonce,gas,to:txTo,value,data},fees.type===2?{type:2,maxFeePerGas:fees.maxFeePerGas,maxPriorityFeePerGas:fees.maxPriorityFeePerGas}:{type:0,gasPrice:fees.gasPrice});
      const typical=gas*(fees.est||fees.per);
      P={a,to,send:sendAmt,tx,feeN:maxCost,feeTxt:T.fee_upto.replace('{v}',nf(formatUnits(typical,18),8)+' '+N.nat).replace('{m}',nf(formatUnits(maxCost,18),8)+' '+N.nat)};
      if(prices[N.nat])P.feeTxt+=' · '+usd(Number(formatUnits(typical,18,10))*prices[N.nat]);
    }
    if(FEECAP[a.net]&&P.feeN>FEECAP[a.net])throw new Error(T.s.feecap);
    pending=P;
    $('rv-a').textContent=exact(P.send,a.dec)+' '+a.sym;$('rv-n').textContent=netName(a.net);
    const pu=prices[a.px]!=null&&!isTest(a);$('rv-u').textContent=isTest(a)?T.tag_test:pu?usd(Number(formatUnits(P.send,a.dec))*prices[a.px]):'';
    $('rv-new').hidden=Wd.sent.some(x=>x.to.toLowerCase()===P.to.toLowerCase());$('sok').checked=false;msg('sm2','');
    $('rv-to').innerHTML=addrHtml(P.to);{const c=x=>x.toLowerCase().replace(/^0x/,''),z=c(P.to);$('rv-look').hidden=!Wd.sent.some(x=>{const y=c(x.to);return y!==z&&y.slice(0,3)===z.slice(0,3)&&y.slice(-4)===z.slice(-4);});}$('rv-f').textContent=P.feeTxt;
    if(a.net==='btc'&&prices.BTC)$('rv-f').textContent+=' · '+usd(Number(formatUnits(P.fee,8))*prices.BTC);
    {const g=a.net==='btc'?'BTC':NETS[a.net].nat,gd=a.net==='btc'?8:NETS[a.net].nd||18;let big;
      if(!a.tok)big=P.feeN*10n>P.send;else{const x=prices[g],y=prices[a.px];big=x!=null&&y!=null&&Number(formatUnits(P.feeN,gd))*x*10>Number(formatUnits(P.send,a.dec))*y;}$('rv-big').hidden=!big||isTest(a);}
    $('sconf').textContent=T.s.b_sign;
    $('sform').hidden=true;$('srev').hidden=false;msg('sm','');
  }catch(err){msg('sm',err.message||String(err),'bad');}
  finally{busy=false;$('sgo').disabled=false;}
}
const txUrl=(n,id)=>n==='btc'?btcBases()[0][1]+'/tx/'+id:NETS[n].exp+(n==='tron'?'/transaction/':'/tx/')+id;
/* firma y devuelve {raw,txid,…}. No manda nada. */
async function signPending(P){
  return withKeys(async (root,solPriv)=>{
    let bh=null,blk=null;
    if(P.sol){const v=(await rpc('solana','getLatestBlockhash',[{commitment:'confirmed'}])).value;if(!solDec(v.blockhash))throw new Error(T.w.nores);bh=v;}
    if(P.trx){const b=await tron('getnowblock'),h=b.block_header&&b.block_header.raw_data;if(!/^[0-9a-f]{64}$/i.test(b.blockID||'')||!h||!h.timestamp)throw new Error(T.w.nores);
      // con un bloque de otra hora la transacción podría quedar guardada y valer mucho después
      if(Math.abs(h.timestamp-Date.now())>300000)throw new Error(T.s.clock);blk={id:b.blockID,ts:h.timestamp};}
    if(P.a.net==='btc'){const acct=root.derive("m/84'/0'/0'"),kids=[];const keyFor=(c,i)=>{const x=acct.deriveChild(c),k=x.deriveChild(i);x.wipePrivateData();kids.push(k);return k;};
      try{const b=buildBtc(P.plan,P.to,btcAddr(Wd.xbtc,1,P.changeIdx),keyFor);return {raw:b.hex,txid:b.txid,inp:P.plan.ins[0].txid+':'+P.plan.ins[0].vout};}finally{acct.wipePrivateData();for(const k of kids)k.wipePrivateData();}}
    if(P.sol){const s=signSol(P.sol,bh.blockhash,solPriv);return {raw:btoa(String.fromCharCode(...s.raw)),txid:s.id,lvb:+bh.lastValidBlockHeight||0};}
    if(P.trx){const k=root.derive("m/44'/195'/0'/0/0");try{if(trxAddr(k.publicKey)!==Wd.trx)throw new Error(T.e_mismatch);const s=signTrx(P.trx,blk,k.privateKey);return {raw:s.hex,txid:s.id,exp:blk.ts+600000};}finally{k.wipePrivateData();}}
    const k=root.derive("m/44'/60'/0'/0/0");try{if(evmAddrFromPub(k.publicKey)!==Wd.evm)throw new Error(T.e_mismatch);const s=signEvm(P.tx,k.privateKey);return {raw:s.raw,txid:s.hash,nonce:String(P.tx.nonce)};}finally{k.wipePrivateData();}
  });
}
async function confirmSend(){
  if(!pending||busy)return;if(!$('sok').checked){msg('sm2',T.e_check,'bad');return;}
  busy=true;$('sconf').disabled=$('scan').disabled=true;const P=pending,n=P.a.net;
  try{
    // si ya se firmó y no se supo qué pasó, se vuelve a mandar exactamente lo mismo: no se puede cobrar dos veces
    if(!P.signed){msg('sm2',T.signing);const s=await signPending(P);if(!s){msg('sm2','');return;}
      const {raw,...pub}=s;P.signed=s;P.ent=Object.assign({k:P.a.k,url:txUrl(n,s.txid),amt:formatUnits(P.send,P.a.dec),to:P.to,t:Date.now(),st:'unk'},pub);
      // se anota ANTES de mandar: si se corta la luz, queda registrado
      Wd.sent.unshift(P.ent);Wd.sent=Wd.sent.slice(0,100);if(n==='btc'){Wd.used=Wd.used||{0:-1,1:-1};if(P.plan.change>0n)Wd.used[1]=Math.max(+Wd.used[1],P.changeIdx);}saveW();}
    msg('sm2',T.sending);let r;
    try{r=await(P.sol?pushSol:s=>push(n,s))(P.signed);}catch(e){P.ent.st='no';saveW();P.signed=null;throw e;}
    P.ent.st=r;saveW();
    if(r==='fail'){P.signed=null;pending=null;msg('sm2',T.s.failed,'bad');return;}
    if(r==='unk'){$('sconf').textContent=T.s.b_again;msg('sm2',T.s.unk,'bad');return;}
    const {txid,url}=P.ent;
    $('srev').hidden=true;pending=null;$('samt').value='';$('sto').value='';$('smax').checked=false;$('samt').disabled=false;$('sok').checked=false;
    const d=$('sdone');d.hidden=false;$('sdl').href=url;$('sdl').textContent=T.view_tx;$('sdid').textContent=txid;$('sdw').hidden=!(P.trx&&P.trx.ca);msg('sm2','');
    renderHist();setTimeout(refresh,4000);
  }catch(err){msg('sm2',(T.e_send+' '+(err.message||String(err))).trim(),'bad');}
  finally{busy=false;$('sconf').disabled=$('scan').disabled=false;}
}

/* ---------- movimientos ---------- */
async function renderHist(again){
  if(!again){const ns=[...new Set(Wd.sent.filter(x=>x.st==='unk').map(x=>(ASSETS.find(a=>a.k===x.k)||{}).net))].filter(Boolean);if(ns.length)Promise.all(ns.map(settle)).then(()=>{if(view==='hist')renderHist(true);});}
  const ul=$('hl');const items=[];
  for(const s of Wd.sent){const a=ASSETS.find(x=>x.k===s.k);if(!a)continue;
    items.push(`<li class="hr"><span class="hdir out">↑</span><span class="hw"><b>${esc(nf(s.amt,8))} ${esc(a.sym)}</b> <span class="note">${esc(netName(a.net))}</span><span class="note mono">${esc(T.to_l)} ${esc(s.to)}</span>${T.s.st[s.st]?`<span class="note bad">${esc(T.s.st[s.st])}</span>`:''}</span><span class="note">${esc(new Date(s.t).toLocaleString(lang,{dateStyle:'medium',timeStyle:'short'}))}</span><a class="btn" href="${esc(/^https:\/\//.test(s.url)?s.url:'#')}" target="_blank" rel="noopener noreferrer">${esc(T.view_tx)}</a></li>`);}
  ul.innerHTML=items.length?items.join(''):`<li class="empty">${esc(T.no_sent)}</li>`;
  const ex=$('hx');const links=[];
  for(const n of visibleNets()){
    if(n==='btc'){const addrs=btcScan?btcScan.addrs:[];const base=BTC_APIS[Wd.btcApi][1];
      const list=addrs.length?addrs:[{a:btcAddr(Wd.xbtc,0,0)}];
      for(const x of list.slice(0,6))links.push(`<a class="btn" href="${base}/address/${esc(x.a)}" target="_blank" rel="noopener noreferrer">Bitcoin · ${esc(x.a.slice(0,10))}…</a>`);}
    else links.push(`<a class="btn" href="${NETS[n].exp}/address/${esc(addrOf(n))}" target="_blank" rel="noopener noreferrer">${esc(netName(n))}</a>`);
  }
  ex.innerHTML=links.join('');
}

/* ---------- inicio ---------- */
let view='home',mode='recv',trail=[];
const TT={home:()=>T.w.title,pick:()=>mode==='recv'?T.w.pr:T.w.ps,coin:()=>cur.coin,recv:()=>T.w.recv.replace('{a}',cur.coin),send:()=>T.w.send.replace('{a}',cur.coin),hist:()=>T.w.hist,set:()=>T.w.set,prot:()=>T.s.pr_t};
function show(v){view=v;for(const p of ['home','pick','coin','recv','send','hist','set','prot'])$('p-'+p).hidden=p!==v;
  $('wtt').textContent=TT[v]();$('wback').hidden=v==='home';$('wgear').hidden=v!=='home';
  if(v==='home')renderBal();if(v!=='prot'){hideWords();dropE();}if(v==='prot'){msg('prm1','');hideWords();protStep(1);}msg('gm','');if(v==='pick'){$('pkq').value='';renderPick();}if(v==='coin')renderCoin();if(v==='recv')renderRecv();if(v==='hist')renderHist();
  if(v==='send'){renderSendInfo();$('sdone').hidden=true;msg('sm','');$('kitw').hidden=!cur.vq;}
  if(WIN)scrollTo(0,0);}
function go(v){trail.push(view);show(v);}
function back(){if(view==='send'&&!$('srev').hidden){$('srev').hidden=true;$('sform').hidden=false;pending=null;return;}if(view==='prot'){if(!$('pr-1').hidden)protNext=null;else{protStep(1);return;}}show(trail.pop()||'home');}
function renderPick(){const q=$('pkq').value.trim().toLowerCase();$('pkl').innerHTML=coins().filter(c=>!q||(c+' '+coinName(c)).toLowerCase().includes(q)).map(c=>coinRow(c,'data-c')).join('')||`<li class="empty">${esc(T.w.none)}</li>`;}
/* para recibir: la red recomendada. Para enviar: la red donde hay más saldo. */
function pickCoin(c,m){const L=coinAssets(c);cur=L.find(a=>!a.leg)||L[0];
  if(m==='send'){const f=L.filter(a=>amountOf(a)>0n).sort((x,y)=>Number(formatUnits(amountOf(y),y.dec))-Number(formatUnits(amountOf(x),x.dec)));if(f[0])cur=f[0];}}
/* La biblioteca de cifrado llegó incompleta (copia vieja del navegador o corte de internet): se avisa y se baja de nuevo. */
const libOK=()=>!!W&&['entropyToMnemonic','mnemonicToSeed','HDKey','btc','secp256k1','keccak_256','ed25519','base58','hmac','sha256','sha512'].every(k=>W[k]);
async function reloadLib(){
  try{for(const s of document.querySelectorAll('script[src*="/js/vendor/vq-wallet-lib"],script[src*="/js/billetera.js"]')){
    if(window.caches)for(const k of await caches.keys())await (await caches.open(k)).delete(s.src);
    await fetch(s.src,{cache:'reload'});}}catch(_){}
  location.reload();
}
async function supported(){if(!window.crypto||!crypto.subtle||!window.VQW||!window.fetch||typeof BigInt!=='function')return false;return true;}
async function start(){
  $('v-locked').hidden=true;
  let ok=false;try{ok=await ensurePublic();}catch(e){msg('lockm',e.message,'bad');}
  if(!ok){$('v-locked').hidden=false;return;}
  $('v-w').hidden=false;protBanner();if(rec.locked)persist();
  $('cz').textContent=Wd.zbtc;$('cevm').textContent=Wd.evm;$('actw').hidden=!!(Wd.sol&&Wd.trx);
  $('wgear').hidden=false;trail=[];show('home');setupKit();refresh();
  const db=$('donb');if(db&&!Wd.hide.polygon){db.hidden=false;db.onclick=()=>{cur=ASSETS.find(a=>a.k==='usdt-polygon');enter('send',()=>{$('sto').value=db.dataset.to;$('samt').focus();});$('wv').scrollIntoView({behavior:'smooth',block:'start'});};}
}
/* ---------- Kit de prueba: regalar VQ + un poco de ETH de prueba para comisiones (solo red de prueba) ---------- */
const KIT_VQ=10000n,KIT_GAS=3000000000000000n; // 10.000 VQ y 0,003 ETH de prueba
const KT={
 es:{h:'Regalar kit de prueba',p:'Mandale a un amigo 10.000 VQ de prueba y un poco de ETH de prueba para las comisiones, todo junto. Así puede usar el Mercado sin pedir nada en ninguna canilla. Es red de prueba: no es dinero real.',to:'Billetera del amigo (0x…)',go:'Preparar kit',sum:'Vas a mandar {v} VQ y {e} ETH de prueba a {to}. Comisión: hasta {f} ETH de prueba.',ok:'Firmar y regalar',cancel:'Cancelar',done:'¡Kit enviado! Le llegan en un minuto.',e_vq:'No tenés suficientes VQ de prueba.',e_eth:'No tenés suficiente ETH de prueba para el kit y las comisiones.'},
 en:{h:'Gift a test kit',p:'Send a friend 10,000 test VQ plus a little test ETH for fees, all at once. They can use the Market without visiting any faucet. Test network: not real money.',to:'Friend\u2019s wallet (0x…)',go:'Prepare kit',sum:'You will send {v} VQ and {e} test ETH to {to}. Fee: up to {f} test ETH.',ok:'Sign and gift',cancel:'Cancel',done:'Kit sent! It arrives in about a minute.',e_vq:'Not enough test VQ.',e_eth:'Not enough test ETH for the kit and the fees.'},
 fr:{h:'Offrir un kit de test',p:'Envoyez à un ami 10 000 VQ de test et un peu d\u2019ETH de test pour les frais, en une fois. Il pourra utiliser le Marché sans passer par un robinet. Réseau de test : ce n\u2019est pas de l\u2019argent réel.',to:'Portefeuille de l\u2019ami (0x…)',go:'Préparer le kit',sum:'Vous allez envoyer {v} VQ et {e} ETH de test à {to}. Frais : jusqu\u2019à {f} ETH de test.',ok:'Signer et offrir',cancel:'Annuler',done:'Kit envoyé ! Il arrive dans une minute environ.',e_vq:'Pas assez de VQ de test.',e_eth:'Pas assez d\u2019ETH de test pour le kit et les frais.'},
 pt:{h:'Presentear kit de teste',p:'Mande a um amigo 10.000 VQ de teste e um pouco de ETH de teste para as taxas, tudo junto. Assim ele usa o Mercado sem pedir nada em nenhuma torneira. É rede de teste: não é dinheiro real.',to:'Carteira do amigo (0x…)',go:'Preparar kit',sum:'Você vai mandar {v} VQ e {e} ETH de teste para {to}. Taxa: até {f} ETH de teste.',ok:'Assinar e presentear',cancel:'Cancelar',done:'Kit enviado! Chega em cerca de um minuto.',e_vq:'Você não tem VQ de teste suficiente.',e_eth:'Você não tem ETH de teste suficiente para o kit e as taxas.'},
 de:{h:'Test-Kit verschenken',p:'Schick einem Freund 10.000 Test-VQ und etwas Test-ETH für Gebühren, alles auf einmal. So kann er den Markt nutzen, ohne einen Faucet zu besuchen. Testnetz: kein echtes Geld.',to:'Wallet des Freundes (0x…)',go:'Kit vorbereiten',sum:'Du sendest {v} VQ und {e} Test-ETH an {to}. Gebühr: bis zu {f} Test-ETH.',ok:'Signieren und verschenken',cancel:'Abbrechen',done:'Kit gesendet! Es kommt in etwa einer Minute an.',e_vq:'Nicht genug Test-VQ.',e_eth:'Nicht genug Test-ETH für das Kit und die Gebühren.'},
 ar:{h:'إهداء حزمة تجريبية',p:'أرسل لصديق 10,000 VQ تجريبية وقليلًا من ETH التجريبي للرسوم، دفعة واحدة. هكذا يستخدم السوق دون طلب أي شيء من الصنابير. شبكة اختبار: ليست أموالًا حقيقية.',to:'محفظة الصديق (0x…)',go:'تجهيز الحزمة',sum:'سترسل {v} VQ و{e} ETH تجريبي إلى {to}. الرسوم: حتى {f} ETH تجريبي.',ok:'توقيع وإهداء',cancel:'إلغاء',done:'تم إرسال الحزمة! تصل خلال دقيقة تقريبًا.',e_vq:'لا تملك ما يكفي من VQ التجريبية.',e_eth:'لا تملك ما يكفي من ETH التجريبي للحزمة والرسوم.'}};
let kitP=null;
function setupKit(){
  const a=ASSETS.find(x=>x.vq);if(!a||!NETS[a.net]||!NETS[a.net].test||$('kit'))return;
  const L=KT[(document.documentElement.lang||'es').slice(0,2)]||KT.es;const n=a.net,N=NETS[n];
  const sec=document.createElement('section');sec.className='tool';sec.id='kit';
  sec.innerHTML=`<h2>🎁 ${esc(L.h)}</h2><p>${esc(L.p)}</p><label class="l" for="kto">${esc(L.to)}</label>
  <input class="fld mono" id="kto" dir="ltr" spellcheck="false" autocapitalize="off" placeholder="0x…">
  <div class="row"><button class="btn gold" type="button" id="kgo">${esc(L.go)}</button></div>
  <div id="krev" hidden><p class="warnb" id="ksum"></p><div class="row"><button class="btn gold" type="button" id="kok">${esc(L.ok)}</button><button class="btn" type="button" id="kcan">${esc(L.cancel)}</button></div></div>
  <p class="ok" id="km" role="status" aria-live="polite"></p>`;
  $('kitw').appendChild(sec);
  const vqAmt=KIT_VQ*10n**BigInt(a.dec);
  $('kto').oninput=()=>{$('krev').hidden=true;kitP=null;};
  $('kcan').onclick=()=>{$('krev').hidden=true;kitP=null;msg('km','');};
  $('kgo').onclick=async()=>{
    if(busy)return;msg('km','');$('krev').hidden=true;kitP=null;const to=$('kto').value.trim();
    try{
      if(!isEvmAddr(to))throw new Error(T.e_addr_evm);if(to.toLowerCase()===Wd.evm.toLowerCase())throw new Error(T.e_self);
      if(ASSETS.some(x=>x.ca&&x.ca.toLowerCase()===to.toLowerCase()))throw new Error(T.e_contract);
      busy=true;$('kgo').disabled=true;msg('km',T.preparing);
      const b=await evmBal(n);bal[n]=b;if(b.tok[a.k]==null)throw new Error(T.w.nores);if(b.tok[a.k]<vqAmt)throw new Error(L.e_vq);
      const fees=await evmFees(n);const nonce=BigInt(await rpc(n,'eth_getTransactionCount',[Wd.evm,'pending']));
      const data='0xa9059cbb'+pad32(to)+vqAmt.toString(16).padStart(64,'0');
      const est=BigInt(await rpc(n,'eth_estimateGas',[{from:Wd.evm,to:a.ca,value:'0x0',data}]));
      const g1=est*13n/10n,g2=21000n;const maxFee=(g1+g2)*fees.per;
      if(b.nat<KIT_GAS+maxFee)throw new Error(L.e_eth);
      const base={chainId:N.id,type:2,maxFeePerGas:fees.maxFeePerGas,maxPriorityFeePerGas:fees.maxPriorityFeePerGas};
      kitP={to,txs:[Object.assign({},base,{nonce,gas:g1,to:a.ca,value:0n,data}),Object.assign({},base,{nonce:nonce+1n,gas:g2,to,value:KIT_GAS,data:'0x'})]};
      $('ksum').textContent=L.sum.replace('{v}',nf(KIT_VQ.toString(),0)).replace('{e}',nf(formatUnits(KIT_GAS,18),6)).replace('{to}',to).replace('{f}',nf(formatUnits(maxFee,18),6));
      $('krev').hidden=false;msg('km','');
    }catch(e){msg('km',e.message||String(e),'bad');}
    finally{busy=false;$('kgo').disabled=false;}
  };
  $('kok').onclick=async()=>{
    if(!kitP||busy)return;const P=kitP;busy=true;$('kok').disabled=true;msg('km',T.signing);
    try{
      const raws=await withKeys(async root=>{const k=root.derive("m/44'/60'/0'/0/0");if(evmAddrFromPub(k.publicKey)!==Wd.evm)throw new Error(T.e_mismatch);
        const r=P.txs.map(t=>signEvm(t,k.privateKey));k.wipePrivateData();return r;});
      if(!raws){msg('km','');return;}
      msg('km',T.sending);
      for(let i=0;i<raws.length;i++){const id=raws[i].hash,ent={k:a.k,txid:id,url:N.exp+'/tx/'+id,amt:i?formatUnits(KIT_GAS,18):KIT_VQ.toString(),to:P.to,t:Date.now(),st:'unk'};if(i)ent.k='eth-'+n;
        Wd.sent.unshift(ent);saveW();try{ent.st=await push(n,{raw:raws[i].raw,txid:id});}catch(e){ent.st='no';saveW();throw e;}}
      Wd.sent=Wd.sent.slice(0,100);saveW();
      $('krev').hidden=true;kitP=null;$('kto').value='';msg('km',L.done);setTimeout(refresh,15000);
    }catch(e){msg('km',(T.e_send||'')+' '+(e.message||String(e)),'bad');}
    finally{busy=false;$('kok').disabled=false;}
  };
}
const WIN=location.hash==='#ventana'&&window.parent!==window;
if(WIN){document.documentElement.classList.add('vqw');$('wclose').hidden=false;const bye=()=>parent.postMessage('vq-billetera-cerrar',location.origin);$('wclose').onclick=bye;addEventListener('keydown',e=>{if(e.key==='Escape'&&!$('dlg').open){e.preventDefault();bye();}});}
/* Nunca adentro de una página ajena: podrían tapar los botones y hacerte firmar otra cosa */
const foreign=()=>{if(window.top===window)return false;try{return top.location.origin!==location.origin;}catch(_){return true;}};
/* El navegador solo deja conectar esta página con los servidores de esta lista (y los nodos propios que hayas puesto en Ajustes) */
function lockHosts(){
  const h=new Set(["'self'",'https://api.binance.com','https://data-api.binance.vision']);const add=u=>{try{h.add(new URL(u).origin);}catch(_){}};
  for(const N of [...Object.values(NETS),...Object.values(VQNETS)])N.rpc.forEach(add);for(const k in BTC_APIS)add(BTC_APIS[k][0]);
  for(const n in Wd.rpc)if(/^https:\/\//i.test(Wd.rpc[n]))add(Wd.rpc[n]);
  const m=document.createElement('meta');m.httpEquiv='Content-Security-Policy';m.content='connect-src '+[...h].join(' ');document.head.append(m);
}
(async()=>{
  if(foreign()){$('nosup').textContent=T.s.frame;$('nosup').hidden=false;return;}
  if(!libOK()){const n=$('nosup'),b=document.createElement('button');n.textContent=T.e_lib;b.type='button';b.className='btn gold';b.style.cssText='display:block;margin-top:12px';b.textContent=T.b_rel;b.onclick=reloadLib;n.append(b);n.hidden=false;return;}
  if(!await supported()){$('nosup').hidden=false;return;}
  loadW();lockHosts();await loadVQ();
  loadRec();if(!rec){$('v-noid').hidden=false;return;}
  if(Wd.pub&&Wd.pub!==rec.pub){Wd={v:1,rpc:Wd.rpc,hide:Wd.hide,sent:[],btcApi:Wd.btcApi};saveW();}
  $('retry').onclick=start;$('nbb').onclick=()=>{protNext=null;trail.push(view);show('prot');};$('prsee').onclick=seeWords;$('prnext').onclick=$('prhave').onclick=askWords;$('prback').onclick=()=>protStep(1);$('pr-2').onsubmit=checkWords;$('pr-3').onsubmit=setPw;$('badok').onclick=()=>{$('badadr').hidden=true;};
  // otra pestaña puso contraseña, cambió o borró la identidad
  addEventListener('storage',e=>{if(e.key!==IDKEY&&e.key!==null)return;const was=rec&&rec.pub;loadRec();if(!rec||rec.pub!==was)location.reload();else protBanner();});
  addEventListener('pagehide',()=>{hideWords();dropE();});
  $('rf').onclick=refresh;
  $('actb').onclick=async()=>{try{if(await ensurePublic(true))start();}catch(e){msg('balm',e.message,'bad');}};
  $('wback').onclick=back;$('wgear').onclick=()=>go('set');$('a-hist').onclick=()=>go('hist');
  $('a-recv').onclick=()=>{mode='recv';go('pick');};$('a-send').onclick=()=>{mode='send';go('pick');};
  $('c-recv').onclick=()=>{pickCoin(cur.coin,'recv');enter('recv');};$('c-send').onclick=()=>{pickCoin(cur.coin,'send');enter('send');};
  const onC=(el,f)=>{$(el).onclick=e=>{const b=e.target.closest('[data-c]');if(b)f(b.dataset.c);};};
  for(const el of ['bals','balt'])onC(el,c=>{pickCoin(c);go('coin');});onC('pkl',c=>{pickCoin(c,mode);enter(mode);});$('pkq').oninput=renderPick;
  for(const [b,l,f] of [['rchg','rnl',renderRecv],['schg','snl',renderSendInfo]]){$(b).onclick=()=>{$(l).hidden=!$(l).hidden;$(b).setAttribute('aria-expanded',String(!$(l).hidden));};
    $(l).onclick=e=>{const x=e.target.closest('[data-k]');if(x){cur=ASSETS.find(a=>a.k===x.dataset.k);f();}};}
  $('rcm').onclick=()=>copyBtn($('rcm'),shareMsg(cur,recvAddr(cur)));
  $('rshare').onclick=async()=>{const t=shareMsg(cur,recvAddr(cur));if(navigator.share){try{await navigator.share({text:t});return;}catch(e){if(e.name==='AbortError')return;}}copyBtn($('rshare'),t);};
  $('sto').oninput=$('samt').oninput=()=>{$('srev').hidden=true;pending=null;$('sdone').hidden=true;};
  $('smax').onchange=()=>{$('samt').disabled=$('smax').checked;if($('smax').checked)$('samt').value='';$('srev').hidden=true;pending=null;};
  $('sform').onsubmit=review;$('sconf').onclick=confirmSend;$('scan').onclick=back;
  const copy=copyBtn;
  $('rcp').onclick=()=>copy($('rcp'),recvAddr(cur).addr);
  $('czc').onclick=()=>copy($('czc'),Wd.zbtc);$('cevc').onclick=()=>copy($('cevc'),Wd.evm);
  // ajustes
  const nh=$('nets');nh.innerHTML=NET_ORDER.map(n=>`<label class="chk"><input type="checkbox" data-n="${n}"${Wd.hide[n]?'':' checked'}> <span>${esc(netName(n))}</span></label>`).join('');
  nh.onchange=e=>{const n=e.target.dataset.n;if(!n)return;if(e.target.checked)delete Wd.hide[n];else Wd.hide[n]=true;if(!visibleNets().length){delete Wd.hide[n];e.target.checked=true;}saveW();msg('setm',T.saved);if(Wd.xbtc)start();};
  $('bapi').value=Wd.btcApi;$('bapi').onchange=()=>{Wd.btcApi=$('bapi').value;saveW();msg('setm',T.saved);};
  $('rpcs').innerHTML=Object.keys(NETS).map(n=>`<label class="l" for="rpc-${n}">${esc(netName(n))}</label><input class="fld mono" id="rpc-${n}" dir="ltr" spellcheck="false" placeholder="${esc(NETS[n].rpc[0])}" value="${esc(Wd.rpc[n]||'')}">`).join('');
  $('rsave').onclick=()=>{for(const n of Object.keys(NETS)){const v=$('rpc-'+n).value.trim();if(v&&!/^https:\/\/[^\s]+$/i.test(v)){msg('setm',T.e_rpc,'bad');return;}if(v)Wd.rpc[n]=v;else delete Wd.rpc[n];}saveW();msg('setm',T.saved);setTimeout(()=>location.reload(),900);};
  $('wipe').onclick=()=>{if(!confirm(T.wipe_q))return;localStorage.removeItem(WKEY);location.reload();};
  start();
})();
})();
