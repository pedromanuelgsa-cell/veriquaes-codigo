/* VeriQuaes QR: codificador QR propio (modo byte, UTF-8), sin bibliotecas de terceros.
   Basado en la norma ISO/IEC 18004. Uso: VQR.encode(texto, 'M') -> {size, get(x,y)} */
(function(G){
'use strict';
const ECC={L:[-1,7,10,15,20,26,18,20,24,30,18,20,24,26,30,22,24,28,30,28,28,28,28,30,30,26,28,30,30,30,30,30,30,30,30,30,30,30,30,30,30],
 M:[-1,10,16,26,18,24,16,18,22,22,26,30,22,22,24,24,28,28,26,26,26,26,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28,28],
 Q:[-1,13,22,18,26,18,24,18,22,20,24,28,26,24,20,30,24,28,28,26,30,28,30,30,30,30,28,30,30,30,30,30,30,30,30,30,30,30,30,30,30],
 H:[-1,17,28,22,16,22,28,26,26,24,28,24,28,22,24,24,30,28,28,26,28,30,24,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30,30]};
const BLK={L:[-1,1,1,1,1,1,2,2,2,2,4,4,4,4,4,6,6,6,6,7,8,8,9,9,10,12,12,12,13,14,15,16,17,18,19,19,20,21,22,24,25],
 M:[-1,1,1,1,2,2,4,4,4,5,5,5,8,9,9,10,10,11,13,14,16,17,17,18,20,21,23,25,26,28,29,31,33,35,37,38,40,43,45,47,49],
 Q:[-1,1,1,2,2,4,4,6,6,8,8,8,10,12,16,12,17,16,18,21,20,23,23,25,27,29,34,34,35,38,40,43,45,48,51,53,56,59,62,65,68],
 H:[-1,1,1,2,4,4,4,5,6,8,8,11,11,16,16,18,16,19,21,25,25,25,34,30,32,35,37,40,42,45,48,51,54,57,60,63,66,70,74,77,81]};
const FMT={L:1,M:0,Q:3,H:2};
const bit=(x,i)=>((x>>>i)&1)!==0;
const rawModules=v=>{let r=(16*v+128)*v+64;if(v>=2){const n=Math.floor(v/7)+2;r-=(25*n-10)*n-55;if(v>=7)r-=36;}return r;};
const dataCodewords=(v,e)=>Math.floor(rawModules(v)/8)-ECC[e][v]*BLK[e][v];
const gmul=(x,y)=>{let z=0;for(let i=7;i>=0;i--){z=(z<<1)^((z>>>7)*0x11D);z^=((y>>>i)&1)*x;}return z&0xFF;};
const rsDiv=d=>{const r=new Array(d).fill(0);r[d-1]=1;let root=1;for(let i=0;i<d;i++){for(let j=0;j<r.length;j++){r[j]=gmul(r[j],root);if(j+1<r.length)r[j]^=r[j+1];}root=gmul(root,2);}return r;};
const rsRem=(data,div)=>{const r=div.map(()=>0);for(const b of data){const f=b^r.shift();r.push(0);div.forEach((c,i)=>{r[i]^=gmul(c,f);});}return r;};

function encode(text,ecl){
  ecl=ecl||'M';
  const bytes=Array.from(new TextEncoder().encode(text));
  let ver=1;
  for(;;ver++){if(ver>40)throw new Error('long');const cc=ver<=9?8:16;if(bytes.length<(1<<cc)&&4+cc+bytes.length*8<=dataCodewords(ver,ecl)*8)break;}
  const bb=[];const push=(v,n)=>{for(let i=n-1;i>=0;i--)bb.push((v>>>i)&1);};
  push(4,4);push(bytes.length,ver<=9?8:16);bytes.forEach(b=>push(b,8));
  const cap=dataCodewords(ver,ecl)*8;
  push(0,Math.min(4,cap-bb.length));push(0,(8-bb.length%8)%8);
  for(let p=0xEC;bb.length<cap;p^=0xEC^0x11)push(p,8);
  const data=[];for(let i=0;i<bb.length;i+=8){let v=0;for(let j=0;j<8;j++)v=(v<<1)|bb[i+j];data.push(v);}
  // bloques + corrección de errores, intercalados
  const nb=BLK[ecl][ver],el=ECC[ecl][ver],raw=Math.floor(rawModules(ver)/8),nShort=nb-raw%nb,shortLen=Math.floor(raw/nb);
  const blocks=[],div=rsDiv(el);
  for(let i=0,k=0;i<nb;i++){const dat=data.slice(k,k+shortLen-el+(i<nShort?0:1));k+=dat.length;const ecc=rsRem(dat,div);if(i<nShort)dat.push(0);blocks.push(dat.concat(ecc));}
  const all=[];for(let i=0;i<blocks[0].length;i++)blocks.forEach((b,j)=>{if(i!==shortLen-el||j>=nShort)all.push(b[i]);});
  // matriz
  const size=ver*4+17,M=[],F=[];for(let y=0;y<size;y++){M.push(new Array(size).fill(false));F.push(new Array(size).fill(false));}
  const setF=(x,y,d)=>{M[y][x]=d;F[y][x]=true;};
  for(let i=0;i<size;i++){setF(6,i,i%2===0);setF(i,6,i%2===0);}
  const finder=(x,y)=>{for(let dy=-4;dy<=4;dy++)for(let dx=-4;dx<=4;dx++){const d=Math.max(Math.abs(dx),Math.abs(dy)),xx=x+dx,yy=y+dy;if(xx>=0&&xx<size&&yy>=0&&yy<size)setF(xx,yy,d!==2&&d!==4);}};
  finder(3,3);finder(size-4,3);finder(3,size-4);
  const al=[];if(ver>1){const n=Math.floor(ver/7)+2,step=Math.floor((ver*8+n*3+5)/(n*4-4))*2;al.push(6);for(let p=size-7;al.length<n;p-=step)al.splice(1,0,p);}
  for(let i=0;i<al.length;i++)for(let j=0;j<al.length;j++){if((i===0&&j===0)||(i===0&&j===al.length-1)||(i===al.length-1&&j===0))continue;
    for(let dy=-2;dy<=2;dy++)for(let dx=-2;dx<=2;dx++)setF(al[i]+dx,al[j]+dy,Math.max(Math.abs(dx),Math.abs(dy))!==1);}
  const drawFormat=mask=>{const d=FMT[ecl]<<3|mask;let r=d;for(let i=0;i<10;i++)r=(r<<1)^((r>>>9)*0x537);const b=(d<<10|r)^0x5412;
    for(let i=0;i<=5;i++)setF(8,i,bit(b,i));setF(8,7,bit(b,6));setF(8,8,bit(b,7));setF(7,8,bit(b,8));for(let i=9;i<15;i++)setF(14-i,8,bit(b,i));
    for(let i=0;i<8;i++)setF(size-1-i,8,bit(b,i));for(let i=8;i<15;i++)setF(8,size-15+i,bit(b,i));setF(8,size-8,true);};
  drawFormat(0);
  if(ver>=7){let r=ver;for(let i=0;i<12;i++)r=(r<<1)^((r>>>11)*0x1F25);const b=ver<<12|r;for(let i=0;i<18;i++){const v=bit(b,i),a=size-11+i%3,c=Math.floor(i/3);setF(a,c,v);setF(c,a,v);}}
  // datos en zigzag
  let i=0;for(let right=size-1;right>=1;right-=2){if(right===6)right=5;for(let v=0;v<size;v++)for(let j=0;j<2;j++){const x=right-j,up=((right+1)&2)===0,y=up?size-1-v:v;
    if(!F[y][x]&&i<all.length*8){M[y][x]=bit(all[i>>>3],7-(i&7));i++;}}}
  const inv=(m,x,y)=>{switch(m){case 0:return(x+y)%2===0;case 1:return y%2===0;case 2:return x%3===0;case 3:return(x+y)%3===0;
    case 4:return(Math.floor(x/3)+Math.floor(y/2))%2===0;case 5:return x*y%2+x*y%3===0;case 6:return(x*y%2+x*y%3)%2===0;default:return((x+y)%2+x*y%3)%2===0;}};
  const applyMask=m=>{for(let y=0;y<size;y++)for(let x=0;x<size;x++)if(!F[y][x]&&inv(m,x,y))M[y][x]=!M[y][x];};
  const P1=[1,0,1,1,1,0,1,0,0,0,0],P2=[0,0,0,0,1,0,1,1,1,0,1];
  const penalty=()=>{let p=0,dark=0;const g=(x,y)=>M[y][x];
    for(let a=0;a<size;a++)for(const row of [true,false]){let run=1;for(let b=1;b<=size;b++){const same=b<size&&(row?g(b,a)===g(b-1,a):g(a,b)===g(a,b-1));if(same)run++;else{if(run>=5)p+=run-2;run=1;}}
      for(let b=0;b+11<=size;b++){let m1=true,m2=true;for(let k=0;k<11;k++){const v=(row?g(b+k,a):g(a,b+k))?1:0;if(v!==P1[k])m1=false;if(v!==P2[k])m2=false;}if(m1)p+=40;if(m2)p+=40;}}
    for(let y=0;y<size-1;y++)for(let x=0;x<size-1;x++){const c=g(x,y);if(c===g(x+1,y)&&c===g(x,y+1)&&c===g(x+1,y+1))p+=3;}
    for(let y=0;y<size;y++)for(let x=0;x<size;x++)if(g(x,y))dark++;
    const tot=size*size;p+=(Math.ceil(Math.abs(dark*20-tot*10)/tot)-1)*10;return p;};
  let best=0,bp=Infinity;for(let m=0;m<8;m++){applyMask(m);drawFormat(m);const p=penalty();if(p<bp){bp=p;best=m;}applyMask(m);}
  applyMask(best);drawFormat(best);
  return{size,version:ver,get:(x,y)=>x>=0&&y>=0&&x<size&&y<size&&M[y][x]};
}
function svg(q,border,fg,bg){border=border===undefined?4:border;const n=q.size+border*2;let d='';
  for(let y=0;y<q.size;y++)for(let x=0;x<q.size;x++)if(q.get(x,y))d+='M'+(x+border)+','+(y+border)+'h1v1h-1z';
  return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 '+n+' '+n+'" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="'+(bg||'#fff')+'"/><path d="'+d+'" fill="'+(fg||'#000')+'"/></svg>';}
function canvas(q,scale,border){border=border===undefined?4:border;const n=(q.size+border*2)*scale,c=document.createElement('canvas');c.width=c.height=n;const x=c.getContext('2d');
  x.fillStyle='#fff';x.fillRect(0,0,n,n);x.fillStyle='#000';for(let yy=0;yy<q.size;yy++)for(let xx=0;xx<q.size;xx++)if(q.get(xx,yy))x.fillRect((xx+border)*scale,(yy+border)*scale,scale,scale);return c;}
G.VQR={encode,svg,canvas};
})(typeof window!=='undefined'?window:globalThis);
