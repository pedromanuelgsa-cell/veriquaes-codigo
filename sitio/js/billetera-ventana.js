/* VeriQuaes: abre la Billetera en una ventana encima de la página. Toma los enlaces con data-vq-billetera y los enlaces comunes a la página de la Billetera.
   La billetera corre en su propia página (mismo sitio): esta página no ve llaves ni palabras. Si algo no se puede, el enlace navega como siempre. */
(function(){'use strict';
if(window.top!==window||window.crossOriginIsolated||typeof HTMLDialogElement!=='function')return;
const WP=/^\/(billetera|en\/wallet|fr\/portefeuille|pt\/carteira|de\/wallet|ar\/wallet)\/?$/;if(WP.test(location.pathname))return;
let d=null,f=null,from=null,pushed=false;
const css='.vqbw{border:1px solid #d4af37;border-radius:26px;padding:0;width:min(430px,94vw);height:min(760px,92vh);max-width:none;max-height:none;margin:auto;overflow:hidden;background:#0e1015}.vqbw::backdrop{background:rgba(0,0,0,.62)}.vqbw iframe{border:0;width:100%;height:100%;display:block}html[data-theme=light] .vqbw{background:#fff}@media(max-width:600px){.vqbw{width:100vw;height:100vh;height:100dvh;border:0;border-radius:0}}';
function close(){if(d&&d.open)d.close();}
function open(a){
  if(!d){const s=document.createElement('style');s.textContent=css;document.head.append(s);
    d=document.createElement('dialog');d.className='vqbw';f=document.createElement('iframe');d.append(f);document.body.append(d);
    d.addEventListener('click',e=>{if(e.target===d)close();});
    d.addEventListener('close',()=>{f.remove();document.documentElement.style.overflow='';if(pushed){pushed=false;history.back();}if(from)from.focus();});
    addEventListener('popstate',()=>{if(pushed){pushed=false;close();}});
    addEventListener('message',e=>{if(e.origin===location.origin&&f&&e.source===f.contentWindow&&e.data==='vq-billetera-cerrar')close();});}
  from=a;f=document.createElement('iframe');f.title=a.textContent.trim()||'Billetera VQ';f.src=new URL(a.href).pathname+'#ventana';f.allow='clipboard-write; web-share';d.replaceChildren(f);
  document.documentElement.style.overflow='hidden';d.showModal();history.pushState({vqb:1},'');pushed=true;f.focus();
}
document.addEventListener('click',e=>{const a=e.target.closest&&e.target.closest('a[href]');
  if(!a||a.target==='_blank'||a.hreflang||e.defaultPrevented||e.button||e.ctrlKey||e.metaKey||e.shiftKey)return;const u=new URL(a.href);if(u.origin!==location.origin||!WP.test(u.pathname)||(u.hash&&!('vqBilletera' in a.dataset)))return;
  e.preventDefault();open(a);});
})();
