// Compara lo que entrega https://veriquaes.com con este repositorio. Node 18 o más, sin instalar nada.
// Uso: node verificar.mjs          los archivos publicados acá, más las páginas que los cargan
//      node verificar.mjs --todo   además, la huella de cada archivo del sitio (unos 480 pedidos)
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
const SITIO = process.env.SITIO || 'https://veriquaes.com', aca = p => new URL(p, import.meta.url);
const sha = b => createHash('sha256').update(b).digest('hex');
const lista = new Map((await readFile(aca('HUELLAS.txt'), 'utf8')).trim().split('\n').map(l => [l.slice(66), l.slice(0, 64)]));
const publicados = JSON.parse(await readFile(aca('publicados.json'), 'utf8'));
let mal = 0, bien = 0;
const no = (p, m) => { mal++; console.log('DISTINTO ', p, m || ''); };
for (const p of publicados.archivos) if (sha(await readFile(aca('sitio/' + p))) !== lista.get(p)) no('sitio/' + p, '(la copia de este repositorio no coincide con HUELLAS.txt)');
const url = p => '/' + p.replace(/(^|\/)index\.html$/, '$1').replace(/\.html$/, '');
const pedir = process.argv.includes('--todo') ? [...lista.keys()] : [...new Set([...publicados.archivos, ...publicados.paginas])];
const cola = pedir.filter(p => lista.has(p) && p !== '_headers');
await Promise.all(Array.from({ length: 6 }, async () => {
  for (let p; (p = cola.shift());) {
    try { const r = await fetch(SITIO + url(p), { cache: 'no-store' }); const b = Buffer.from(await r.arrayBuffer());
      if (r.status !== 200 && p !== '404.html') no(p, 'respuesta ' + r.status); else if (sha(b) !== lista.get(p)) no(p); else bien++; }
    catch (e) { no(p, String(e.cause?.code || e.message)); }
  }
}));
console.log(`${bien} archivos iguales, ${mal} con diferencias.`);
process.exit(mal ? 1 : 0);
