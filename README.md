# VeriQuaes: el código que cuida tus claves y tus datos

Este es el código de las partes de [veriquaes.com](https://veriquaes.com) donde hay dinero, claves o cosas privadas: Billetera, Identidad, Correo, Nube, Enviar, Sello de tiempo, Escudo y el Puente para MetaTrader 5. No es el sitio completo. Las demás partes no están acá, y lo decimos para que nadie crea otra cosa.

*English: this repository holds the source of the parts of veriquaes.com that handle money, keys or private data. It is not the whole site. Run `node verificar.mjs` to check that the live site serves exactly these files.*

## Comprobá que es lo mismo que corre en la web

El navegador recibe estos archivos tal como están acá: no hay un paso de compilación en el medio. Con Node 18 o más, sin instalar nada:

```
node verificar.mjs
node verificar.mjs --todo
```

El primero baja de veriquaes.com los archivos publicados y las páginas que los usan, y compara cada huella SHA-256. El segundo compara todos los archivos del sitio con `HUELLAS.txt`, también los que no están publicados.

Justo después de una actualización, algunas páginas pueden dar distinto por unos minutos, hasta que todos los servidores de Cloudflare tengan la versión nueva. Si la diferencia sigue, avisanos.

También podés hacerlo a mano: abrí `https://veriquaes.com/js/billetera.js` y comparalo con `sitio/js/billetera.js`.

La única pieza armada con otras bibliotecas es `vq-wallet-lib.min.js`. Para rearmarla y obtener el mismo archivo:

```
cd bibliotecas
npm install
npm run billetera
sha256sum vq-wallet-lib.min.js ../sitio/js/vendor/vq-wallet-lib.min.js
```

Qué no prueba esto: que el servidor le entregue lo mismo a todas las personas en todo momento. Por eso conviene que lo corra cualquiera, desde su propia conexión.

## Qué queda en tu navegador y qué sale

```mermaid
flowchart LR
  subgraph N[Tu navegador]
    A[Notas]
    B[Identidad y claves]
    C[Billetera: firma]
    D[Escudo: lee el archivo]
    E[Mercados]
  end
  C -- operación ya firmada y consultas de saldo --> R[Nodos públicos de cada red]
  D -- huella o enlace, solo si lo pedís --> S[Servicios de reputación]
  B -- mensajes cifrados --> T[Relés Nostr]
  B -- archivos cifrados, directo entre equipos --> P[La otra persona, con PeerJS para encontrarse]
  E -- solo dentro de tu PC --> M[Puente VQ en MetaTrader 5]
  E -- pedidos de precios --> Q[Binance y otras fuentes públicas]
```

| Herramienta | Qué no sale de tu equipo | Con quién habla |
|---|---|---|
| Notas | Todo | Con nadie: la página tiene bloqueada la red (`connect-src 'none'`) |
| Identidad | Tus 24 palabras y tu contraseña | PeerJS, solo si pasás la identidad a otro equipo |
| Billetera | Claves y palabras | Nodos públicos, que ven tu dirección y tu IP |
| Correo | El texto sin cifrar | Relés Nostr, que ven la llave que recibe, el horario y tu IP |
| Nube y Enviar | Los archivos sin cifrar | PeerJS para encontrarse; la otra persona puede ver tu IP |
| Sello | El archivo | OpenTimestamps, que recibe solo una huella |
| Escudo | El archivo | Servicios de reputación, solo cuando tocás el botón |
| Mercados con MT5 | La contraseña de tu bróker: nunca te la pedimos | Tu propio MetaTrader, en `127.0.0.1` |

El sitio se entrega a través de Cloudflare, que ve la IP de cada visita. El buscador corre en Render y deriva búsquedas a Brave Search; su código está en [otro repositorio](https://github.com/pedromanuelgsa-cell/veriquaes-buscador).

## Seguridad, límites y licencia

- [LIMITES.md](LIMITES.md): lo que esto no puede garantizar.
- [SECURITY.md](SECURITY.md): cómo avisar de una falla en privado.
- [CAMBIOS.md](CAMBIOS.md): fallas corregidas.
- Licencia: [AGPL-3.0](LICENSE). Los contratos y las bibliotecas de terceros conservan la suya. El nombre y el logo no están incluidos: ver [MARCA.md](MARCA.md).
