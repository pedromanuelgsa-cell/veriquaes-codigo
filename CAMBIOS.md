# Fallas de seguridad corregidas

## 2 de enero de 2027 (actualización del sitio)

- Sin fallas de seguridad corregidas en esta versión. Cambian la portada, dos textos y el análisis de Mercados. `HUELLAS.txt` tiene las huellas de la versión nueva.

## 30 de diciembre de 2026 (actualización del sitio)

- Sin fallas de seguridad corregidas en esta versión. Se sumaron siete servicios nuevos al sitio y una invitación a donar en el Escudo. `HUELLAS.txt` tiene las huellas de la versión nueva.
- `_headers` suma permisos de aislamiento para la página de audio a texto, que procesa el audio en tu equipo.

## 28 de diciembre de 2026 (revisión propia)

- Control remoto de Mercados: con dos pestañas abiertas en la PC, una orden del celular podía salir dos veces. También se podía repetir una orden de los últimos 60 segundos al recargar la página.
- Control remoto de Mercados: un celular quitado de la lista no podía operar, pero podía seguir viendo la cuenta. Ahora cambia la llave.
- Control remoto de Mercados: un segundo pedido podía ocupar el lugar del que estabas por autorizar. Ahora no lo reemplaza, y las dos pantallas muestran un código para comparar.
- Puente 1.4: comprueba que el pedido esté dirigido a tu propia PC. Antes, en ciertos casos, otra página podía leer datos de la cuenta. No podía operar.
- Correo: abrir un enlace de tarjeta agregaba el contacto solo. Ahora lo decidís vos.
- Correo: un relé malicioso podía ocultar un mensaje reutilizando su huella.
- Identidad: al verificar una firma se muestra qué texto está firmado, para que no confunda un agregado sin firmar.
