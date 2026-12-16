<p align="center"><img src="assets/logo.svg" alt="ADVIENTO.SYS" width="560"></p>

# ADVIENTO.SYS - Calendario de adviento de ciberseguridad

24 días, 24 herramientas. Cada una es un **programa en Python que se ejecuta en el navegador** (con [Pyodide](https://pyodide.org), Python compilado a WebAssembly): sin servidor, sin instalar nada, y con su teoría debajo y el código en un desplegable al final. La estética es un terminal CRT ámbar en ASCII.

| Día | Herramienta | Qué hace |
|---|---|---|
| 1 | Laboratorio de contraseñas | Generador (caracteres, frases, PIN) y analizador que compara tu contraseña con las 10.000 más usadas en filtraciones reales |
| 2 | Escáner de puertos | Red simulada de 4 máquinas: escaneos SYN/CONNECT/versión/UDP, paquetes en vivo, IDS y vista del defensor |
| 3 | Laboratorio de hashes | Seis algoritmos, efecto avalancha bit a bit, verificación de archivos, sal y crackeo, PBKDF2 |
| 4 | Base64 y JWT | Base64 paso a paso, decodificador de JWT y ataques (payload, `alg=none`, secreto débil) a un servidor simulado |
| 5 | Cifrado César | Cifrado y descifrado con una rueda de 27 letras (con Ñ), prueba de las 27 claves y una estimación del desplazamiento más probable, con estilo de la Roma antigua |
| 6 | Cifrado de Vigenère | Cifrado y descifrado con palabra clave y tabla paso a paso; estima la longitud de la clave con el índice de coincidencia y rompe el texto por bloques |
| 7 | Analizador de phishing | Pegas un correo y busca señales de trampa (remitente que imita a una marca, Reply-To distinto, enlaces que mienten, IP, adjuntos peligrosos, prisa); no abre enlaces ni consulta servidores |
| 8 | RSA de juguete | Claves pequeñas con tres papeles (Persona 1, Persona 2, atacante): cifra letra a letra con las cuentas a la vista, prueba a descifrar sin la privada y factoriza n para recuperarla |
| 9 | Laboratorio de inyección SQL | Tienda ficticia con una base SQLite real en el navegador: login y buscador vulnerables, filtro débil y consultas parametrizadas, cinco misiones y vista del defensor |
| 10 | Laboratorio de XSS | Tienda ficticia en un iframe aislado: XSS almacenado y reflejado, filtro débil, escapado y Content-Security-Policy, con vista del defensor |
| 11 | Mini SIEM | Registro simulado de un día: escribe reglas de detección con umbral y ventana, caza cuatro ataques y ajusta las falsas alarmas |
| 12 | Detective de red | Captura de tráfico simulada con filtros tipo Wireshark y estadísticas: encuentra un ARP spoofing, una exfiltración por DNS, una contraseña en claro y una baliza sin acusar a los señuelos |
| 13 | CTF de cifrados rotos | Seis niveles encadenados (Base64, César, Vigenère, RSA, JWT, XOR) con caja de herramientas, pistas con coste y sellos; las respuestas solo existen como huellas SHA-256 |
| 14 | Laboratorio de malware | Cinco casos famosos (ILOVEYOU, WannaCry, NotPetya, Emotet, Zeus) en un escritorio Windows interactivo con monitor forense en vivo, más un catálogo filtrable de tipos de malware con test |
| 15 | Esteganografía en imágenes | Tres retos en PNG con inspector de canales y visor de planos de bits (estilo StegSolve) para sacar sellos y bandera, más un laboratorio libre para esconder y extraer mensajes LSB con mapa de diferencias |
| 16 | Crackme | Ingeniería inversa de juguete: una máquina virtual con desensamblador y depurador paso a paso, cinco programas (leer la clave, deshacer operaciones, clave cambiante, parchear un salto y fabricar una licencia) y un taller de ensamblador libre |
| 17 | Terminal Linux | Ocho misiones en una terminal simulada (ls, cat, find, grep, tuberías, head/tail, chmod, mkdir/cp/rm) con contraseña por misión, estilo OverTheWire sencillo, y chuleta de comandos |
| 18 | IDOR y control de acceso | Una tienda ficticia con constructor de peticiones HTTP: IDOR, ids filtrados, asignación masiva y rol en cookie, más un nivel defensivo que repite los ataques contra la corrección elegida |
| 19 | Cortafuegos | Escribe reglas permitir/bloquear (protocolo, origen, destino, puerto), con orden, política por defecto y DMZ, en cinco niveles y un taller para probar paquetes |

## Cómo está hecho

```
index.html                       portada: calendario de 24 casillas
assets/crt.css                   tema CRT ASCII (ámbar P3, scanlines, curvatura, tira LOG)
assets/shell.js                  tira LOG, tecleo, carga de Pyodide y montaje de cada herramienta
assets/days.js                   lista de días publicados (añade una línea por día)
herramientas/NN-nombre/
  index.html                     la interfaz (solo dibuja)
  tool.py                        TODA la lógica, en Python
  teoria.txt                     la teoría (cómo funciona y cómo lo explotan los atacantes)
tests/test_tools.py              comprobaciones de la lógica Python
```

Para añadir el día N: crea su carpeta con esos tres archivos y añade una línea en `assets/days.js`.

## Probarlo en local

Pyodide necesita servir los archivos por HTTP (no vale abrir el `index.html` con doble clic):

```
python -m http.server 8123
# abre http://127.0.0.1:8123
```

Tests de la lógica: `python tests/test_tools.py`

## Notas

- Pyodide y la fuente VT323 se cargan desde una CDN (jsDelivr y Google Fonts), así que hace falta conexión la primera vez. Pyodide pesa ~10 MB.
- Los escaneos, ataques y servidores son **simulaciones**: no tocan ninguna red real.
- Las cifras de velocidad de los atacantes son órdenes de magnitud, no mediciones exactas.
- La lista `herramientas/01-generador-contrasenas/comunes.txt` son las 10.000 contraseñas más comunes de [SecLists](https://github.com/danielmiessler/SecLists) (`Passwords/Common-Credentials/10k-most-common.txt`, licencia MIT).

## Licencia

MIT (ver `LICENSE`).
