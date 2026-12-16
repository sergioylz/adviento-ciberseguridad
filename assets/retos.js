// Retos de consola: se abren con F12. Cada herramienta esconde uno. Responde con reto("respuesta").
// Nota: la respuesta se comprueba con su hash SHA-256; es un juego, no una medida de seguridad.
const HASHES = {"1": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8", "2": "21828e0dc2496824af29a6a645451d516220d9f8f5f1e94035fbb9498fb19159", "3": "554339bba1d23d6d4d5374dce0ef8a9646436ea84910eec07781568e9a24f0ec", "4": "f173c0add130d1fbc829ab31c3998007d99229035fc8ccb7614bb1a35f35fc4b", "5": "c7231f029c789a5f950b1dfcd20593798e73de7be82d389867ca7a46a6bd5e28", "6": "1614ceeec50a9336ebf690886caa747d6811c45d37086a3fa7b11c9e83926c6c", "12": "ff99ae3f32df10f271d86e81f0d7a2fb564f3fce6a65c7e3440579c5a8a9d907", "13": "d93ff7a5beb899ccc9fd4e4d0c46488a5338bf0aa3519d13cd0e598cb5264de0", "14": "7fef1f0c1609f8dc96aa8ea407f9a176d7970c2deb5d83e2bdc5f780b1f2485e", "16": "254568f7bd5c7e83d88206e4d144ffcbf07b0d5e0d6f7bfb333d44f02cebfeb4"};
const ASCII = String.raw`
    *        ADVIENTO.SYS
   /o\       ¿Curioseando con F12? Bien hecho.
  /.:.\      Cada herramienta esconde un reto.
 /o.:*.\     Respóndelo con:  reto("tu respuesta")
   |#|`;
const sha256 = async (t) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t)))].map((b) => b.toString(16).padStart(2, "0")).join("");
const norm = (t) => String(t).trim().replace(/^ADV\{(.*)\}$/i, "$1").toLowerCase();
const css = "color:#ffb000;font-family:monospace;font-size:13px", hi = "color:#ffe2a0;font-family:monospace;font-size:13px";
const say = (t, c = css) => console.log("%c" + t, c);
const b64url = (o) => btoa(JSON.stringify(o)).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");

const RETOS = {
  1: () => say("RETO 1 - Contraseñas\nUna filtración ha dejado este hash MD5 de un administrador:\n  5f4dcc3b5aa765d61d8327deb882cf99\nNo hace falta un superordenador. Pista: en la pestaña Network verás que la herramienta descarga comunes.txt, una lista de contraseñas. Busca cuál da ese MD5 (calcúlalo con la herramienta del día 3).", hi),
  2: () => {
    document.body.insertAdjacentHTML("beforeend", '<div id="puerto-oculto" hidden data-puerto="31337/tcp" data-estado="open" data-banner="SSH-2.0-OpenSSH_9.6" data-tecnica="banner-grabbing"></div>');
    say("RETO 2 - Puertos\nEl escáner no te lo enseña todo: hay un puerto abierto escondido en esta página.\nPista: pestaña Elements, busca con Ctrl+F el texto puerto-oculto. La respuesta es el nombre de la técnica de leer lo que un servicio dice de sí mismo.", hi);
  },
  3: () => say("RETO 3 - Hashes\nEste es el SHA-256 de una palabra en minúsculas, la protagonista de la pestaña 2:\n  554339bba1d23d6d4d5374dce0ef8a9646436ea84910eec07781568e9a24f0ec\nNo se puede \"des-hashear\", pero sí probar candidatos. Usa la pestaña HASHEAR de esta herramienta.", hi),
  4: () => {
    const jwt = b64url({ alg: "HS256", typ: "JWT" }) + "." + b64url({ sub: "ana", rol: "user", nota: btoa("jwt-no-es-cifrado") }) + ".firma-de-mentira";
    say("RETO 4 - JWT\nHe interceptado este token. Dentro hay una \"nota\" que no debería estar a la vista:\n  " + jwt + "\nPista: Base64 no es cifrado. Decodifica el payload y luego la nota. La respuesta es lo que dice la nota.", hi);
  },
  5: () => say("RETO 5 - César\nUn mensaje cifrado con César y el alfabeto de 27 letras (con la Ñ), desplazamiento 5:\n  NQUJWNT\nPista: en la herramienta pulsa 'Probar las 27 claves' y busca la que tenga sentido. La respuesta es esa palabra, en minúsculas.", hi),
  6: () => say("RETO 6 - Vigenère\nUn mensaje cifrado con Vigenère y la clave ROMA:\n  CSRIGB\nPista: la tabla de Vigenère se lee al revés para descifrar. Escribe la respuesta en minúsculas.", hi),
  12: () => say("RETO 12 - Detective de red\nEn la captura, el atacante del túnel DNS escondía datos en subdominios en hexadecimal. Esta consulta interceptada lleva una palabra escondida:\n  657866696c74726163696f6e.t.exfil-ejemplo.test\nPista: decodifica el primer trozo, de hex a texto (cada 2 cifras son 1 letra ASCII). La respuesta es esa palabra, en minúsculas: el nombre de lo que hacía el atacante.", hi),
  13: () => say("RETO 13 - CTF de cifrados rotos\nUn XOR de un solo byte cifró esta palabra (en hexadecimal):\n  484b444e4f584b\nPista: solo hay 256 claves posibles. Usa las herramientas XOR del nivel 6, o prueba tú cada byte. La respuesta es la palabra, en minúsculas: lo que buscas al final de un CTF.", hi),
  14: () => {
    document.body.insertAdjacentHTML("beforeend", '<div id="muestra-oculta" hidden data-familia="gusano-ransomware" data-sistema="windows" data-parche="MS17-010" data-nota="a2lsbHN3aXRjaA=="></div>');
    say("RETO 14 - Laboratorio de malware\nUn analista dejó una muestra escondida en esta página.\nPista: pestaña Elements, busca con Ctrl+F el texto muestra-oculta. La nota está en Base64: decodifícala. La respuesta es esa palabra (sin espacios) y se relaciona con cómo frenó WannaCry un investigador.", hi);
  },
  16: () => say("RETO 16 - Crackme\nUn crackme comprueba cada letra así: suma 5 al carácter y lo compara con un byte (en hexadecimal). Estos son los bytes que espera:\n  75 66 77 68 6d 6a\nPista: resta 5 a cada byte y conviértelo en letra (0x61 es la a). La respuesta es esa palabra, en minúsculas: lo que se le hace a un programa para saltarse su comprobación.", hi),
};

const solved =() => new Set(JSON.parse(localStorage.getItem("retos") || "[]"));
export function retos(day) {
  if (!globalThis.crypto?.subtle) return;
  console.log("%c" + ASCII, css);
  RETOS[day]?.();
  window.pista = () => RETOS[day]?.();
  window.reto = async (r) => {
    if (!HASHES[day]) return say("Abre un reto desde una herramienta.");
    if ((await sha256(norm(r))) !== HASHES[day]) return say("No es esa. Revisa la pista y vuelve a intentarlo.");
    const d = solved(); d.add(day); localStorage.setItem("retos", JSON.stringify([...d]));
    const total = Object.keys(HASHES).length;
    say("RETO " + day + " SUPERADO. Retos resueltos: " + d.size + "/" + total + (d.size === total ? "  *** ¡Todos los de hoy! ***" : ""), hi);
  };
}
