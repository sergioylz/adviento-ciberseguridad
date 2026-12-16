// Lista de días publicados. Para añadir el día N: crea su carpeta y añade una línea aquí.
export const DAYS = [
  { n: 1, slug: "01-generador-contrasenas", title: "Laboratorio de contraseñas", sub: "Genera, analiza y ataca contraseñas." },
  { n: 2, slug: "02-explicador-puertos", title: "Escáner de puertos", sub: "Redes simuladas, paquete a paquete." },
  { n: 3, slug: "03-hash-sha256", title: "Laboratorio de hashes", sub: "Huellas, efecto avalancha y sal." },
  { n: 4, slug: "04-base64-vs-cifrado", title: "Base64 y JWT", sub: "Se lee sin clave. Y se puede falsificar." },
  { n: 5, slug: "05-cifrado-cesar", title: "Cifrado César", sub: "El secreto de Roma, roto en segundos." },
  { n: 6, slug: "06-vigenere", title: "Cifrado de Vigenère", sub: "Una clave en vez de un número, y por qué sigue cayendo." },
  { n: 7, slug: "07-phishing", title: "Analizador de phishing", sub: "Pega un correo y busca las trampas." },
  { n: 8, slug: "08-rsa-juguete", title: "RSA de juguete", sub: "Una clave pública que cualquiera ve, y por qué el tamaño importa." },
  { n: 9, slug: "09-sql-injection", title: "Laboratorio de inyección SQL", sub: "Una comilla de más y la base de datos habla." },
  { n: 10, slug: "10-xss", title: "Laboratorio de XSS", sub: "El texto de otro se ejecuta en tu navegador." },
  { n: 11, slug: "11-mini-siem", title: "Mini SIEM", sub: "Encuentra a los atacantes en el registro, sin acusar a los inocentes." },
  { n: 12, slug: "12-detective-red", title: "Detective de red", sub: "Una captura de tráfico, cuatro incidentes y nadie a quien acusar sin pruebas." },
  { n: 13, slug: "13-ctf-cifrados", title: "CTF de cifrados rotos", sub: "Seis cifrados débiles, una caja de herramientas y una bandera al final." },
  { n: 14, slug: "14-laboratorio-malware", title: "Laboratorio de malware", sub: "Cinco ataques famosos que puedes detonar en un ordenador simulado." },
  { n: 15, slug: "15-esteganografia", title: "Esteganografía en imágenes", sub: "Tres imágenes normales, bits escondidos y una bandera oculta a plena vista." },
  { n: 16, slug: "16-crackme", title: "Crackme", sub: "Una máquina virtual, cinco programas y la clave escondida en sus instrucciones." },
  { n: 17, slug: "17-terminal-linux", title: "Terminal Linux", sub: "Ocho misiones para repasar los comandos básicos, estilo OverTheWire." },
  { n: 18, slug: "18-idor", title: "IDOR y control de acceso", sub: "Una tienda con fallos de permisos: explótalos y luego arréglalos." },
  { n: 19, slug: "19-firewall", title: "Cortafuegos", sub: "Escribe reglas, decide el orden y deja pasar solo lo justo." },
];
export const TOTAL = 24;
// Un día se abre a medianoche local del 1 de diciembre + (n-1); el día 6 abre el 6.
export const abierto = (n, hoy = new Date()) => hoy >= new Date(hoy.getFullYear(), 11, n);

// 12 tonos que se repiten (día 13 = día 1...). Cada día pinta su página y su casilla con su fósforo.
const HUES = [41, 355, 22, 54, 92, 135, 165, 188, 215, 265, 300, 330];
export const palette = (n) => {
  const h = HUES[(n - 1) % 12];
  return `--ph:hsl(${h} 100% 56%);--dim:hsl(${h} 90% 38%);--faint:hsl(${h} 80% 18%);--hi:hsl(${h} 100% 84%);` +
    `--glow:0 0 7px hsl(${h} 100% 56%/.35)`;
};
