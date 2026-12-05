// Lista de días publicados. Para añadir el día N: crea su carpeta y añade una línea aquí.
export const DAYS = [
  { n: 1, slug: "01-generador-contrasenas", title: "Laboratorio de contraseñas", sub: "Genera, analiza y ataca contraseñas." },
  { n: 2, slug: "02-explicador-puertos", title: "Escáner de puertos", sub: "Redes simuladas, paquete a paquete." },
  { n: 3, slug: "03-hash-sha256", title: "Laboratorio de hashes", sub: "Huellas, efecto avalancha y sal." },
  { n: 4, slug: "04-base64-vs-cifrado", title: "Base64 y JWT", sub: "Se lee sin clave. Y se puede falsificar." },
  { n: 5, slug: "05-cifrado-cesar", title: "Cifrado César", sub: "El secreto de Roma, roto en segundos." },
];
export const TOTAL = 24;

// 12 tonos que se repiten (día 13 = día 1...). Cada día pinta su página y su casilla con su fósforo.
const HUES = [41, 355, 22, 54, 92, 135, 165, 188, 215, 265, 300, 330];
export const palette = (n) => {
  const h = HUES[(n - 1) % 12];
  return `--ph:hsl(${h} 100% 56%);--dim:hsl(${h} 90% 38%);--faint:hsl(${h} 80% 18%);--hi:hsl(${h} 100% 84%);` +
    `--glow:0 0 7px hsl(${h} 100% 56%/.35)`;
};
