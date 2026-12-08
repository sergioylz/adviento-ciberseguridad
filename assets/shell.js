// Núcleo común: tira LOG, tecleo, carga de Python (Pyodide) y montaje de cada herramienta.
import { DAYS, TOTAL, palette, abierto } from "./days.js";
import { retos } from "./retos.js";

const PY_URL = "https://cdn.jsdelivr.net/pyodide/v0.26.4/full/";
export const $ = (s, r = document) => r.querySelector(s);
export const $$ = (s, r = document) => [...r.querySelectorAll(s)];
export const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
const pad = (n) => String(n).padStart(2, "0");

/* ---------- efectos de entrada/salida (6 variantes) y paleta del día ---------- */
export function setFx(day) {
  const fx = day ?? Math.floor(Math.random() * 6);
  if (day) document.documentElement.style.cssText += palette(day);
  document.documentElement.dataset.fx = fx % 6;
  if (reduce) return;
  document.addEventListener("click", (e) => {
    const a = e.target.closest("a[href]");
    if (!a || e.defaultPrevented || e.metaKey || e.ctrlKey || e.shiftKey || a.target || a.origin !== location.origin) return;
    e.preventDefault();
    $("#screen").classList.add("out");
    setTimeout(() => (location.href = a.href), 380);
  });
  addEventListener("pageshow", (e) => e.persisted && $("#screen").classList.remove("out"));
}

/* ---------- globos de ayuda: <span class="tip" tabindex="0" data-tip="texto">i</span> ---------- */
function initTips() {
  const box = document.createElement("div");
  box.id = "tipbox"; box.hidden = true; document.body.append(box);
  const open = (el) => {
    box.textContent = el.dataset.tip; box.hidden = false;
    const r = el.getBoundingClientRect(), w = box.offsetWidth, h = box.offsetHeight;
    box.style.left = Math.max(8, Math.min(r.left, innerWidth - w - 8)) + "px";
    box.style.top = (r.bottom + h + 12 > innerHeight ? Math.max(8, r.top - h - 8) : r.bottom + 8) + "px";
  };
  const t = (e) => e.target.closest?.(".tip");
  document.addEventListener("mouseover", (e) => t(e) && open(t(e)));
  document.addEventListener("mouseout", (e) => t(e) && (box.hidden = true));
  document.addEventListener("focusin", (e) => t(e) && open(t(e)));
  document.addEventListener("focusout", () => (box.hidden = true));
}

/* ---------- tira LOG: los "subtítulos" son salida de terminal ---------- */
let logEl, logTok = 0;
export function initLog() {
  if (logEl) return;
  logEl = document.createElement("div");
  logEl.id = "log";
  logEl.innerHTML = '<span class="tag">LOG</span><span class="lt"></span><span class="cur"></span>';
  document.body.append(logEl);
}
export async function log(msg, tag = "LOG") {
  initLog();
  const t = ++logTok, tg = $(".tag", logEl), el = $(".lt", logEl);
  tg.textContent = tag;
  tg.className = "tag" + (tag === "ERR" ? " err" : "");
  const full = "> " + msg;
  if (reduce) { el.textContent = full; return; }
  for (let i = 1; i <= full.length; i++) {
    if (t !== logTok) return; // llegó un mensaje nuevo
    el.textContent = full.slice(0, i);
    await sleep(12);
  }
}

/* ---------- texto tecleado con velocidad "de máquina" ---------- */
export async function typeInto(el, text, ms = 22) {
  el.classList.add("cur");
  if (reduce) { el.textContent = text; return; }
  el.textContent = "";
  for (const ch of text) { el.textContent += ch; await sleep(ms * (0.6 + Math.random() * 0.8)); }
}

/* ---------- Python en el navegador (Pyodide), una sola carga ---------- */
let pyPromise;
export function loadPython() {
  pyPromise ??= (async () => {
    log("cargando intérprete python (pyodide, ~10 mb la primera vez)...");
    await new Promise((ok, ko) => {
      const s = document.createElement("script");
      s.src = PY_URL + "pyodide.js"; s.onload = ok;
      s.onerror = () => ko(new Error("no se pudo cargar pyodide: ¿sin conexión?"));
      document.head.append(s);
    });
    const py = await loadPyodide({ indexURL: PY_URL });
    log("python " + py.version + " listo");
    return py;
  })();
  return pyPromise;
}

/* ---------- pestañas (modos del laboratorio) ---------- */
export function tabs(root = document) {
  const bs = $$(".tab", root);
  const show = (id) => {
    bs.forEach((b) => b.classList.toggle("on", b.dataset.pane === id));
    $$(".pane", root).forEach((p) => (p.hidden = p.id !== id));
  };
  bs.forEach((b) => (b.onclick = () => show(b.dataset.pane)));
  show(bs[0].dataset.pane);
  return show;
}

/* ---------- resaltado del código: un solo tono, solo brillo ---------- */
const TOK = /(#.*$)|("""[\s\S]*?"""|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')|\b(def|return|import|from|for|in|if|elif|else|and|or|not|class|with|as|try|except|raise|while|True|False|None|lambda|yield|pass|break|continue)\b/gm;
const highlight = (src) =>
  esc(src).replace(TOK, (m, c, s) => `<span class="${c ? "c" : s ? "s" : "k"}">${m}</span>`);

/* Teoría: "# Título" abre sección, "> resumen" se muestra siempre, el resto queda tras "leer más".
   "- x" = elemento de lista, **x** = negrita. Una sección sin resumen se muestra entera. */
const inline = (t) => esc(t).replace(/\*\*(.+?)\*\*/g, '<strong class="hi">$1</strong>');
function renderTheory(txt) {
  const secciones = [];
  for (const b of txt.trim().split(/\n\s*\n/)) {
    if (b.startsWith("# ")) secciones.push({ t: b.slice(2), resumen: "", html: "" });
    else if (secciones.length) {
      const s = secciones.at(-1);
      if (b.startsWith("> ")) s.resumen = inline(b.slice(2));
      else if (b.startsWith("- ")) s.html = (s.html.endsWith("</ul>") ? s.html.slice(0, -5) : s.html + "<ul>") + `<li>${inline(b.slice(2))}</li></ul>`;
      else s.html += `<p>${inline(b)}</p>`;
    }
  }
  return secciones.map((s) => `<section class="th"><h3>${esc(s.t)}</h3>` +
    (s.resumen ? `<p class="tl">${s.resumen}</p>${s.html ? `<details><summary>leer más</summary>${s.html}</details>` : ""}` : s.html) +
    "</section>").join("");
}

/* ---------- monta una página de herramienta ----------
   Devuelve call(nombre, ...args): llama a una función de tool.py y convierte el resultado a JS.
   Aviso: los enteros de Python > 2^53 llegan como BigInt; las funciones devuelven str para eso. */
export async function mountTool({ day, file, sub, paquetes = [] }) {
  const screen = $("#screen"), i = DAYS.findIndex((d) => d.n === day);
  if (!abierto(day)) {
    // Día aún no abierto: no se carga Python ni se muestra el código.
    screen.innerHTML = `<div class="topbar"><a href="../../">◄ ADVIENTO.SYS</a><span>DÍA ${pad(day)}/${TOTAL}</span></div>
     <h1>BLOQUEADO</h1><p class="sub">Este día se abre el ${pad(day)} de diciembre.</p>`;
    return new Promise(() => {});
  }
  setFx(day);
  initTips();
  retos(day);
  const prev = DAYS[i - 1], next = DAYS[i + 1] && abierto(DAYS[i + 1].n) ? DAYS[i + 1] : null;
  screen.insertAdjacentHTML("afterbegin",
    `<div class="topbar"><a href="../../">◄ ADVIENTO.SYS</a>
     <span class="nv"><span>${prev ? `<a href="../${prev.slug}/">◄ DÍA ${pad(prev.n)}</a>` : ""}</span><span>${next ? `<a href="../${next.slug}/">DÍA ${pad(next.n)} ►</a>` : ""}</span></span>
     <span>DÍA ${pad(day)}/${TOTAL}</span></div>
     <h1 id="ttl"></h1><p class="sub">${esc(sub)}</p>`);
  typeInto($("#ttl"), "> " + file, 26);
  document.body.classList.add("loading");
  initLog();

  let src, py;
  try {
    // no competir con la animación de entrada: Pyodide bloquea el hilo al arrancar
    if (!reduce) await sleep(950);
    [src, py] = await Promise.all([
      fetch("tool.py").then((r) => { if (!r.ok) throw new Error("tool.py: " + r.status); return r.text(); }),
      loadPython(),
    ]);
    if (paquetes.length) await py.loadPackage(paquetes); // módulos que Pyodide no trae cargados (p. ej. sqlite3)
    py.runPython(src);
  } catch (e) { log(String(e.message || e), "ERR"); throw e; }

  const theory = (await fetch("teoria.txt").then((r) => (r.ok ? r.text() : "")).catch(() => "")).trim();
  screen.insertAdjacentHTML("beforeend",
    (theory ? `<h2>teoria</h2><div class="theory">${renderTheory(theory)}</div>` : "") +
    `<details class="code"><summary>cat tool.py</summary>
     <p class="dim">Toda la lógica de esta herramienta es este Python.</p><pre class="src">${highlight(src)}</pre></details>`);
  document.body.classList.remove("loading");
  log("herramienta cargada. todo se ejecuta en tu navegador", "OK");

  return (fn, ...args) => {
    try {
      const f = py.globals.get(fn), r = f(...args);
      const out = r && r.toJs ? r.toJs({ dict_converter: Object.fromEntries }) : r;
      if (r && r.destroy) r.destroy();
      f.destroy?.();
      return out;
    } catch (e) {
      const last = String(e.message || e).trim().split("\n").pop();
      log(last, "ERR");
      throw e;
    }
  };
}
