"""Analizador de correos: busca señales típicas de phishing en el texto que pegas.
No abre enlaces ni consulta servidores: todo ocurre en tu navegador."""
import re
import html

ACORTADORES = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rebrand.ly")
MARCAS = {"paypal": ("paypal.com", "paypal.es"), "santander": ("santander.com", "santander.es"),
          "bbva": ("bbva.es", "bbva.com"), "caixabank": ("caixabank.es", "caixabank.com"),
          "amazon": ("amazon.es", "amazon.com"), "microsoft": ("microsoft.com",),
          "apple": ("apple.com",), "netflix": ("netflix.com",), "correos": ("correos.es",),
          "google": ("google.com", "google.es")}
URGENCIA = ["urgente", "inmediatamente", "en las próximas horas", "24 horas", "suspendida", "suspendido",
            "bloqueada", "bloqueado", "caducada", "última oportunidad"]
DATOS = ["contraseña", "clave de acceso", "pin", "código de verificación", "número de tarjeta", "iban",
         "dni", "datos bancarios"]
SALUDO = ["estimado cliente", "estimado usuario", "estimada cliente", "dear customer", "dear user"]
ADJUNTO = re.compile(r"(?<![\w.-])[\w-]+(?:\.[\w-]+)*\.(?:exe|scr|js|vbs|bat|cmd|docm|xlsm|zip|rar|iso)(?![\w-])(?!\.\w)", re.I)
URL = re.compile(r"https?://[^\s<>\"']+", re.I)
PARECE_URL = re.compile(r"(?:https?://|www\.)\S+$|(?:[\w-]+\.)+[a-z]{2,}(?:[/:?#]\S*)?$", re.I)
EXTENSIONES = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "png", "jpg", "jpeg", "gif", "txt", "csv",
               "zip", "rar", "exe", "js", "iso", "html"}
MAX_CARACTERES = 100_000


# Regex acotada en vez de HTMLParser: en Pyodide (Python 3.12) este tarda tiempo cuadrático con etiquetas sin cerrar.
ANCLA = re.compile(r"<a\s([^<>]{0,2000})>(.*?)(?=</a\s*>|<a[\s>]|\Z)", re.I | re.S)
HREF = re.compile(r"""href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""", re.I)


def _anclas(texto):
    """Devuelve [(href, texto visible)] de cada <a href=...>."""
    out = []
    for m in ANCLA.finditer(texto):
        h = HREF.search(m.group(1))
        if h:
            visible = re.sub(r"<[^>]*>", "", m.group(2)[:500])
            out.append((html.unescape(h.group(1) or h.group(2) or h.group(3)).strip(), html.unescape(visible).strip()))
    return out


def _autoridad(url):
    return re.split(r"[/?#]", re.sub(r"^[a-z]+://", "", url.strip(), flags=re.I))[0]


def _host(url):
    return _autoridad(url).rsplit("@", 1)[-1].split(":")[0].lower()


def _es_dominio(host, dominio):
    return host == dominio or host.endswith("." + dominio)


def _parecido(host):
    # Un dominio que contiene el nombre de una marca sin ser el suyo imita a esa marca.
    for marca, reales in MARCAS.items():
        if marca in host and not any(_es_dominio(host, r) for r in reales):
            return marca
    return None


def _senal(titulo, detalle):
    return {"titulo": titulo, "detalle": detalle}


def _palabras(texto, lista, titulo, detalle):
    t = texto.lower()
    hits = [w for w in lista if re.search(r"\b" + re.escape(w) + r"\b", t)]
    return [_senal(titulo, f"{detalle} Detectado: {', '.join(hits)}.")] if hits else []


def _remitente(texto):
    linea = re.search(r"^(?:from|de):\s*(.*)$", texto, re.I | re.M)
    if not linea:
        return []
    correo = re.search(r"[\w.+-]+@([\w.-]+)", linea.group(1))
    if not correo:
        return []
    dominio = correo.group(1).lower()
    out = []
    marca = _parecido(dominio)
    if marca:
        out.append(_senal("El remitente imita a una marca",
                          f"El dominio {dominio} contiene «{marca}» pero no es el oficial."))
    respuesta = re.search(r"^(?:reply-to|responder a):.*@([\w.-]+)", texto, re.I | re.M)
    if respuesta and respuesta.group(1).lower() != dominio:
        out.append(_senal("La respuesta va a otra dirección",
                          f"Reply-To apunta a {respuesta.group(1)}, distinto del remitente {dominio}."))
    return out


def _enlace(url):
    host = _host(url)
    out = []
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        out.append(_senal("Enlace a una dirección IP", f"{url} usa números en vez de un nombre de dominio."))
    if any(_es_dominio(host, a) for a in ACORTADORES):
        out.append(_senal("Enlace acortado", f"{url} oculta a dónde lleva."))
    if url.lower().startswith("http://"):
        out.append(_senal("Enlace sin HTTPS", f"{url} no cifra la conexión."))
    marca = _parecido(host)
    if marca:
        out.append(_senal("Dominio que imita a una marca", f"{host} parece «{marca}» pero no es su dominio."))
    if "@" in _autoridad(url):
        out.append(_senal("Enlace con @", f"{url} engaña sobre su destino real."))
    return out


def _miente(visible, href):
    # Solo compara si lo visible parece una dirección web y no un nombre de archivo.
    if not PARECE_URL.match(visible) or visible.rsplit(".", 1)[-1].lower() in EXTENSIONES:
        return False
    quitar = lambda h: h.removeprefix("www.")
    return quitar(_host(visible if "//" in visible else "http://" + visible)) != quitar(_host(href))


def _enlaces(texto):
    out = []
    for href, visible in _anclas(texto):
        if _miente(visible, href):
            out.append(_senal("El texto del enlace miente", f"Muestra «{visible}» pero lleva a {_host(href)}."))
        out += _enlace(href)
    for url in URL.findall(texto):
        out += _enlace(url.rstrip(".,;)"))
    return out


def _adjuntos(texto):
    nombres = sorted(set(m.group(0) for m in ADJUNTO.finditer(texto)))
    if not nombres:
        return []
    return [_senal("Menciona un archivo peligroso",
                   f"Archivos que pueden ejecutar código o con macros: {', '.join(nombres)}.")]


def _veredicto(n):
    if n == 0:
        return "bajo", "No he encontrado señales conocidas. Eso no garantiza que el correo sea seguro."
    if n < 3:
        return "medio", "Hay señales que merecen desconfianza. Confirma al remitente por otro canal antes de actuar."
    return "alto", ("Varias señales típicas de phishing juntas. No hagas clic ni contestes; "
                    "si dudas, entra en la web oficial de la entidad por tu cuenta.")


def analizar(texto):
    if not texto.strip():
        raise ValueError("Pega el texto de un correo para analizarlo.")
    if len(texto) > MAX_CARACTERES:
        raise ValueError("El texto es demasiado largo: pega solo el correo (máximo 100.000 caracteres).")
    senales = [*_remitente(texto), *_enlaces(texto), *_adjuntos(texto),
               *_palabras(texto, URGENCIA, "Presión para actuar ya",
                          "Los estafadores meten prisa para que no pienses."),
               *_palabras(texto, DATOS, "Menciona datos sensibles",
                          "Ninguna entidad real pide contraseñas o códigos por correo."),
               *_palabras(texto, SALUDO, "Saludo genérico",
                          "Una entidad que te conoce suele usar tu nombre.")]
    senales = list({(s["titulo"], s["detalle"]): s for s in senales}.values())
    nivel, mensaje = _veredicto(len(senales))
    enlaces = len({u.rstrip(".,;)") for u in URL.findall(texto)} | {h for h, _ in _anclas(texto)})
    return {"senales": senales, "nivel": nivel, "mensaje": mensaje, "enlaces": enlaces}
