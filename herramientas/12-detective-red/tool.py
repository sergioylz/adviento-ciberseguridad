"""Detective de red: una captura de tráfico simulada de una oficina pequeña.
Filtra como en Wireshark, encuentra cuatro incidentes y no acuses a los inocentes.
Todo es inventado: IPs privadas y de documentación; no se captura nada real."""
import hashlib
import hmac
import operator
import random
import re
from functools import lru_cache

MAX_EXPR = 200
MAX_RESPUESTA = 100
CAPTURA_S = 3600  # una hora de captura, a partir de las 10:00

_GW = "192.168.1.1"
_MAC_GW = "02:00:00:00:01:01"
_INTRANET = "192.168.1.20"
_OFICINA = ["192.168.1.10", "192.168.1.11", "192.168.1.12", "192.168.1.13"]
_C2 = "203.0.113.77"
_ACTUALIZACIONES = "198.51.100.5"

_INVENTARIO = [
    (_GW, "router y resolvedor DNS"),
    ("192.168.1.10", "portátil de Ana"),
    ("192.168.1.11", "portátil de Marta"),
    ("192.168.1.12", "portátil de Luis"),
    ("192.168.1.13", "portátil de Sara"),
    (_INTRANET, "servidor de la intranet (solo HTTP)"),
    ("192.168.1.30", "impresora de red"),
    ("192.168.1.50", "cámara IP de la entrada"),
    ("192.168.1.66", "equipo sin identificar"),
]

_CAMPOS = {"proto": str, "src": str, "dst": str, "mac": str, "info": str, "t": str, "dport": int, "len": int}
_OPERADORES = {"==": operator.eq, "!=": operator.ne, ">=": operator.ge, "<=": operator.le,
               ">": operator.gt, "<": operator.lt, "contains": lambda dato, valor: valor in dato}
_CONDICION = re.compile(r"^\s*(\w+)\s*(==|!=|>=|<=|>|<|contains)\s*(.*?)\s*$", re.I)

_CASOS = {
    "arp": {
        "titulo": "Alguien se hace pasar por el router",
        "pregunta": "¿Qué IP tiene el equipo que suplanta al router (192.168.1.1)?",
        "huella": "9b45101315171aeba9aee6186e015f23408d24851037e3f8c6fa8ede22bb3da7",
        "pistas": ["Filtra por proto == arp.",
                   "Mira las respuestas que dicen dónde está 192.168.1.1: ¿todas dan la misma dirección MAC?",
                   "Un router legítimo tiene una sola MAC. Busca el equipo que contesta con otra."],
        "explicacion": ("Ese equipo respondía «el router soy yo» con su propia MAC sin que nadie preguntara "
                        "(ARP spoofing), y así todo el tráfico pasaba por él antes de llegar al router. "
                        "Defensas: inspección dinámica de ARP en los conmutadores y cifrar siempre (HTTPS, VPN)."),
        "señuelos": {"192.168.1.30": "La impresora solo anuncia su propia dirección al arrancar: su IP y su MAC coinciden, no suplanta a nadie.",
                     _MAC_GW: "Esa es la MAC del router de verdad. Busca a quien responde en su nombre con otra.",
                     _GW: "Ese es el router de verdad. Busca a quien responde en su nombre."},
    },
    "dns": {
        "titulo": "Datos que salen escondidos en las consultas DNS",
        "pregunta": "¿Qué IP interna está sacando datos por DNS?",
        "huella": "734d6b3fb4778119bbf7010d94157466f40f860a003f057574e1d066d58b6c3d",
        "pistas": ["Filtra por proto == dns y mira las estadísticas por origen.",
                   "Las consultas normales llevan nombres cortos. Busca dominios con cadenas largas de letras y números.",
                   "Una CDN usa un subdominio de unos 12 caracteres; aquí hay uno de 32, siempre bajo el mismo dominio raro."],
        "explicacion": ("Ese equipo metía datos robados en el nombre de cada consulta DNS: un túnel hacia un dominio "
                        "que controla el atacante. Como DNS casi nunca se bloquea, pasa desapercibido. "
                        "Defensas: vigilar longitud, frecuencia y dominios raros, y obligar a usar el resolvedor interno."),
        "señuelos": {"192.168.1.10": "Ese equipo consulta nombres de una CDN: subdominios cortos, pocos y de un dominio de uso normal. Compara tamaño y frecuencia."},
    },
    "creds": {
        "titulo": "Una contraseña viaja a la vista de todos",
        "pregunta": "¿Qué contraseña se envía sin cifrar a la intranet?",
        "huella": "edf09caf37419427656ee02134513ff83c6d75b3155638681ac17d2f0e66e065",
        "pistas": ["Filtra por proto == http.",
                   "Los POST llevan datos en el cuerpo: busca info contains POST.",
                   "Entre los POST hay un inicio de sesión. Mira qué viaja en el campo clave."],
        "explicacion": ("La clave viajó por HTTP sin cifrar, así que cualquiera en la red (como el equipo del caso ARP) "
                        "la puede leer. Defensas: HTTPS en todo, también en la intranet, y doble factor para que una clave "
                        "filtrada no baste."),
        "señuelos": {"horario+verano": "Eso es una búsqueda en la intranet, no una contraseña. Mira el POST a /login."},
    },
    "beacon": {
        "titulo": "Un dispositivo llama a casa",
        "pregunta": "¿Qué IP externa es el servidor de mando y control?",
        "huella": "0c25434b09c62046f88142b1412b949ea7e9bc61479d71b2b74ab8dbc3d2d946",
        "pistas": ["Filtra por proto == tls y pide las estadísticas por destino.",
                   "Una persona navega a ratos irregulares; un programa llama cada x segundos exactos.",
                   "Filtra por src == 192.168.1.50 y mira la hora y el tamaño de cada paquete."],
        "explicacion": ("La cámara llama cada 60 segundos con paquetes del mismo tamaño: una baliza (beacon) "
                        "que pide órdenes a un servidor de mando y control. Defensas: segmentar los dispositivos IoT, "
                        "bloquear la salida que no necesitan y alertar por periodicidad."),
        "señuelos": {_ACTUALIZACIONES: "Es un servidor de actualizaciones: tráfico irregular y grande, como descargar un parche. Una baliza es regular y pequeña."},
    },
}


def _huella(texto):
    return hashlib.sha256(texto.casefold().encode()).hexdigest()


def _hora(seg):
    return f"{10 + seg // 3600:02d}:{seg % 3600 // 60:02d}:{seg % 60:02d}"


def _mac(ip):
    return _MAC_GW if ip == _GW else "02:00:00:00:00:%02x" % int(ip.rsplit(".", 1)[1])


def _ruido(r, add):
    dominios = ["intranet.ejemplo.test", "correo.ejemplo.test", "www.noticias-ejemplo.test",
                "actualizaciones.ejemplo.test", "mapas-ejemplo.test", "cdn-ejemplo.net"]
    for _ in range(90):
        seg, host, dom = r.randrange(CAPTURA_S), r.choice(_OFICINA), r.choice(dominios)
        add(seg, host, _GW, "DNS", 53, 62 + len(dom), f"Consulta A {dom}")
        add(seg, _GW, host, "DNS", r.randrange(49152, 65535), 78 + len(dom),
            f"Respuesta A {dom} → 198.51.100.{r.randrange(20, 250)}")
    for _ in range(150):
        add(r.randrange(CAPTURA_S), r.choice(_OFICINA), f"198.51.100.{r.randrange(20, 250)}", "TLS", 443,
            r.randrange(80, 1400), "Datos de aplicación cifrados")
    for _ in range(25):
        seg, host = r.randrange(CAPTURA_S), r.choice(["192.168.1.10", "192.168.1.13"])
        ruta = r.choice(["/", "/noticias", "/horarios", "/vacaciones"])
        add(seg, host, _INTRANET, "HTTP", 80, 300 + r.randrange(80), f"GET {ruta} HTTP/1.1")
        add(seg, _INTRANET, host, "HTTP", r.randrange(49152, 65535), 900 + r.randrange(500), "HTTP/1.1 200 OK")
    for seg in (130, 1420, 2650):  # un POST inocente: es un buscador, no un login
        add(seg, "192.168.1.13", _INTRANET, "HTTP", 80, 340, "POST /buscar HTTP/1.1  q=horario+verano")
    for _ in range(20):
        seg, host = r.randrange(CAPTURA_S), r.choice(_OFICINA)
        add(seg, host, "difusión", "ARP", 0, 42, f"¿Quién tiene {_GW}? Díselo a {host}")
        add(seg + 1, _GW, host, "ARP", 0, 42, f"{_GW} está en {_MAC_GW}")
    for seg in range(60, CAPTURA_S, 600):  # la impresora se anuncia: coincide IP y MAC
        add(seg, "192.168.1.30", "difusión", "ARP", 0, 42, f"192.168.1.30 está en {_mac('192.168.1.30')} (anuncio)")


def _incidentes(r, add):
    for i in range(30):
        add(1500 + i * 7 + r.randrange(3), "192.168.1.66", "difusión", "ARP", 0, 42, f"{_GW} está en {_mac('192.168.1.66')}")
    add(1010, "192.168.1.11", _INTRANET, "HTTP", 80, 410, "POST /login HTTP/1.1  usuario=marta&clave=Verano2024!")
    add(1011, _INTRANET, "192.168.1.11", "HTTP", 50321, 640, "HTTP/1.1 302 Found")
    for i in range(60):
        dom = "".join(r.choice("0123456789abcdef") for _ in range(32)) + ".t.exfil-ejemplo.test"
        add(2000 + i * 10, "192.168.1.12", _GW, "DNS", 53, 62 + len(dom), f"Consulta A {dom}")
    for i in range(30):
        dom = "".join(r.choice("0123456789abcdef") for _ in range(12)) + ".cdn-ejemplo.net"
        add(r.randrange(CAPTURA_S), "192.168.1.10", _GW, "DNS", 53, 62 + len(dom), f"Consulta A {dom}")
    for seg in range(20, CAPTURA_S, 60):
        add(seg, "192.168.1.50", _C2, "TLS", 443, 118, "Datos de aplicación cifrados")
    for seg in (310, 905, 1790, 2260, 3100):
        add(seg, "192.168.1.10", _ACTUALIZACIONES, "TLS", 443, 1400, "Datos de aplicación cifrados")


@lru_cache(maxsize=4)
def _captura(semilla):
    r = random.Random(semilla)
    ev = []

    def add(seg, src, dst, proto, dport, largo, info):
        ev.append((seg, src, dst, proto, dport, largo, info))

    _ruido(r, add)
    _incidentes(r, add)
    return tuple({"n": n, "t": _hora(e[0]), "src": e[1], "dst": e[2], "mac": _mac(e[1]), "proto": e[3],
                  "dport": e[4], "len": e[5], "info": e[6]}
                 for n, e in enumerate(sorted(ev, key=lambda e: e[0]), 1))


def _semilla(semilla):
    if type(semilla) is not int or not 1 <= semilla <= 100:
        raise ValueError("La semilla debe ser un entero entre 1 y 100.")
    return semilla


def _condicion(texto):
    m = _CONDICION.match(texto)
    if not m:
        raise ValueError(f"No entiendo «{texto.strip()}». Usa campo == valor, por ejemplo proto == dns.")
    campo, op, valor = m.group(1).lower(), m.group(2).lower(), m.group(3).strip("\"' ")
    if campo not in _CAMPOS:
        raise ValueError(f"Campo desconocido: {campo}. Campos: {', '.join(_CAMPOS)}.")
    if _CAMPOS[campo] is int:
        if op == "contains":
            raise ValueError(f"{campo} es un número: usa ==, !=, >, <, >= o <=.")
        if not valor.isdigit():
            raise ValueError(f"{campo} necesita un número, no «{valor}».")
        return campo, op, int(valor)
    if op in (">", "<", ">=", "<=") and campo != "t":
        raise ValueError(f"{campo} es texto: usa ==, != o contains.")
    return campo, op, valor.lower()


def _cumple(paquete, condicion):
    campo, op, valor = condicion
    dato = paquete[campo]
    return _OPERADORES[op](dato.lower() if isinstance(dato, str) else dato, valor)


def filtrar(expr="", semilla=1):
    """Paquetes que cumplen todas las condiciones de expr (separadas por «and»)."""
    if not isinstance(expr, str):
        raise TypeError("El filtro debe ser texto.")
    if len(expr) > MAX_EXPR:
        raise ValueError("El filtro es demasiado largo.")
    captura = _captura(_semilla(semilla))
    if not expr.strip():
        return list(captura)
    condiciones = [_condicion(c) for c in re.split(r"\s+and\s+", expr.strip(), flags=re.I)]
    return [p for p in captura if all(_cumple(p, c) for c in condiciones)]


def estadisticas(campo, expr="", semilla=1):
    """Los 8 valores más repetidos de un campo entre los paquetes filtrados."""
    if campo not in _CAMPOS or campo in ("info", "t"):
        raise ValueError("Elige src, dst, proto, mac, dport o len.")
    cuentas = {}
    for p in filtrar(expr, semilla):
        cuentas[p[campo]] = cuentas.get(p[campo], 0) + 1
    top = sorted(cuentas.items(), key=lambda kv: (-kv[1], str(kv[0])))[:8]
    return [{"valor": str(v), "cuenta": c} for v, c in top]


def inventario():
    return [{"ip": ip, "papel": papel} for ip, papel in _INVENTARIO]


def casos():
    return [{"id": k, "titulo": c["titulo"], "pregunta": c["pregunta"], "pistas": list(c["pistas"])}
            for k, c in _CASOS.items()]


def comprobar(caso, respuesta):
    """Corrige la respuesta de un caso. Si es un señuelo, explica por qué no es."""
    if caso not in _CASOS:
        raise ValueError("Caso desconocido.")
    if not isinstance(respuesta, str):
        raise TypeError("La respuesta debe ser texto.")
    if len(respuesta) > MAX_RESPUESTA:
        raise ValueError("La respuesta es demasiado larga.")
    c, dada = _CASOS[caso], respuesta.strip()
    if not dada:
        raise ValueError("Escribe una respuesta.")
    if hmac.compare_digest(_huella(dada), c["huella"]):
        return {"correcto": True, "explicacion": c["explicacion"]}
    for pista, motivo in c["señuelos"].items():
        if pista.casefold() == dada.casefold():
            return {"correcto": False, "explicacion": motivo}
    return {"correcto": False, "explicacion": "No es esa. Revisa la captura con otros filtros o abre una pista."}
