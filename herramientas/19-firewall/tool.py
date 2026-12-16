"""Cortafuegos: escribe reglas y comprueba qué tráfico dejan pasar. Gana la primera regla que coincide.
Todo es una simulación con IPs de documentación (RFC 5737 y 10.0.0.0/8): no se toca ninguna red real."""
import base64
import ipaddress
import json

REGLAS_MAX = 40
TEXTO_MAX = 4000
ACCIONES = {"permitir": True, "bloquear": False}
PROTOS = ("tcp", "udp", "icmp", "todos")
_B = "QURWe2NpZXJyYS10b2RvLWFicmUtbG8tanVzdG8tMTl9"

WEB, DB = "10.0.0.10", "10.0.0.20"


def _p(proto, origen, destino, puerto, esperado, desc):
    return {"proto": proto, "origen": origen, "destino": destino, "puerto": puerto,
            "esperado": "permitir" if esperado else "bloquear", "desc": desc}


_NIVELES = [
    {"id": 1, "titulo": "Nivel 1 · El servidor web", "politica": "bloquear", "max": 3,
     "historia": f"Tu servidor web ({WEB}) solo debe ofrecer páginas, por HTTP (80) y HTTPS (443). Por política, todo lo que no permitas se bloquea.",
     "objetivo": "Deja pasar solo la web y bloquea todo lo demás.",
     "trafico": [_p("tcp", "198.51.100.20", WEB, 80, 1, "Visita la web por HTTP"), _p("tcp", "203.0.113.9", WEB, 443, 1, "Visita la web por HTTPS"),
                 _p("tcp", "45.33.1.1", WEB, 80, 1, "Otra visita por HTTP"), _p("tcp", "203.0.113.9", WEB, 22, 0, "Intento de entrar por SSH"),
                 _p("tcp", "198.51.100.20", WEB, 3306, 0, "Intento de llegar a una base de datos"), _p("udp", "192.0.2.4", WEB, 53, 0, "Consulta DNS al servidor"),
                 _p("tcp", "45.33.1.1", WEB, 8080, 0, "Puerto alternativo sin usar"), _p("tcp", "45.33.1.1", WEB, 135, 0, "Puerto de Windows expuesto"),
                 _p("tcp", "192.0.2.4", WEB, 300, 0, "Puerto aleatorio")],
     "pistas": ["Con política «bloquear» solo hay que permitir lo necesario: dos puertos.",
                "Formato: permitir tcp cualquiera 10.0.0.10 80",
                "Dos reglas: una para el puerto 80 y otra para el 443. Un rango 80-443 dejaría pasar más de lo debido."],
     "explicacion": "El principio de mínimo privilegio aplicado a la red: política por defecto de bloqueo y abrir solo lo imprescindible. Cada puerto abierto de más es superficie de ataque."},
    {"id": 2, "titulo": "Nivel 2 · SSH solo desde la oficina", "politica": "bloquear", "max": 4,
     "historia": f"Además de la web, el equipo administra el servidor ({WEB}) por SSH (22). Solo debe poder hacerlo la oficina, cuya IP pública es 198.51.100.7.",
     "objetivo": "Permite web para todo el mundo, SSH solo desde la IP de la oficina y bloquea el resto.",
     "trafico": [_p("tcp", "203.0.113.9", WEB, 80, 1, "Visita la web"), _p("tcp", "45.33.1.1", WEB, 443, 1, "Visita la web segura"),
                 _p("tcp", "198.51.100.7", WEB, 22, 1, "Admin desde la oficina por SSH"), _p("tcp", "203.0.113.9", WEB, 22, 0, "SSH desde internet"),
                 _p("tcp", "198.51.100.8", WEB, 22, 0, "SSH desde una IP vecina de la oficina"), _p("tcp", "198.51.100.250", WEB, 22, 0, "SSH desde la misma red /24"),
                 _p("tcp", "198.51.100.7", WEB, 3306, 0, "La oficina intenta llegar a la base de datos"), _p("udp", "198.51.100.7", WEB, 53, 0, "DNS desde la oficina"),
                 _p("tcp", "45.33.1.1", WEB, 135, 0, "Puerto de Windows expuesto")],
     "pistas": ["Necesitas tres permisos: 80, 443 y SSH. Este último limitado a una sola IP.",
                "Una IP concreta se escribe tal cual: 198.51.100.7. Si pones la red entera (/24) dejarás pasar a más gente.",
                "permitir tcp 198.51.100.7 10.0.0.10 22, más las dos reglas web del nivel anterior."],
     "explicacion": "Restringir por origen es una de las defensas más baratas: aunque haya una contraseña débil, el SSH ni siquiera responde a quien no está en la lista."},
    {"id": 3, "titulo": "Nivel 3 · El atacante insistente", "politica": "permitir", "max": 2,
     "historia": "Esta red tiene política «permitir» (todo pasa salvo lo que bloquees). Los registros muestran a 203.0.113.66 probando de todo: TCP, UDP y ping. Sus vecinos 203.0.113.65 y .67 son clientes legítimos.",
     "objetivo": "Bloquea a ese atacante en todos los protocolos sin molestar a nadie más.",
     "trafico": [_p("tcp", "203.0.113.66", WEB, 80, 0, "Atacante pide la web"), _p("tcp", "203.0.113.66", WEB, 22, 0, "Atacante prueba SSH"),
                 _p("udp", "203.0.113.66", WEB, 53, 0, "Atacante lanza UDP"), _p("icmp", "203.0.113.66", WEB, 0, 0, "Atacante hace ping"),
                 _p("tcp", "203.0.113.66", DB, 3306, 0, "Atacante prueba la base de datos"), _p("tcp", "203.0.113.65", WEB, 443, 1, "Cliente legítimo (vecino)"),
                 _p("tcp", "203.0.113.67", WEB, 80, 1, "Cliente legítimo (vecino)"), _p("tcp", "8.8.8.8", WEB, 80, 1, "Visita cualquiera"),
                 _p("tcp", "10.0.0.5", WEB, 22, 1, "Tráfico interno")],
     "pistas": ["Una sola regla basta si el protocolo es «todos» y el puerto «*».",
                "Para una IP exacta no uses /24: bloquearías también a los vecinos legítimos.",
                "bloquear todos 203.0.113.66 cualquiera *"],
     "explicacion": "Los bloqueos puntuales son útiles ante un abuso concreto, pero ojo con el tamaño: bloquear una red entera por una IP genera daños colaterales. Y un atacante cambia de IP fácilmente."},
    {"id": 4, "titulo": "Nivel 4 · Excepciones y orden", "politica": "permitir", "max": 3,
     "historia": f"Toda la red 192.0.2.0/24 está generando abuso contra la web ({WEB}), pero tu socio 192.0.2.50 de esa red necesita entrar por HTTPS (443). La política es «permitir».",
     "objetivo": "Bloquea esa red hacia la web, con una excepción para el socio solo en el 443. Recuerda: gana la primera regla que coincide.",
     "trafico": [_p("tcp", "192.0.2.50", WEB, 443, 1, "El socio entra por HTTPS"), _p("tcp", "192.0.2.50", WEB, 22, 0, "El socio intenta SSH"),
                 _p("tcp", "192.0.2.50", WEB, 80, 0, "El socio por HTTP"), _p("tcp", "192.0.2.7", WEB, 443, 0, "Otro de esa red por HTTPS"),
                 _p("tcp", "192.0.2.7", WEB, 80, 0, "Otro de esa red por HTTP"), _p("tcp", "192.0.2.200", WEB, 22, 0, "Otro más, por SSH"),
                 _p("tcp", "192.0.2.7", DB, 3306, 1, "Esa red hacia otro servidor (no se bloquea)"), _p("tcp", "192.0.3.9", WEB, 80, 1, "Red vecina distinta"),
                 _p("tcp", "8.8.4.4", WEB, 80, 1, "Visita cualquiera")],
     "pistas": ["Necesitas una regla de permiso (el socio) y otra de bloqueo (la red).",
                "El orden importa: la excepción debe ir antes que el bloqueo general.",
                "permitir tcp 192.0.2.50 10.0.0.10 443  y después  bloquear todos 192.0.2.0/24 10.0.0.10 *"],
     "explicacion": "Las reglas se evalúan de arriba abajo y la primera que coincide decide. Lo específico va primero, lo general después. Un orden equivocado deja las excepciones sin efecto."},
    {"id": 5, "titulo": "Nivel 5 · La zona DMZ", "politica": "bloquear", "max": 6,
     "historia": f"Diseña el cortafuegos de una red completa: web pública ({WEB}), base de datos privada ({DB}) y una oficina 10.0.1.0/24. La política es «bloquear».",
     "objetivo": "Web pública en 80 y 443; la web llega a la base de datos (3306); la oficina entra a la web por SSH; la web puede salir por 443 a actualizarse. La base de datos no debe ser visible ni salir a internet.",
     "trafico": [_p("tcp", "198.51.100.20", WEB, 80, 1, "Visita la web"), _p("tcp", "203.0.113.9", WEB, 443, 1, "Visita la web segura"),
                 _p("tcp", WEB, DB, 3306, 1, "La web consulta la base de datos"), _p("tcp", "10.0.1.15", WEB, 22, 1, "La oficina administra la web"),
                 _p("tcp", WEB, "198.51.100.50", 443, 1, "La web descarga actualizaciones"), _p("tcp", "203.0.113.9", DB, 3306, 0, "Internet intenta llegar a la base de datos"),
                 _p("tcp", "10.0.1.15", DB, 3306, 0, "La oficina intenta la base de datos directamente"), _p("tcp", WEB, DB, 22, 0, "La web intenta SSH a la base de datos"),
                 _p("tcp", "203.0.113.9", WEB, 22, 0, "SSH desde internet"), _p("tcp", DB, "8.8.8.8", 443, 0, "La base de datos intenta salir a internet"),
                 _p("tcp", "198.51.100.20", WEB, 8080, 0, "Puerto sin usar"), _p("tcp", "198.51.100.20", WEB, 300, 0, "Puerto aleatorio")],
     "pistas": ["Piensa en cinco flujos de tráfico permitidos y nada más.",
                "Cada flujo es una regla: web 80, web 443, web hacia base de datos 3306, oficina por SSH a la web, y web saliente por 443.",
                "permitir tcp 10.0.1.0/24 10.0.0.10 22  y  permitir tcp 10.0.0.10 10.0.0.20 3306, además de las de la web y la salida 443."],
     "explicacion": "Esto es una DMZ en miniatura: lo expuesto a internet (la web) está separado de lo sensible (la base de datos), que solo habla con quien debe. Si hackean la web, el daño tiene que cruzar otra barrera."},
]


def _parte(txt, n):
    if txt == "cualquiera":
        return None
    try:
        return ipaddress.ip_network(txt, strict=False) if "/" in txt else ipaddress.ip_network(txt + "/32")
    except ValueError:
        raise ValueError(f"Línea {n}: «{txt[:30]}» no es una IP o red válida (usa 10.0.0.5, 10.0.0.0/24 o cualquiera).") from None


def _puerto(txt, n):
    if txt == "*":
        return None
    a, sep, b = txt.partition("-")
    if not (a.isascii() and a.isdigit()) or (sep and not (b.isascii() and b.isdigit())):
        raise ValueError(f"Línea {n}: puerto «{txt[:20]}» no válido (usa *, 80 o 8000-8100).")
    lo, hi = int(a), int(b or a)
    if not 0 <= lo <= hi <= 65535:
        raise ValueError(f"Línea {n}: el puerto debe estar entre 0 y 65535 y el rango de menor a mayor.")
    return lo, hi


def _parsear(texto):
    if not isinstance(texto, str):
        raise TypeError("Las reglas deben ser texto.")
    if len(texto) > TEXTO_MAX:
        raise ValueError(f"Las reglas superan {TEXTO_MAX} caracteres.")
    reglas = []
    for n, linea in enumerate(texto.splitlines(), 1):
        linea = linea.split("#", 1)[0].strip().lower()
        if not linea:
            continue
        t = linea.split()
        if len(t) != 5:
            raise ValueError(f"Línea {n}: se esperan 5 campos: accion protocolo origen destino puerto.")
        accion, proto, org, dst, pto = t
        if accion not in ACCIONES:
            raise ValueError(f"Línea {n}: la acción debe ser permitir o bloquear.")
        if proto not in PROTOS:
            raise ValueError(f"Línea {n}: protocolo «{proto[:10]}» no válido (tcp, udp, icmp o todos).")
        puerto = _puerto(pto, n)
        if proto == "icmp" and puerto is not None:
            raise ValueError(f"Línea {n}: ICMP no tiene puertos: usa *.")
        reglas.append({"n": len(reglas) + 1, "linea": linea, "permitir": ACCIONES[accion], "proto": proto,
                       "origen": _parte(org, n), "destino": _parte(dst, n), "puerto": puerto})
        if len(reglas) > REGLAS_MAX:
            raise ValueError(f"Demasiadas reglas (máximo {REGLAS_MAX}).")
    return reglas


def _coincide(r, p):
    if r["proto"] not in ("todos", p["proto"]):
        return False
    if r["origen"] is not None and ipaddress.ip_address(p["origen"]) not in r["origen"]:
        return False
    if r["destino"] is not None and ipaddress.ip_address(p["destino"]) not in r["destino"]:
        return False
    return r["puerto"] is None or r["puerto"][0] <= p["puerto"] <= r["puerto"][1]


def _decidir(reglas, politica, p):
    for r in reglas:
        if _coincide(r, p):
            return ("permitir" if r["permitir"] else "bloquear"), r["n"]
    return politica, 0


def _nivel(n):
    if type(n) is not int or not 1 <= n <= len(_NIVELES):
        raise ValueError("Nivel desconocido.")
    return _NIVELES[n - 1]


def niveles():
    return [{k: m[k] for k in ("id", "titulo", "historia", "objetivo", "politica", "max", "explicacion")}
            | {"n_pistas": len(m["pistas"]), "n_trafico": len(m["trafico"])} for m in _NIVELES]


def trafico(nivel):
    return [{k: p[k] for k in ("proto", "origen", "destino", "puerto", "desc")} for p in _nivel(nivel)["trafico"]]


def pista(nivel, i):
    p = _nivel(nivel)["pistas"]
    if type(i) is not int or not 0 <= i < len(p):
        raise ValueError("Pista inexistente.")
    return p[i]


def evaluar(nivel, reglas):
    """Pasa el tráfico del nivel por las reglas y dice qué paquetes se han decidido mal."""
    m = _nivel(nivel)
    rs = _parsear(reglas)
    filas, fallos = [], 0
    for i, p in enumerate(m["trafico"], 1):
        v, n = _decidir(rs, m["politica"], p)
        ok = v == p["esperado"]
        fallos += not ok
        filas.append({"n": i, "desc": p["desc"], "esperado": p["esperado"], "obtenido": v, "regla": n, "ok": ok})
    exceso = len(rs) > m["max"]
    return {"ok": fallos == 0 and not exceso, "fallos": fallos, "total": len(filas), "reglas": len(rs),
            "max": m["max"], "exceso": exceso, "filas": filas}


def probar(politica, reglas, proto, origen, destino, puerto):
    """Taller: veredicto de un paquete suelto contra tus reglas."""
    if politica not in ACCIONES:
        raise ValueError("La política debe ser permitir o bloquear.")
    if proto not in ("tcp", "udp", "icmp"):
        raise ValueError("Protocolo no válido.")
    for v in (origen, destino):
        try:
            ipaddress.ip_address(str(v).strip())
        except ValueError:
            raise ValueError(f"«{str(v)[:30]}» no es una IP válida.") from None
    if type(puerto) is not int or not 0 <= puerto <= 65535:
        raise ValueError("El puerto debe ser un número entre 0 y 65535.")
    p = {"proto": proto, "origen": origen.strip(), "destino": destino.strip(), "puerto": 0 if proto == "icmp" else puerto}
    v, n = _decidir(_parsear(reglas), politica, p)
    return {"veredicto": v, "regla": n}


def bandera(datos):
    d = json.loads(datos)
    if not isinstance(d, dict):
        raise ValueError("Formato no válido.")
    for n in range(1, len(_NIVELES) + 1):
        if not evaluar(n, str(d.get(str(n), "")))["ok"]:
            raise ValueError(f"El nivel {n} no está resuelto.")
    return {"bandera": base64.b64decode(_B).decode()}
