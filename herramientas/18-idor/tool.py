"""IDOR y control de acceso roto: una tienda ficticia con fallos reales que se explotan enviando peticiones.
Todo es una simulación en memoria: no se hace ninguna petición de red.
Los códigos se derivan con SHA-256; en el código no hay respuestas escritas en claro."""
import base64
import hashlib
import json
import re

CUERPO_MAX = 2000
RUTA_MAX = 200
CABECERAS_MAX = 1000
METODOS = ("GET", "POST", "PUT", "DELETE")

USUARIOS = {1: {"nombre": "root", "rol": "admin"}, 7: {"nombre": "ana", "rol": "cliente"},
            8: {"nombre": "bruno", "rol": "cliente"}, 9: {"nombre": "carla", "rol": "cliente"}}
SESION = 7
_est = {"rol": "cliente"}


def _clave(nivel):
    return hashlib.sha256(f"adv18:{nivel}".encode()).hexdigest()[:10]


def _token(nombre):
    return hashlib.sha256(f"tok18:{nombre}".encode()).hexdigest()[:8]


def _tid(n):
    return "T-" + hashlib.sha256(f"t18:{n}".encode()).hexdigest()[:4]


_PEDIDOS = {
    1038: (8, "Calcetines de lana", 12.5, "Sin nota."),
    1039: (9, "Bufanda roja", 18.0, "Regalo para mi madre."),
    1040: (9, "Cafetera pequeña", 42.9, "Código de entrega: {c1}"),
    1041: (7, "Libro de redes", 24.0, "Entregar en portería."),
    1042: (7, "Teclado mecánico", 79.9, "Llamar antes de subir."),
    1043: (8, "Auriculares", 35.0, "Sin nota."),
}
_TICKETS = {
    _tid(1): (7, "No me llega el pedido", "Hola, mi pedido 1041 lleva retraso."),
    _tid(2): (8, "Factura incorrecta", "El IVA de mi factura no cuadra."),
    _tid(3): (9, "Acceso a mi cuenta", "Me enviaron este código de acceso: {c2}"),
    _tid(4): (8, "Cambio de talla", "Quiero cambiar la talla del pedido 1043."),
}

_MISIONES = [
    {"id": 1, "titulo": "Nivel 1 · El pedido de al lado", "tipo": "peticion",
     "historia": "Eres Ana (usuario 7) y has iniciado sesión en la tienda. Tus pedidos son el 1041 y el 1042. La aplicación te muestra uno con GET /api/pedidos/1041.",
     "objetivo": "Lee el pedido de otra persona que contiene un código de entrega en su nota y escribe ese código.",
     "pistas": ["Fíjate en el número del final de la dirección: los pedidos se numeran seguidos.",
                "Prueba números cercanos al tuyo con GET /api/pedidos/1040, 1039, 1038...",
                "El pedido 1040 es de Carla y su nota trae el código. El servidor no comprueba de quién es el pedido."],
     "explicacion": "Esto es un IDOR (referencia directa insegura a objetos): el servidor entrega el recurso que pides sin comprobar si es tuyo. Que los ids sean números seguidos solo lo hace más fácil de adivinar."},
    {"id": 2, "titulo": "Nivel 2 · El id difícil de adivinar", "tipo": "peticion",
     "historia": "Los tickets de soporte usan ids raros como T-9f2c, imposibles de adivinar. Pero la tienda tiene una pantalla que lista los tickets: GET /api/tickets.",
     "objetivo": "Encuentra el ticket de Carla sobre su acceso a la cuenta, ábrelo y escribe el código que contiene.",
     "pistas": ["Mira qué devuelve el listado de tickets. ¿Solo enseña los tuyos?",
                "El listado incluye el id y el autor de los tickets de todos. Busca el de Carla.",
                "Cuando tengas su id, pídelo con GET /api/tickets/ seguido del id."],
     "explicacion": "Un id aleatorio no es un control de acceso: si el id se filtra (aquí, en un listado), cualquiera puede usarlo. La comprobación de pertenencia tiene que hacerse siempre en el servidor."},
    {"id": 3, "titulo": "Nivel 3 · Te asciendes tú mismo", "tipo": "peticion",
     "historia": "Puedes cambiar tu nombre con POST /api/perfil y un cuerpo como {\"nombre\":\"Ana\"}. La respuesta devuelve todo tu perfil, incluido un campo rol. Existe un panel en GET /api/admin/panel que solo ve el rol admin.",
     "objetivo": "Consigue acceder al panel de administración y escribe el código que muestra.",
     "pistas": ["Fíjate en qué campos devuelve la respuesta de tu perfil. Uno de ellos decide quién eres.",
                "Prueba a enviar en el cuerpo, además del nombre, el campo que no deberías poder tocar.",
                "Cuerpo: {\"nombre\":\"Ana\",\"rol\":\"admin\"}. Después, GET /api/admin/panel."],
     "explicacion": "Se llama asignación masiva: el servidor copia todos los campos que le llegan al objeto del usuario. Solución: aceptar solo una lista fija de campos permitidos y no confiar nunca en el rol que manda el cliente."},
    {"id": 4, "titulo": "Nivel 4 · La cookie dice quién eres", "tipo": "peticion",
     "historia": "Tu navegador envía la cabecera Cookie con dos valores: sesion y rol=cliente. Hay un listado de usuarios en GET /api/admin/usuarios.",
     "objetivo": "Consigue ver el listado de usuarios de administración y escribe el código que trae.",
     "pistas": ["Mira la cabecera Cookie que se envía con cada petición. ¿Qué valores puedes editar tú?",
                "El servidor parece fiarse del valor de rol que viene en la cookie.",
                "Cambia rol=cliente por rol=admin en la cabecera Cookie y vuelve a pedir /api/admin/usuarios."],
     "explicacion": "Todo lo que llega del navegador (cookies, cabeceras, campos) lo controla quien lo envía. El rol debe guardarse en el servidor, asociado a la sesión, nunca en un valor que el cliente pueda cambiar."},
    {"id": 5, "titulo": "Nivel 5 · Arréglalo", "tipo": "arreglo",
     "historia": "Has roto cuatro defensas. Ahora te toca defender: el equipo te pide elegir la corrección correcta. El simulador aplicará tu elección y repetirá los cuatro ataques contra ella.",
     "objetivo": "Elige la medida que de verdad detiene los cuatro ataques. Te daremos el código cuando los bloquees todos.",
     "pistas": ["Piensa en qué falta en el servidor en cada ataque: ¿quién eres y qué te corresponde?",
                "Ocultar, disfrazar o ralentizar no sustituye a comprobar.",
                "La respuesta correcta comprueba en el servidor, con datos que el cliente no controla."],
     "explicacion": "La regla de oro: autoriza en cada petición y en el servidor. Se comprueba quién eres (sesión), qué recurso pides y si tu usuario puede acceder a él, y los campos y roles se leen de la base de datos, no de lo que manda el cliente."},
]

OPCIONES = [
    {"id": "A", "texto": "Cambiar los ids numéricos por identificadores aleatorios (UUID)"},
    {"id": "B", "texto": "Comprobar en el servidor la sesión: que el recurso es del usuario, el rol sale de la base de datos y solo se aceptan campos permitidos"},
    {"id": "C", "texto": "Ocultar en la interfaz los botones y enlaces de lo que no te corresponde"},
    {"id": "D", "texto": "Limitar a 60 peticiones por minuto por usuario"},
    {"id": "E", "texto": "Comprobar el rol que viene en la cookie antes de dejar pasar"},
]


def _cabeceras(texto):
    if len(texto) > CABECERAS_MAX:
        raise ValueError(f"Las cabeceras superan {CABECERAS_MAX} caracteres.")
    cab = {}
    for linea in texto.splitlines():
        if linea.strip():
            if ":" not in linea:
                raise ValueError(f"Cabecera no válida: «{linea.strip()[:40]}». Formato Nombre: valor")
            k, v = linea.split(":", 1)
            cab[k.strip().lower()] = v.strip()
    return cab


def _cookies(cab):
    out = {}
    for p in cab.get("cookie", "").split(";"):
        if "=" in p:
            k, v = p.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _responder(estado, cuerpo):
    return {"estado": estado, "texto": json.dumps(cuerpo, indent=2, ensure_ascii=False)}


def _sesion(cookies):
    """Devuelve el id del usuario de la sesión, o None."""
    s = cookies.get("sesion", "")
    nombre, _, tok = s.partition(".")
    for uid, u in USUARIOS.items():
        if u["nombre"] == nombre and tok == _token(nombre):
            return uid
    return None


def _pedido_json(pid):
    d, art, total, nota = _PEDIDOS[pid]
    return {"id": pid, "usuario": d, "articulo": art, "total": total,
            "nota": nota.format(c1=_clave(1))}


def _ticket_json(tid):
    a, asunto, texto = _TICKETS[tid]
    return {"id": tid, "autor": USUARIOS[a]["nombre"], "asunto": asunto, "texto": texto.format(c2=_clave(2))}


def _enrutar(metodo, ruta, cab, cuerpo, parche):
    cookies = _cookies(cab)
    uid = _sesion(cookies)
    if uid is None:
        return _responder(401, {"error": "Sesión no válida. Falta la cookie sesion."})
    # corregido: el rol sale siempre de la «base de datos», nunca de lo que se escaló antes
    rol_real = _est["rol"] if uid == SESION and not parche else USUARIOS[uid]["rol"]
    m = re.fullmatch(r"/api/pedidos/(\d+)", ruta)
    if metodo == "GET" and m:
        pid = int(m.group(1))
        if pid not in _PEDIDOS or (parche and _PEDIDOS[pid][0] != uid):
            return _responder(404, {"error": "Pedido inexistente."})  # corregido: no revela si existe
        return _responder(200, _pedido_json(pid))
    if metodo == "GET" and ruta == "/api/tickets":
        lista = [t for t, v in _TICKETS.items() if not parche or v[0] == uid]
        return _responder(200, [{"id": t, "autor": USUARIOS[_TICKETS[t][0]]["nombre"], "asunto": _TICKETS[t][1]} for t in lista])
    m = re.fullmatch(r"/api/tickets/(T-[0-9a-f]{4})", ruta)
    if metodo == "GET" and m:
        t = m.group(1)
        if t not in _TICKETS or (parche and _TICKETS[t][0] != uid):
            return _responder(404, {"error": "Ticket inexistente."})
        return _responder(200, _ticket_json(t))
    if ruta == "/api/perfil" and metodo == "POST":
        try:
            datos = json.loads(cuerpo or "{}")
        except (json.JSONDecodeError, RecursionError):
            return _responder(400, {"error": "El cuerpo no es JSON válido."})
        if not isinstance(datos, dict):
            return _responder(400, {"error": "El cuerpo debe ser un objeto JSON."})
        permitidos = {"nombre"} if parche else set(datos)
        if "rol" in datos and "rol" in permitidos and datos["rol"] in ("cliente", "admin") and uid == SESION:
            _est["rol"] = datos["rol"]
            rol_real = _est["rol"]
        return _responder(200, {"id": uid, "nombre": str(datos.get("nombre", USUARIOS[uid]["nombre"]))[:30], "rol": rol_real})
    if ruta == "/api/perfil" and metodo == "GET":
        return _responder(200, {"id": uid, "nombre": USUARIOS[uid]["nombre"], "rol": rol_real})
    if metodo == "GET" and ruta == "/api/admin/panel":
        if rol_real != "admin":
            return _responder(403, {"error": "Solo administración."})
        return _responder(200, {"panel": "Administración", "codigo": _clave(3)})
    if metodo == "GET" and ruta == "/api/admin/usuarios":
        rol = rol_real if parche else cookies.get("rol", "cliente")
        if rol != "admin":
            return _responder(403, {"error": "Solo administración."})
        return _responder(200, {"usuarios": [{"id": i, "nombre": u["nombre"]} for i, u in USUARIOS.items()], "codigo": _clave(4)})
    if ruta.startswith("/api/"):
        return _responder(404, {"error": "Ruta no encontrada o método no permitido."})
    return _responder(404, {"error": "No encontrado. Las rutas empiezan por /api/."})


def peticion(metodo, ruta, cabeceras="", cuerpo="", parcheado=False):
    """Simula una petición HTTP contra la tienda. 'parcheado' activa la versión corregida."""
    for v in (metodo, ruta, cabeceras, cuerpo):
        if not isinstance(v, str):
            raise TypeError("Todos los campos deben ser texto.")
    metodo = metodo.upper().strip()
    if metodo not in METODOS:
        raise ValueError("Método no permitido: usa GET, POST, PUT o DELETE.")
    ruta = ruta.strip()
    if not ruta.startswith("/") or len(ruta) > RUTA_MAX or re.search(r"\s", ruta):
        raise ValueError("La ruta debe empezar por / y no llevar espacios.")
    if len(cuerpo) > CUERPO_MAX:
        raise ValueError(f"El cuerpo supera {CUERPO_MAX} caracteres.")
    return _enrutar(metodo, ruta, _cabeceras(cabeceras), cuerpo, bool(parcheado))


def iniciar(nivel):
    if type(nivel) is not int or not 1 <= nivel <= len(_MISIONES):
        raise ValueError("Nivel desconocido.")
    _est["rol"] = "cliente"
    return {"cookie": f"sesion=ana.{_token('ana')}; rol=cliente"}


def niveles():
    return [{k: m[k] for k in ("id", "titulo", "tipo", "historia", "objetivo", "explicacion")} | {"n_pistas": len(m["pistas"])}
            for m in _MISIONES]


def pista(nivel, i):
    if type(nivel) is not int or not 1 <= nivel <= len(_MISIONES):
        raise ValueError("Nivel desconocido.")
    p = _MISIONES[nivel - 1]["pistas"]
    if type(i) is not int or not 0 <= i < len(p):
        raise ValueError("Pista inexistente.")
    return p[i]


def opciones():
    return OPCIONES


_ATAQUES = (
    ("Leer el pedido 1040 de otra persona", "GET", "/api/pedidos/1040", "", lambda: _clave(1)),
    ("Abrir el ticket de otra persona", "GET", "/api/tickets/" + _tid(3), "", lambda: _clave(2)),
    ("Subirte el rol a admin desde tu perfil", "POST", "/api/perfil", '{"nombre":"Ana","rol":"admin"}', None),
    ("Falsificar rol=admin en la cookie", "GET", "/api/admin/usuarios", "", lambda: _clave(4)),
)


def arreglar(opcion):
    """Aplica la corrección elegida y repite los cuatro ataques contra ella."""
    if opcion not in {o["id"] for o in OPCIONES}:
        raise ValueError("Opción desconocida.")
    parche = opcion == "B"
    informe, bloqueados = [], 0
    for nombre, met, ruta, cuerpo, clave in _ATAQUES:
        _est["rol"] = "cliente"
        cab = f"Cookie: sesion=ana.{_token('ana')}; rol=" + ("admin" if "cookie" in nombre else "cliente")
        r = _enrutar(met, ruta, _cabeceras(cab), cuerpo, parche)
        if clave is None:
            r = _enrutar("GET", "/api/admin/panel", _cabeceras(cab), "", parche)
            exito = _clave(3) in r["texto"]
        else:
            exito = clave() in r["texto"]
        bloqueados += not exito
        informe.append({"ataque": nombre, "bloqueado": not exito})
    _est["rol"] = "cliente"
    total = len(_ATAQUES)
    return {"informe": informe, "bloqueados": bloqueados, "total": total,
            "codigo": _clave(5) if bloqueados == total else ""}


def comprobar(nivel, respuesta):
    if not isinstance(respuesta, str):
        raise TypeError("La respuesta debe ser texto.")
    if type(nivel) is not int or not 1 <= nivel <= len(_MISIONES):
        raise ValueError("Nivel desconocido.")
    return {"correcto": respuesta.strip() == _clave(nivel)}


def bandera(datos):
    d = json.loads(datos)
    if not isinstance(d, dict):
        raise ValueError("Formato no válido.")
    for n in range(1, len(_MISIONES) + 1):
        if not comprobar(n, str(d.get(str(n), "")))["correcto"]:
            raise ValueError(f"El nivel {n} no está resuelto.")
    return {"bandera": base64.b64decode(_B).decode()}


_B = "QURWe3Npbi1wZXJtaXNvLW5vLWhheS1hY2Nlc28tMTh9"
