"""Día 11 - Mini SIEM defensivo sobre registros de un servidor ficticio."""

import json
import random
from collections import Counter


_TIPOS = ("ssh_fallo", "ssh_ok", "http", "firewall", "salida")
_OFICINA = "192.0.2.10"
_ESCANER = "10.0.0.20"
_BACKUP = "10.0.0.30"
_SERVIDOR_BACKUP = "10.0.0.31"


def _hora(t):
    return f"{t // 3600:02d}:{t // 60 % 60:02d}:{t % 60:02d}"


def _escenario(semilla):
    rng = random.Random(semilla)
    eventos = []
    incidentes = []

    def evento(t, ip, tipo, detalle, bytes_=0, usuario=None):
        eventos.append({"t": t, "hora": _hora(t), "ip": ip, "usuario": usuario,
                        "tipo": tipo, "detalle": detalle, "bytes": bytes_})

    def incidente(id_, nombre, ip, descripcion):
        incidentes.append({"id": id_, "nombre": nombre, "ip": ip,
                           "descripcion": descripcion})
        return ip

    empleados = ("ana", "luis", "marta")
    for _ in range(430):
        ruta = rng.choice(("/", "/tienda", f"/producto?id={rng.randint(1, 80)}", "/login"))
        ip = f"192.0.2.{rng.randint(40, 180)}"
        evento(rng.randrange(86400), ip, "http", f"GET {ruta} HTTP 200",
               rng.randint(200, 30_000))

    for hora in range(8, 20):
        for offset in range(0, 3600, 1200):
            usuario = rng.choice(empleados)
            t = hora * 3600 + offset + rng.randrange(120)
            evento(t, _OFICINA, "ssh_ok", "Inicio de sesión correcto", usuario=usuario)
            if hora % 3 == 0 and offset == 0:
                evento(t - 3, _OFICINA, "ssh_fallo", "Contraseña incorrecta", usuario=usuario)

    for hora in range(24):
        for _ in range(3):
            ip = f"10.0.0.{rng.randint(40, 90)}"
            evento(hora * 3600 + rng.randrange(3600), ip, "salida",
                   "Destino 198.51.100.10 · transferencia habitual", rng.randint(1_000, 900_000))

    ip = incidente("fuerza_bruta", "Fuerza bruta SSH", f"198.51.100.{rng.randint(100, 220)}",
                   "Ráfaga de contraseñas incorrectas para root y admin, seguida de un acceso.")
    inicio = 9 * 3600 + rng.randrange(1800)
    for i in range(40):
        evento(inicio + i * 3, ip, "ssh_fallo", "Contraseña incorrecta",
               usuario=("root", "admin")[i % 2])
    evento(inicio + 120, ip, "ssh_ok", "Inicio de sesión correcto", usuario="root")

    ip = incidente("escaneo_puertos", "Escaneo de puertos", f"203.0.113.{rng.randint(100, 220)}",
                   "Una IP externa recibe denegaciones en decenas de puertos distintos.")
    inicio = 13 * 3600 + rng.randrange(1800)
    for i, puerto in enumerate(rng.sample(range(1, 65536), 60)):
        evento(inicio + i // 2, ip, "firewall", f"Denegado TCP al puerto {puerto}")

    ip = incidente("ataque_web", "Ataque web", f"192.0.2.{rng.randint(200, 250)}",
                   "Peticiones con patrones sospechosos y respuestas HTTP 404 y 500.")
    inicio = 17 * 3600 + rng.randrange(1800)
    rutas = ("/login?q=' OR 1=1", "/producto?id=1 UNION SELECT",
             "/../../etc/passwd", "/tienda?q=<script>")
    for i in range(25):
        codigo = 404 if i % 2 else 500
        evento(inicio + i * 7, ip, "http", f"GET {rutas[i % len(rutas)]} HTTP {codigo}", 512)

    ip = incidente("exfiltracion", "Exfiltración", f"10.0.0.{rng.randint(100, 150)}",
                   "Un equipo interno transfiere cientos de MB a un destino externo de madrugada.")
    evento(3 * 3600 + rng.randrange(1800), ip, "salida",
           "Destino 203.0.113.15 · transferencia", rng.randint(240_000_000, 390_000_000))

    for i in range(6):
        evento(11 * 3600 + i * 5, _OFICINA, "ssh_fallo", "Contraseña incorrecta", usuario="ana")
    evento(11 * 3600 + 30, _OFICINA, "ssh_ok", "Inicio de sesión correcto", usuario="ana")
    for i, puerto in enumerate(rng.sample(range(1, 65536), 44)):
        evento(15 * 3600 + i // 2, _ESCANER, "firewall", f"Denegado TCP al puerto {puerto}")
    evento(1 * 3600 + 600, _BACKUP, "salida",
           f"Destino {_SERVIDOR_BACKUP} · copia de seguridad", 520_000_000)

    senuelos = [
        {"ip": _OFICINA, "descripcion": "Una empleada se equivoca al teclear su contraseña."},
        {"ip": _ESCANER, "descripcion": "Escáner interno de vulnerabilidades autorizado."},
        {"ip": _BACKUP, "descripcion": f"Copia nocturna autorizada al servidor {_SERVIDOR_BACKUP}."},
    ]
    eventos.sort(key=lambda e: e["t"])
    return eventos, {"incidentes": incidentes, "señuelos": senuelos}


def generar_logs(semilla=1):
    """Devuelve los eventos de un día ficticio ordenados por tiempo."""
    return _escenario(semilla)[0]


def verdad(semilla=1):
    """Devuelve los incidentes y señuelos del día, con independencia de las reglas."""
    return _escenario(semilla)[1]


def _texto(valor, campo, limite):
    if not isinstance(valor, str) or len(valor) > limite:
        raise ValueError(f"{campo} debe ser un texto de hasta {limite} caracteres.")
    return valor


def _reglas(reglas):
    """Acepta la lista de reglas, o su versión en texto JSON (así llega desde JavaScript)."""
    if isinstance(reglas, str):
        try:
            reglas = json.loads(reglas)
        except ValueError:
            raise ValueError("Las reglas no tienen un formato válido.") from None
    _validar_reglas(reglas)
    return reglas


def _validar_reglas(reglas):
    if not isinstance(reglas, list) or len(reglas) > 10:
        raise ValueError("Las reglas deben ser una lista de hasta 10 elementos.")
    for indice, regla in enumerate(reglas, start=1):
        if not isinstance(regla, dict):
            raise ValueError(f"La regla {indice} debe ser un diccionario.")
        if not _texto(regla.get("nombre"), "nombre", 80).strip():
            raise ValueError("El nombre de la regla no puede estar vacío.")
        if regla.get("tipo") not in _TIPOS:
            raise ValueError("Tipo de evento desconocido en la regla.")
        if regla.get("agrupar_por") not in ("ip", "usuario"):
            raise ValueError("agrupar_por debe ser ip o usuario.")
        _texto(regla.get("contiene"), "contiene", 200)
        for campo, minimo in (("umbral", 1), ("ventana_s", 1), ("minimo_bytes", 0)):
            valor = regla.get(campo)
            if type(valor) is not int or valor < minimo:
                raise ValueError(f"{campo} debe ser un entero mayor o igual que {minimo}.")
        exclusiones = regla.get("excluir_ips")
        if not isinstance(exclusiones, list) or len(exclusiones) > 100:
            raise ValueError("excluir_ips debe ser una lista de hasta 100 IPs.")
        for ip in exclusiones:
            if not _texto(ip, "Cada IP excluida", 45).strip():
                raise ValueError("Las IPs excluidas no pueden estar vacías.")


def _mejor_ventana(eventos, ventana_s):
    """Devuelve la ventana inclusiva con más eventos; en empate, la primera."""
    izquierda = mejor_inicio = mejor_cuenta = 0
    for derecha, evento in enumerate(eventos):
        while evento["t"] - eventos[izquierda]["t"] > ventana_s:
            izquierda += 1
        cuenta = derecha - izquierda + 1
        if cuenta > mejor_cuenta:
            mejor_inicio, mejor_cuenta = izquierda, cuenta
    return eventos[mejor_inicio:mejor_inicio + mejor_cuenta]


def _alertas(eventos, reglas):
    alertas = []
    for regla in reglas:
        grupos = {}
        contiene = regla["contiene"].casefold()
        excluir = set(regla["excluir_ips"])
        for evento in eventos:
            grupo = evento[regla["agrupar_por"]]
            if (grupo is not None and evento["tipo"] == regla["tipo"]
                    and evento["ip"] not in excluir and evento["bytes"] >= regla["minimo_bytes"]
                    and contiene in evento["detalle"].casefold()):
                grupos.setdefault(grupo, []).append(evento)

        for grupo, coincidencias in grupos.items():
            ventana = _mejor_ventana(coincidencias, regla["ventana_s"])
            if len(ventana) < regla["umbral"]:
                continue
            # La IP principal es la más frecuente en la ventana. En empate, la primera.
            ip, _ = Counter(e["ip"] for e in ventana).most_common(1)[0]
            alerta = {"regla": regla["nombre"], "grupo": grupo, "ip": ip,
                      "desde": ventana[0]["hora"], "hasta": ventana[-1]["hora"],
                      "cuenta": len(ventana)}
            if regla["tipo"] == "salida" and regla["minimo_bytes"] > 0:
                alerta["total_bytes"] = sum(e["bytes"] for e in ventana)
            alertas.append(alerta)
    return alertas


def evaluar_reglas(reglas, semilla=1):
    """Devuelve las alertas de las reglas en el día indicado por la semilla."""
    reglas = _reglas(reglas)
    return {"alertas": _alertas(generar_logs(semilla), reglas)}


def puntuar(reglas, semilla=1):
    """Compara las IPs de las alertas con la verdad del escenario."""
    reglas = _reglas(reglas)
    eventos, escenario = _escenario(semilla)
    alertas = _alertas(eventos, reglas)
    ips_alertadas = {a["ip"] for a in alertas}
    ips_incidentes = {i["ip"] for i in escenario["incidentes"]}
    motivos = {s["ip"]: s["descripcion"] for s in escenario["señuelos"]}
    detectados = []
    perdidos = []
    for incidente in escenario["incidentes"]:
        if incidente["ip"] in ips_alertadas:
            detectados.append(incidente["id"])
        else:
            perdidos.append({"id": incidente["id"], "nombre": incidente["nombre"]})
    falsos = [{"ip": ip, "motivo": motivos.get(ip, "sin motivo")}
              for ip in sorted(ips_alertadas - ips_incidentes)]
    puntos = max(0, 25 * len(detectados) - 10 * len(falsos))
    if perdidos:
        veredicto = "Quedan incidentes por detectar."
    elif falsos:
        veredicto = "Detectaste todos los incidentes. Afina los falsos positivos."
    else:
        veredicto = "Detectaste todos los incidentes sin falsos positivos."
    return {"alertas": alertas, "detectados": detectados, "perdidos": perdidos,
            "falsos_positivos": falsos, "puntos": puntos, "veredicto": veredicto}


def reglas_ejemplo():
    """Devuelve cuatro reglas iniciales para ajustar en el formulario."""
    # Afina el umbral SSH y la lista de exclusiones del escáner y del backup.
    return [
        {"nombre": "Fallos SSH", "tipo": "ssh_fallo", "contiene": "", "agrupar_por": "ip",
         "umbral": 5, "ventana_s": 120, "minimo_bytes": 0, "excluir_ips": []},
        {"nombre": "Puertos denegados", "tipo": "firewall", "contiene": "denegado",
         "agrupar_por": "ip", "umbral": 30, "ventana_s": 30, "minimo_bytes": 0,
         "excluir_ips": []},
        {"nombre": "Errores web repetidos", "tipo": "http", "contiene": "http 500",
         "agrupar_por": "ip", "umbral": 10, "ventana_s": 180, "minimo_bytes": 0,
         "excluir_ips": []},
        {"nombre": "Transferencia grande", "tipo": "salida", "contiene": "",
         "agrupar_por": "ip", "umbral": 1, "ventana_s": 60, "minimo_bytes": 100_000_000,
         "excluir_ips": []},
    ]


# Solución (100 puntos):
# reglas = reglas_ejemplo()
# reglas[0]["umbral"] = 15
# reglas[1]["excluir_ips"] = ["10.0.0.20"]
# reglas[3]["minimo_bytes"] = 200_000_000
# reglas[3]["excluir_ips"] = ["10.0.0.30"]
# puntuar(reglas)
