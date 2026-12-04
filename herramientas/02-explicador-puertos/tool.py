"""Día 2 - Escáner de puertos sobre una red SIMULADA.
Nada de esto toca una red real: los 'hosts' son diccionarios de Python.
La página solo anima lo que devuelve escanear()."""

MAX_PUERTOS = 1100
# puerto: (nombre, por qué importa, riesgo 0-3 si está ABIERTO a Internet)
SERVICIOS = {
    21: ("ftp", "Transfiere archivos en texto claro: usuario y clave viajan visibles.", 3),
    22: ("ssh", "Acceso remoto cifrado. Correcto, pero expuesto recibe fuerza bruta constante.", 1),
    23: ("telnet", "Acceso remoto SIN cifrar y obsoleto. No debería existir.", 3),
    25: ("smtp", "Correo saliente. Si está abierto a todos, sirve para spam.", 2),
    53: ("domain", "DNS. Mal configurado permite amplificar ataques.", 1),
    80: ("http", "Web sin cifrar: cualquiera en la ruta puede leer y modificar el tráfico.", 1),
    110: ("pop3", "Correo en texto claro.", 2),
    123: ("ntp", "Hora de red. Mal configurado se usa para ataques de amplificación.", 1),
    135: ("msrpc", "Llamadas remotas de Windows: superficie de ataque grande.", 2),
    137: ("netbios-ns", "Nombres de red de Windows: revela información del equipo.", 2),
    139: ("netbios-ssn", "Compartición de archivos antigua de Windows.", 2),
    143: ("imap", "Correo; mejor con cifrado.", 1),
    161: ("snmp", "Gestión de red. Con la comunidad 'public' por defecto regala información.", 2),
    443: ("https", "Web cifrada: lo normal.", 0),
    445: ("microsoft-ds", "SMB, archivos de Windows. Vector clásico de ransomware (WannaCry).", 3),
    554: ("rtsp", "Vídeo de cámaras. Suele tener credenciales de fábrica.", 2),
    3306: ("mysql", "Base de datos: nunca debería ser pública.", 3),
    3389: ("ms-wbt-server", "Escritorio remoto de Windows: objetivo favorito de fuerza bruta y ransomware.", 3),
    5353: ("mdns", "Descubrimiento local; no debería salir de la red.", 1),
    5432: ("postgresql", "Base de datos: nunca debería ser pública.", 3),
    5900: ("vnc", "Control remoto de pantalla, a menudo con clave débil.", 3),
    8080: ("http-proxy", "Web alternativa o panel de administración.", 2),
}
VELOCIDADES = ("lento", "normal", "rapido")

# estado de cada puerto no listado = "defecto" (closed responde RST; filtered = el cortafuegos descarta)
HOSTS = {
    "web": {"nombre": "web-01", "ip": "10.0.0.10", "os": "Linux", "defecto": "closed",
            "desc": "Servidor web de la empresa. Detrás de cortafuegos, pero con versiones viejas.",
            "tcp": {22: ("open", "OpenSSH 7.2p2 Ubuntu (2016)"), 80: ("open", "nginx 1.14.0 (2018)"),
                    443: ("open", "nginx 1.14.0 (2018)"), 3306: ("filtered", "")},
            "udp": {123: "open"}},
    "pc": {"nombre": "pc-oficina", "ip": "10.0.0.20", "os": "Windows", "defecto": "closed",
           "desc": "Equipo de un empleado con servicios de Windows expuestos.",
           "tcp": {135: ("open", "Microsoft Windows RPC"), 139: ("open", "NetBIOS session"),
                   445: ("open", "SMB (Windows 10)"), 3389: ("open", "Microsoft Terminal Services")},
           "udp": {137: "open|filtered", 5353: "open"}},
    "cam": {"nombre": "camara-ip", "ip": "10.0.0.30", "os": "Linux embebido", "defecto": "closed",
            "desc": "Cámara IoT barata: telnet abierto y firmware antiguo.",
            "tcp": {23: ("open", "BusyBox telnetd"), 80: ("open", "GoAhead-Webs 2.5 (panel con clave de fábrica)"),
                    554: ("open", "RTSP stream")},
            "udp": {161: "open|filtered"}},
    "db": {"nombre": "db-01", "ip": "10.0.0.40", "os": "Linux", "defecto": "filtered",
           "desc": "Base de datos tras un cortafuegos que descarta casi todo (DROP) pero con una regla de más.",
           "tcp": {5432: ("open", "PostgreSQL 9.6 (fin de soporte)")}, "udp": {}},
}


def listar_hosts():
    return [{"id": k, **{c: h[c] for c in ("nombre", "ip", "os", "desc")}} for k, h in HOSTS.items()]


AYUDA_PUERTOS = "Escribe un número, como 80, o elige “18 puertos habituales”."


def parsear_puertos(texto):
    """'22,80,8000-8010' -> ([22, 80, 8000..8010], None). Si algo no vale, devuelve (None, mensaje)."""
    puertos = set()
    for trozo in texto.replace(" ", "").split(","):
        if not trozo:
            continue
        ini, guion, fin = trozo.partition("-")
        if not all(x.isascii() and x.isdigit() for x in ([ini, fin] if guion else [ini])):
            return None, f"«{trozo}» no es un puerto. {AYUDA_PUERTOS}"
        lo, hi = int(ini), int(fin) if guion else int(ini)
        if not 1 <= lo <= hi <= 65535:
            return None, f"«{trozo}» no existe: los puertos van del 1 al 65535."
        puertos.update(range(lo, hi + 1))
        if len(puertos) > MAX_PUERTOS:
            return None, f"Demasiados puertos (máximo {MAX_PUERTOS} en esta demo)."
    return (sorted(puertos), None) if puertos else (None, AYUDA_PUERTOS)


def _estado(h, proto, p):
    if proto == "tcp":
        return h["tcp"].get(p, (h["defecto"], ""))[0]
    # UDP: si nadie contesta no se puede distinguir 'abierto' de 'filtrado'
    return h["udp"].get(p, "open|filtered" if h["defecto"] == "filtered" else "closed")


def _paquetes(estado, tipo):
    """La conversación de red, línea a línea. → lo que enviamos, ← lo que recibimos."""
    if tipo == "udp":
        return {"open": ["→ UDP datagrama", "← UDP respuesta"],
                "closed": ["→ UDP datagrama", "← ICMP puerto inalcanzable"]}.get(
            estado, ["→ UDP datagrama", "- silencio (¿abierto o filtrado?)"])
    if estado == "open":
        if tipo == "connect":
            return ["→ SYN", "← SYN/ACK", "→ ACK (conexión completa)", "→ FIN (cierro)"]
        if tipo == "version":
            return ["→ SYN", "← SYN/ACK", "→ RST (fin del sondeo inicial)",
                    "→ conexión TCP para identificar el servicio",
                    "→ mensaje de prueba", "← respuesta del servicio", "→ FIN (cierro)"]
        return ["→ SYN", "← SYN/ACK", "→ RST (me voy sin completar)"]
    if estado == "closed":
        return ["→ SYN", "← RST/ACK (aquí no escucha nadie)"]
    return ["→ SYN", "- sin respuesta", "→ SYN (reintento)", "- sin respuesta (cortafuegos descarta)"]


def _linea_defensor(p, estado, tipo):
    if tipo == "udp":
        respuesta = {"open": "respuesta UDP", "closed": "ICMP puerto inalcanzable"}.get(estado, "sin respuesta")
        return f":{p}/udp recibió un mensaje de prueba → {respuesta}"
    if estado != "open":
        return f":{p} sondeado, {'RST enviado' if estado == 'closed' else 'paquete descartado'}"
    if tipo == "connect":
        return f":{p} conexión aceptada y cerrada sin autenticarse (puede quedar en el registro de la aplicación)"
    if tipo == "version":
        return f":{p} sondeo inicial seguido de una conexión con mensajes de prueba al servicio"
    return f":{p} SYN, SYN/ACK, y el cliente corta con RST: conexión a medias (firma típica de escaneo)"


def _ids(n, velocidad):
    """Un IDS simple: salta si ve demasiados puertos distintos en poco tiempo."""
    if velocidad == "rapido" and n >= 15:
        return {"alerta": True, "motivo": f"{n} puertos distintos en menos de 1 s: ráfaga típica de escáner."}
    if velocidad == "normal" and n >= 300:
        return {"alerta": True, "motivo": f"{n} puertos distintos en pocos minutos: barrido sistemático."}
    if velocidad == "lento":
        return {"alerta": False, "motivo": "Al ir despacio, el detector no ve nada raro: esa es la ventaja de escanear lento. Prueba la velocidad rápida para que salte."}
    if velocidad == "rapido":
        return {"alerta": False, "motivo": f"Solo {n} puertos: el detector exige al menos 15 en menos de 1 s. Prueba con más puertos."}
    return {"alerta": False, "motivo": f"Ritmo normal y {n} puertos: el detector solo avisa a partir de 300. Prueba la velocidad rápida o el rango 1-1024."}


def _nmap(h, filas, tipo, velocidad):
    proto = "udp" if tipo == "udp" else "tcp"
    plantilla = {"lento": 2, "normal": 3, "rapido": 5}[velocidad]
    por_estado = {}
    for f in filas:
        if f["oculto"]:
            por_estado[f["estado"]] = por_estado.get(f["estado"], 0) + 1
    visibles = [f for f in filas if not f["oculto"]]
    opcion = {"syn": "-sS", "connect": "-sT", "version": "-sS -sV", "udp": "-sU"}[tipo]
    out = [f"Starting Nmap (SIMULADO) {opcion} -T{plantilla}",
           f"Nmap scan report for {h['nombre']} ({h['ip']})", "Host is up."]
    if por_estado:
        out.append("Not shown: " + ", ".join(f"{n} {e} {proto} ports" for e, n in por_estado.items()))
    if visibles:
        out.append("PORT       STATE         SERVICE         " + ("VERSION" if tipo == "version" else ""))
        for f in visibles:
            out.append(f"{str(f['puerto']) + '/' + proto:<10} {f['estado']:<13} {f['servicio']:<15} {f['banner']}".rstrip())
    return "\n".join(out)


def escanear(host, texto, tipo, velocidad):
    if host not in HOSTS or tipo not in ("syn", "connect", "version", "udp") or velocidad not in VELOCIDADES:
        return {"error": "Parámetros no válidos."}
    puertos, error = parsear_puertos(texto)
    if error:
        return {"error": error}
    h, proto, filas = HOSTS[host], ("udp" if tipo == "udp" else "tcp"), []
    for p in puertos:
        estado = _estado(h, proto, p)
        nombre, motivo, riesgo = SERVICIOS.get(p, ("desconocido", "Servicio no identificado: ¿qué hace ahí?", 1))
        abierto = estado == "open"
        filas.append({
            "puerto": p, "proto": proto, "estado": estado, "servicio": nombre,
            # como nmap: lo cerrado (o filtrado en masa) es ruido y se resume en "Not shown"
            "oculto": estado == "closed" or (estado == "filtered" and h["defecto"] == "filtered"),
            "banner": h["tcp"].get(p, ("", ""))[1] if tipo == "version" and abierto else "",
            "riesgo": riesgo if abierto else 0, "motivo": motivo if abierto else "",
            "paquetes": _paquetes(estado, "udp" if proto == "udp" else tipo),
        })
    abiertos = [f for f in filas if f["estado"] == "open"]
    cuenta = {e: sum(f["estado"] == e for f in filas) for e in ("open", "closed", "filtered", "open|filtered")}
    consejos = [f"Cierra o filtra el :{f['puerto']} ({f['servicio']}): {f['motivo']}" for f in abiertos if f["riesgo"] >= 2]
    viejos = {f["banner"] for f in abiertos if any(a in f["banner"] for a in ("2016", "2018", "9.6", "2.5"))}
    consejos += [f"Actualiza {b} (versión antigua: hay vulnerabilidades conocidas)." for b in sorted(viejos)]
    return {
        "host": {k: h[k] for k in ("nombre", "ip", "os", "desc")}, "tipo": tipo, "filas": filas, "cuenta": cuenta,
        "ids": _ids(len(puertos), velocidad), "nmap": _nmap(h, filas, tipo, velocidad), "consejos": consejos,
        "defensor": [_linea_defensor(f["puerto"], f["estado"], tipo)
                     for f in (abiertos + [f for f in filas if f["estado"] != "open"])[:12]],
        "sigilo": {"syn": "MEDIO: no completa la conexión, pero los IDS lo reconocen.",
                   "connect": "BAJO: completa conexiones reales y deja rastro en cada aplicación.",
                   "version": "BAJO: además de conectar, pide el banner de cada servicio.",
                   "udp": "MEDIO: lento por naturaleza; muchos puertos quedan en 'open|filtered'."}[tipo],
    }
