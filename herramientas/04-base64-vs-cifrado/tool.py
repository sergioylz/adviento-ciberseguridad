"""Día 4 - Base64 y JWT.
Base64 no es cifrado: es otro alfabeto. Y un JWT solo está FIRMADO, no oculto. Aquí lo desmontamos y lo atacamos
(contra un servidor simulado: nada sale de tu navegador)."""
import base64
import binascii
import hashlib
import hmac
import json
import secrets
import string
import time

ALFABETO = string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"
DEBILES = ["secret", "password", "123456", "admin", "changeme", "jwt", "key", "qwerty", "letmein", "supersecret",
           "s3cr3t", "mysecret", "secreto", "clave", "test", "default", "hunter2", "your-256-bit-secret"]
SENSIBLES = ("password", "pass", "pwd", "secret", "dni", "ssn", "card", "tarjeta", "iban")
CLAIMS = {"iss": "emisor", "sub": "sujeto (usuario)", "aud": "destinatario", "exp": "caduca", "nbf": "no válido antes de",
          "iat": "emitido", "jti": "id del token", "rol": "rol", "role": "rol", "name": "nombre"}
_srv = {}  # el "servidor" simulado guarda aquí su secreto (el atacante no lo ve)


# ---------------------------------------------------------------- 1. Base64
def _b64(s):
    """Decodifica Base64 normal o URL-safe, con o sin relleno '='."""
    s = "".join(s.split()).replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)


def pasos(texto):
    """Base64 paso a paso: 3 bytes (24 bits) -> 4 trozos de 6 bits -> 4 caracteres."""
    datos = texto.encode("utf-8")
    grupos = []
    for i in range(0, min(len(datos), 24), 3):
        g = datos[i:i + 3]
        bits = "".join(f"{b:08b}" for b in g)
        bits += "0" * (-len(bits) % 6)  # se rellena con ceros hasta múltiplo de 6
        sextetos = [bits[j:j + 6] for j in range(0, len(bits), 6)]
        chars = "".join(ALFABETO[int(s, 2)] for s in sextetos)
        grupos.append({"bytes": [{"car": chr(b) if 32 <= b < 127 else ".", "bits": f"{b:08b}"} for b in g],
                       "sextetos": [{"bits": s, "n": int(s, 2), "car": ALFABETO[int(s, 2)]} for s in sextetos],
                       "relleno": "=" * (4 - len(chars))})
    completo = base64.b64encode(datos).decode()
    secuencia = []
    if grupos:
        primero = grupos[0]
        for i, b in enumerate(primero["bytes"], 1):
            secuencia.append({"marca": f"byte-{i}", "texto": f"Paso 1: byte {i} → {b['bits']}. Cada byte aporta 8 bits."})
        for i, s in enumerate(primero["sextetos"], 1):
            division = ("Los 24 bits se cortan en 4 grupos de 6 bits."
                        if len(primero["bytes"]) == 3 else
                        "El bloque final es corto. Se añaden ceros si faltan bits para cerrar el último grupo.")
            secuencia.append({"marca": f"bits-{i}", "texto": f"Paso 2: {division} Grupo {i} → {s['bits']}."})
            secuencia.append({"marca": f"car-{i}", "texto": f"Paso 3: {s['bits']} → posición {s['n']} del alfabeto → {s['car']}."})
        if primero["relleno"]:
            secuencia.append({"marca": "relleno", "texto": f"Paso 4: {primero['relleno']} completa los cuatro caracteres del bloque."})
    return {"grupos": grupos, "secuencia": secuencia, "truncado": len(datos) > 24, "base64": completo,
            "url": base64.urlsafe_b64encode(datos).decode().rstrip("="), "bytes": len(datos), "largo": len(completo)}


def decodificar(entrada):
    try:
        datos = _b64(entrada)
    except ValueError:  # binascii.Error también hereda de ValueError
        return {"error": "No pudimos leer este Base64. Copia el resultado completo de arriba y vuelve a probar."}
    try:
        texto = datos.decode("utf-8")
    except UnicodeDecodeError:
        texto = None  # son bytes binarios (una imagen, un archivo...), no texto
    return {"texto": texto, "hex": datos.hex(" "), "bytes": len(datos)}


# ---------------------------------------------------------------- 2. JWT
def _b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _firmar(mensaje, secreto):
    return _b64u(hmac.new(secreto.encode(), mensaje.encode(), hashlib.sha256).digest())


def _crear(cabecera, payload, secreto):
    cuerpo = ".".join(_b64u(json.dumps(x, separators=(",", ":")).encode()) for x in (cabecera, payload))
    return cuerpo + "." + _firmar(cuerpo, secreto)


def _partes(token):
    """-> (cabecera, payload, [3 partes]) o lanza ValueError."""
    p = token.strip().split(".")
    if len(p) != 3:
        raise ValueError("Un JWT son 3 partes separadas por puntos: cabecera.payload.firma")
    return json.loads(_b64(p[0])), json.loads(_b64(p[1])), p


def _fecha(t):
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(t))


def ejemplo(secreto):
    ahora = int(time.time())
    return _crear({"alg": "HS256", "typ": "JWT"},
                  {"sub": "1234", "name": "Ana", "rol": "user", "iat": ahora, "exp": ahora + 3600}, secreto)


def segmentos(token):
    """Separa el texto para el visor, incluso durante la edición."""
    return token.strip().split(".", 2)


ERROR_JWT = "No pudimos leer los datos del JWT. Pega el código completo o carga el ejemplo."


def analizar(token):
    if not token.strip():
        return {"vacio": True, "error": "Pega un JWT de prueba o carga el ejemplo."}
    try:
        cab, pay, p = _partes(token)
    except ValueError:  # mal troceado, Base64 roto o JSON roto
        return {"error": ERROR_JWT}
    if not isinstance(cab, dict) or not isinstance(pay, dict):
        return {"error": ERROR_JWT}
    alg, ahora, alertas, claims = cab.get("alg"), time.time(), [], []
    if str(alg).lower() == "none" or not p[2]:
        alertas.append("CRÍTICO: alg=none / sin firma. Cualquiera puede fabricar este token.")
    elif alg == "HS256":
        alertas.append("HS256: firma con secreto compartido. Quien conozca el secreto puede crear tokens válidos.")
    for k, v in pay.items():
        extra = ""
        if k in ("exp", "nbf", "iat") and isinstance(v, (int, float)):
            try:
                extra = _fecha(v) + (" - EXPIRADO" if k == "exp" and v < ahora else "")
            except (OverflowError, OSError, ValueError):
                extra = "Fecha fuera de rango"
        claims.append({"clave": k, "valor": json.dumps(v, ensure_ascii=False), "sentido": CLAIMS.get(k, ""), "extra": extra})
        if k.lower() in SENSIBLES:
            alertas.append(f"CRÍTICO: '{k}' en el payload. El payload NO está cifrado: lo lee cualquiera.")
    if "exp" not in pay:
        alertas.append("Sin 'exp': este token no caduca nunca. Si se filtra, vale para siempre.")
    return {"cabecera": json.dumps(cab, indent=2, ensure_ascii=False), "payload": json.dumps(pay, indent=2, ensure_ascii=False),
            "firma": p[2], "alg": alg, "claims": claims, "alertas": alertas}


def verificar(token, secreto, estricto=True):
    """¿Acepta este token un servidor? estricto=False imita librerías antiguas que se fiaban del 'alg' del token."""
    try:
        cab, pay, p = _partes(token)
    except ValueError:
        return {"acepta": False, "motivo": "Token mal formado."}
    alg = cab.get("alg") if isinstance(cab, dict) else None
    if str(alg).lower() == "none":
        return ({"acepta": False, "motivo": "Rechazado: este servidor no acepta tokens sin firma."} if estricto else
                {"acepta": True, "motivo": "El servidor se fió del 'alg: none' que decía el propio token y no comprobó ninguna firma."})
    if alg != "HS256":
        return {"acepta": False, "motivo": f"Algoritmo {alg} no soportado en esta demo."}
    if not hmac.compare_digest(_firmar(p[0] + "." + p[1], secreto).encode(), p[2].encode()):
        return {"acepta": False, "motivo": "Firma inválida: el contenido no coincide con la firma (modificado, o secreto distinto)."}
    if isinstance(pay.get("exp"), (int, float)) and pay["exp"] < time.time():
        return {"acepta": False, "motivo": "Firma correcta pero el token ha caducado (exp)."}
    if isinstance(pay.get("nbf"), (int, float)) and pay["nbf"] > time.time():
        return {"acepta": False, "motivo": "Firma correcta pero el token aún no es válido (nbf)."}
    return {"acepta": True, "motivo": "Firma correcta. Token aceptado."}


# ---------------------------------------------------------------- 3. atacar un servidor simulado
def escenario():
    """Un servidor emite un token de usuario normal. Tú no conoces su secreto (que es flojo)."""
    _srv["secreto"] = secrets.choice(DEBILES)
    ahora = int(time.time())
    return {"token": _crear({"alg": "HS256", "typ": "JWT"}, {"sub": "ana", "rol": "user", "exp": ahora + 3600}, _srv["secreto"])}


def servidor(token, vulnerable):
    r = verificar(token, _srv["secreto"], not vulnerable)
    if r["acepta"]:
        pay = _partes(token)[1]
        r["identidad"] = f"Sesión como {pay.get('sub')} con rol {pay.get('rol')}"
    return r


def _con_rol(token, rol):
    cab, pay, p = _partes(token)
    return cab, {**pay, "rol": rol}, p


def ataque_modificar(token, rol):
    """Cambia el payload y deja la firma vieja."""
    cab, pay, p = _con_rol(token, rol)
    return {"token": f"{p[0]}.{_b64u(json.dumps(pay, separators=(',', ':')).encode())}.{p[2]}"}


def ataque_none(token, rol):
    """Declara 'alg: none' y no pone firma."""
    _, pay, _ = _con_rol(token, rol)
    cab = _b64u(json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":")).encode())
    return {"token": f"{cab}.{_b64u(json.dumps(pay, separators=(',', ':')).encode())}."}


def ataque_secreto(token):
    """Fuerza bruta OFFLINE del secreto: no hace falta tocar el servidor, solo comparar firmas."""
    _, _, p = _partes(token)
    intentos = []
    for s in DEBILES:
        intentos.append(s)
        if hmac.compare_digest(_firmar(p[0] + "." + p[1], s).encode(), p[2].encode()):
            return {"secreto": s, "intentos": intentos}
    return {"secreto": None, "intentos": intentos}


def ataque_firmar(token, rol, secreto):
    """Con el secreto roto, firma lo que quieras: el servidor no podrá distinguirlo de un token legítimo."""
    cab, pay, _ = _con_rol(token, rol)
    return {"token": _crear(cab, pay, secreto)}
