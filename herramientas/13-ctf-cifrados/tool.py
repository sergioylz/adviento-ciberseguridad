"""CTF de cifrados rotos: seis niveles que encadenan lo aprendido en el calendario.
Cada nivel trae un mensaje con un cifrado débil y una caja de herramientas para romperlo.
Las respuestas no están escritas aquí: solo sus huellas SHA-256. Todo ocurre en tu navegador."""
import base64
import binascii
import hashlib
import hmac
import json
import re

MAX_TEXTO = 2000
MAX_N = 10**12  # factorizar prueba divisores hasta 10^6: instantáneo en el navegador
_A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_LISTA_SECRETOS = ["invierno", "chocolate", "mandarina", "turron", "bufanda",
                   "estrella", "calcetin", "villancico", "polvoron", "zambomba"]
_TOKEN = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c3VhcmlvIjoiaW52aXRhZG8iLCJyb2wiOiJsZWN0b3IifQ."
          "ANFwZg6nk5OXzS0mD2o7xvaSPMT5gtyTMIhORPF9EYo")
_HUELLA_SECRETO = "c683236221b805a8db8a00092dbb6b4c2f34b9e2ed2f8da2482a7cc49833cb77"
_SELLO_5 = "SELLO DE ADMINISTRADOR"


def _huella(texto):
    return hashlib.sha256(texto.strip().casefold().encode()).hexdigest()


_HUELLAS = {
    1: "9b572d977fef2b2c67d202959001245ee2d45d603cf6249f5394c19c8a421d8b",
    2: "8de33123f9ba573b37066a867067e50db5c15784fa68b0e9dcd2b6492eaec3aa",
    3: "a5079c872ded21eaafed53538407a250153b21727093445cca097ca6baeed1d5",
    4: "16dcd05f1b509d280c2e8f69132b786a3b98acf77cc18f2a4ef99126a1a9d9c0",
    6: "897caaa1230b27802c5c278094ee16b88cfb43498d306711c79818b9521fd4cb",
}

_NIVELES = [
    {"titulo": "Calentamiento: Base64",
     "historia": "Un compañero te pasa este mensaje «secreto». Dice que lo ha cifrado él mismo.",
     "material": "RWwgcHJpbWVyIHNlbGxvIGVzIEZBUk9MSUxMTy4gQmFzZTY0IG5vIHByb3RlZ2UgbmFkYTogc29sbyBjYW1iaWEgbGEgZm9ybWEgZGUgZXNjcmliaXIgbG9zIGRhdG9zLg==",
     "pide": "Escribe el sello: la palabra en mayúsculas del mensaje.",
     "herramientas": ["base64"],
     "pistas": ["Las cadenas que acaban en == suelen ser Base64.",
                "Pásalo por la herramienta de Base64: no hace falta ninguna clave.",
                "El sello es la única palabra en mayúsculas del texto."],
     "explicacion": "Base64 no cifra: solo cambia la forma de escribir los datos y cualquiera lo revierte (día 4). Nunca lo uses para proteger nada."},
    {"titulo": "César: 25 llaves",
     "historia": "Este mensaje usa un cifrado de la antigua Roma. Alguien movió cada letra un número fijo de posiciones.",
     "material": "UFWTZ NPDLC JL FDLML PDEP ECFNZ. PW DPRFYOZ DPWWZ PD LWXPYOCL J PDEP NTQCLOZ DZWZ ETPYP 25 WWLGPD AZDTMWPD.",
     "pide": "Escribe el sello.",
     "herramientas": ["cesar"],
     "pistas": ["Solo hay 25 desplazamientos posibles: se pueden probar todos.",
                "Pulsa «Probar las 25 llaves» y busca la línea que se lee en español.",
                "El sello es la palabra en mayúsculas del mensaje ya descifrado."],
     "explicacion": "Con solo 25 llaves, un ordenador (o tú con paciencia) prueba todas en un instante: la fuerza bruta lo rompe (día 5)."},
    {"titulo": "Vigenère: la clave que se repite",
     "historia": "Esta vez la clave es una palabra, y cambia el desplazamiento letra a letra. Pero una clave corta que se repite deja huellas.",
     "material": ("RVPJW NZGCM IWWYI YNEMS FMKPE ELEWE HVGPE QMVIS QWRYI PIHVK HIVYM NVEIS GIFVI YMWOE QWHZP ZIVTP BAFVV PWWLY "
                  "RXENE OIRAV RVXZE YIGJW GIYIE AWGCI QMRDI OTEZW CMWVI YKYVH RZRJH RAEKE EMGDS LVEYM RAYKS RFTGM PIVXS ZWPJW "
                  "ZIVDR RZSNH RKMVR DCIZP IQIIX BAIGS UIFDE YTIQE QWTZV BTEQI ELEYI EIQVW FMRXM YTEVP TCMZR DCIMM NWGPP GIVPR "
                  "NMROV NLEXS AKVZX NMPOI EKIMW RTPJI FIVMI PQJZW VPENP YMKVH BPENX NIUPM FQRXS AWGZV YIGGE IMLVW QMQJW GZEYS "
                  "DCIMI CMXDV HVEXP NDIXS EBEYI WILPI YTENU HMYIF HMRVR NTMNX NAEWI YMIM"),
     "pide": "Escribe el sello.",
     "herramientas": ["longitudes", "columnas", "vigenere"],
     "pistas": ["Calcula la longitud probable con el índice de coincidencia: en español ronda 0,075; al azar, 0,038. La longitud correcta sobresale.",
                "Con la longitud, cada columna es un César distinto. En español la letra más frecuente suele ser E o A.",
                "La clave tiene 5 letras y es algo que cae en invierno. Prueba a descifrar con ella."],
     "explicacion": "Una clave corta repetida es un puñado de Césares entrelazados: el análisis de frecuencias por columnas los separa (día 6)."},
    {"titulo": "RSA: un n demasiado pequeño",
     "historia": "Interceptas un mensaje cifrado con una clave pública RSA. Cada número es una letra (A=1, B=2…). La clave es de juguete.",
     "material": "n = 100160063, e = 65537\ncifrado: 58521653 24561622 44485079 2169503 1727207 2169503 1 63184249 59844811",
     "pide": "Escribe el sello (la palabra descifrada).",
     "herramientas": ["factorizar", "privada", "rsa"],
     "pistas": ["n es el producto de dos primos. Con n tan pequeño, factorizarlo es inmediato.",
                "Con p y q, la clave privada d sale de «Calcular d».",
                "Descifra los números con n y d: cada resultado es una letra."],
     "explicacion": "La seguridad de RSA es que factorizar n sea inviable. Con 9 cifras se hace al instante; las claves reales tienen 600 cifras (día 8)."},
    {"titulo": "JWT: un secreto débil",
     "historia": "Tienes un token de sesión de un usuario sin privilegios. Si consigues uno de administrador firmado con el mismo secreto, el servidor te dará el sello. El secreto es una de estas palabras: " + ", ".join(_LISTA_SECRETOS) + ".",
     "material": _TOKEN,
     "pide": "Pega aquí el token completo de administrador que has firmado.",
     "herramientas": ["jwt"],
     "pistas": ["Decodifica el token: el rol es «lector». Necesitas uno con rol «admin».",
                "La firma HS256 depende del secreto. Prueba cada palabra de la lista con «Verificar» hasta que la firma sea válida.",
                "Con el secreto, firma {\"usuario\":\"invitado\",\"rol\":\"admin\"} y pega el token resultante."],
     "explicacion": "Un JWT con un secreto adivinable se falsifica: quien lo adivina firma lo que quiera (día 4). Usa secretos largos y aleatorios."},
    {"titulo": "XOR: un solo byte",
     "historia": "El último mensaje está mezclado con XOR usando un único byte como clave. Está escrito en hexadecimal.",
     "material": "6a6f7d5048424d594a4f44580659445f4458061a1856",
     "pide": "Escribe la bandera completa, con su formato.",
     "herramientas": ["xor"],
     "pistas": ["Un byte son solo 256 claves posibles.",
                "El texto original empieza por ADV{ y acaba en }.",
                "Pulsa «Probar todas las claves»: solo salen las que dan texto legible."],
     "explicacion": "Una clave de un byte se prueba entera en un parpadeo. Un XOR solo es seguro con una clave tan larga como el mensaje y usada una vez."},
]


def _texto(valor, limite=MAX_TEXTO):
    if not isinstance(valor, str):
        raise TypeError("La entrada debe ser texto.")
    if len(valor) > limite:
        raise ValueError(f"El texto es demasiado largo (máximo {limite} caracteres).")
    return valor


def _entero(valor, limite=None):
    texto = str(valor).strip()
    if not texto.isdigit():
        raise ValueError("Escribe un número entero positivo.")
    n = int(texto)
    if n < 1 or (limite and n > limite):
        raise ValueError(f"El número debe estar entre 1 y {limite}.")
    return n


def _letras(texto):
    return [c for c in texto.upper() if c in _A]


def _frecuencias(letras):
    cuentas = {}
    for c in letras:
        cuentas[c] = cuentas.get(c, 0) + 1
    return sorted(cuentas.items(), key=lambda kv: (-kv[1], kv[0]))


# ---------- caja de herramientas ----------
def base64_decodificar(texto):
    texto = _texto(texto).strip()
    try:
        return base64.b64decode(texto, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        raise ValueError("Eso no es Base64 válido que se lea como texto.") from None


def cesar(texto, k):
    k = int(k)
    return "".join(_A[(_A.index(c) + k) % 26] if c in _A else c for c in _texto(texto).upper())


def fuerza_cesar(texto):
    _texto(texto)
    return [{"clave": k, "texto": cesar(texto, -k)} for k in range(1, 26)]


def frecuencias(texto):
    letras = _letras(_texto(texto))
    total = max(1, len(letras))
    return [{"letra": c, "cuenta": n, "pct": round(100 * n / total, 1)} for c, n in _frecuencias(letras)]


def _ic(letras):
    n = len(letras)
    if n < 2:
        return 0.0
    return sum(c * (c - 1) for _, c in _frecuencias(letras)) / (n * (n - 1))


def longitudes(texto, maximo=10):
    """Índice de coincidencia medio de las columnas para cada longitud de clave posible."""
    letras = _letras(_texto(texto))
    if not 2 <= maximo <= 20:
        raise ValueError("El máximo debe estar entre 2 y 20.")
    out = []
    for n in range(1, maximo + 1):
        cols = [letras[i::n] for i in range(n)]
        out.append({"longitud": n, "ic": round(sum(_ic(c) for c in cols) / n, 4)})
    return out


def columnas(texto, longitud):
    letras = _letras(_texto(texto))
    longitud = _entero(longitud, 20)
    return [{"columna": i + 1, "top": [{"letra": c, "cuenta": n} for c, n in _frecuencias(letras[i::longitud])[:4]]}
            for i in range(longitud)]


def vigenere(texto, clave, descifrar=True):
    clave = [c for c in _texto(clave, 32).upper() if c in _A]
    if not clave:
        raise ValueError("La clave necesita al menos una letra.")
    signo = -1 if descifrar else 1
    letras = _letras(_texto(texto))
    return "".join(_A[(_A.index(c) + signo * _A.index(clave[i % len(clave)])) % 26] for i, c in enumerate(letras))


def factorizar(n):
    n = _entero(n, MAX_N)
    if n < 4:
        raise ValueError("Necesita un número de 4 o más.")
    factores, d = [], 2
    while d * d <= n:
        while n % d == 0:
            factores.append(d)
            n //= d
        d += 1 if d == 2 else 2
    if n > 1:
        factores.append(n)
    if len(factores) == 1:
        raise ValueError("Ese número es primo: no tiene factores.")
    return [str(f) for f in factores]


def rsa_privada(p, q, e):
    p, q, e = _entero(p, MAX_N), _entero(q, MAX_N), _entero(e, 10**9)
    try:
        return str(pow(e, -1, (p - 1) * (q - 1)))
    except ValueError:
        raise ValueError("e no tiene inverso con esos primos: prueba con otro e.") from None


def rsa_descifrar(cifras, n, d):
    n, d = _entero(n, MAX_N * 100), _entero(d, MAX_N * 100)
    numeros = re.findall(r"\d+", _texto(cifras))
    if not numeros or len(numeros) > 200:
        raise ValueError("Escribe entre 1 y 200 números separados por espacios.")
    letras = []
    for c in numeros:
        m = pow(int(c), d, n)
        letras.append(_A[m - 1] if 1 <= m <= 26 else "?")
    return "".join(letras)


def _b64u_decodificar(parte):
    return base64.urlsafe_b64decode(parte + "=" * (-len(parte) % 4))


def _b64u(datos):
    return base64.urlsafe_b64encode(datos).rstrip(b"=").decode()


def jwt_decodificar(token):
    partes = _texto(token).strip().split(".")
    if len(partes) != 3:
        raise ValueError("Un JWT tiene tres partes separadas por puntos.")
    try:
        return {"cabecera": json.loads(_b64u_decodificar(partes[0])), "contenido": json.loads(_b64u_decodificar(partes[1]))}
    except (ValueError, binascii.Error):
        raise ValueError("No se puede leer ese token.") from None


def _firma(cuerpo, secreto):
    return _b64u(hmac.new(secreto.encode(), cuerpo.encode(), hashlib.sha256).digest())


def jwt_verificar(token, secreto):
    partes = _texto(token).strip().split(".")
    secreto = _texto(secreto, 100)
    return len(partes) == 3 and hmac.compare_digest(_firma(".".join(partes[:2]), secreto).encode(), partes[2].encode())


def jwt_firmar(contenido, secreto):
    try:
        datos = json.loads(_texto(contenido, 500))
    except ValueError:
        raise ValueError("El contenido debe ser JSON válido.") from None
    if not isinstance(datos, dict):
        raise ValueError("El contenido debe ser un objeto JSON: {\"clave\": \"valor\"}.")
    cuerpo = _b64u(b'{"alg":"HS256","typ":"JWT"}') + "." + _b64u(json.dumps(datos, separators=(",", ":")).encode())
    return cuerpo + "." + _firma(cuerpo, _texto(secreto, 100))


def _xor(hexa, clave):
    try:
        datos = bytes.fromhex(_texto(hexa).strip())
    except ValueError:
        raise ValueError("Eso no es hexadecimal válido (pares de dígitos 0-9, a-f).") from None
    return "".join(chr(b ^ clave) if 32 <= b ^ clave < 127 else "·" for b in datos)


def xor_hex(hexa, clave):
    clave = int(clave)
    if not 0 <= clave <= 255:
        raise ValueError("La clave es un byte: de 0 a 255.")
    return _xor(hexa, clave)


def xor_candidatos(hexa):
    return [{"clave": k, "texto": t} for k in range(256) if "·" not in (t := _xor(hexa, k))]


# ---------- niveles ----------
def niveles():
    return [{"n": i, "titulo": n["titulo"], "historia": n["historia"], "material": n["material"],
             "pide": n["pide"], "herramientas": list(n["herramientas"])}
            for i, n in enumerate(_NIVELES, 1)]


def pista(nivel, i):
    if type(nivel) is not int or not 1 <= nivel <= len(_NIVELES):
        raise ValueError("Nivel desconocido.")
    pistas = _NIVELES[nivel - 1]["pistas"]
    if type(i) is not int or not 0 <= i < len(pistas):
        raise ValueError("Pista desconocida.")
    return pistas[i]


def _secreto():
    return next(w for w in _LISTA_SECRETOS if hashlib.sha256(w.encode()).hexdigest() == _HUELLA_SECRETO)


def comprobar(nivel, respuesta):
    """Corrige un nivel. Devuelve si es correcto, el sello y por qué ese cifrado era débil."""
    if type(nivel) is not int or not 1 <= nivel <= len(_NIVELES):
        raise ValueError("Nivel desconocido.")
    respuesta = _texto(respuesta).strip()
    if not respuesta:
        raise ValueError("Escribe una respuesta.")
    if nivel == 5:
        try:
            contenido = jwt_decodificar(respuesta)["contenido"]
        except ValueError:
            return {"correcto": False, "sello": "", "explicacion": "Eso no es un token JWT legible."}
        valido = jwt_verificar(respuesta, _secreto()) and contenido.get("rol") == "admin"
        sello = _SELLO_5 if valido else ""
    else:
        valido = hmac.compare_digest(_huella(respuesta), _HUELLAS[nivel])
        sello = (respuesta if nivel == len(_NIVELES) else respuesta.upper()) if valido else ""
    if not valido:
        return {"correcto": False, "sello": "", "explicacion": "No es correcto. Revisa el material y prueba otra herramienta."}
    return {"correcto": True, "sello": sello, "explicacion": _NIVELES[nivel - 1]["explicacion"]}
