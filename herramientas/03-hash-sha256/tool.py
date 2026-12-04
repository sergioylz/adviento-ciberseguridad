"""Día 3 - Laboratorio de hashes.
Todo el cálculo es hashlib de Python, ejecutado en tu navegador (los archivos no se suben a ningún sitio)."""
import hashlib
import hmac
import secrets
import time

# id de hashlib, nombre, bits, estado, nota
ALGORITMOS = [
    ("md5", "MD5", 128, "ROTO", "Desde 2004 se pueden crear entradas distintas con la misma huella."),
    ("sha1", "SHA-1", 160, "ROTO", "En 2017 se demostró que dos PDF distintos podían tener la misma huella."),
    ("sha256", "SHA-256", 256, "SEGURO", "Método de la familia SHA-2 usado para comprobar descargas."),
    ("sha512", "SHA-512", 512, "SEGURO", "Otro método de la familia SHA-2, con una huella el doble de larga que la de SHA-256."),
    ("sha3_256", "SHA3-256", 256, "SEGURO", "Genera huellas de la misma longitud que SHA-256 con un método distinto."),
    ("blake2b", "BLAKE2b", 512, "SEGURO", "Diseñado para calcular huellas con rapidez."),
]
LONGITUD_HEX = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
ITERACIONES = 2_000  # PBKDF2: cuanto más alto, más lento adivinar (y más lento verificar tú).
# Real: 600.000+ con la versión en C. Aquí es Python puro en el navegador, así que usamos pocas.
USUARIOS = [("ana", "123456"), ("luis", "password"), ("marta", "Verano2024"), ("pablo", "123456"),
            ("eva", "x7#Kq!9vLm2$"), ("ivan", "qwerty")]
DICCIONARIO = ("123456 password qwerty iloveyou abc123 letmein admin welcome monkey dragon 111111 contrasena "
               "Verano2024 Invierno2023 hola1234 sunshine princess football 654321 amor secreto master").split()
_bd = {"modo": None, "filas": []}


def _bytes(x):
    """Acepta texto (str) o los bytes de un archivo que llegan desde JavaScript."""
    return x.encode("utf-8") if isinstance(x, str) else bytes(x.to_py())


# ---------------------------------------------------------------- 1. hashear y verificar
def hashes(entrada):
    b = _bytes(entrada)
    return {"longitud": len(b), "filas": [
        {"id": i, "nombre": n, "bits": bits, "estado": est, "nota": nota, "hex": hashlib.new(i, b).hexdigest()}
        for i, n, bits, est, nota in ALGORITMOS]}


def verificar(esperado, entrada):
    """Compara el hash que te dan con el de tu archivo. El algoritmo se deduce por la longitud."""
    e = "".join(esperado.split()).lower()
    algoritmo = LONGITUD_HEX.get(len(e))
    if not algoritmo:
        return {"error": f"No parece MD5, SHA-1, SHA-256 ni SHA-512 (longitud {len(e)}, debería ser 32, 40, 64 o 128)."}
    real = hashlib.new(algoritmo, _bytes(entrada)).hexdigest()
    # compare_digest tarda lo mismo aunque difieran en el primer carácter: evita ataques de temporización
    return {"algoritmo": algoritmo, "real": real, "coincide": hmac.compare_digest(e.encode(), real.encode())}


# ---------------------------------------------------------------- 2. avalancha
def avalancha(texto, bit, algoritmo):
    """Cambia UN solo bit de la entrada y compara las dos huellas bit a bit."""
    original = texto.encode("utf-8")
    if algoritmo not in {a[0] for a in ALGORITMOS} or not original:
        return {"error": "Escribe algún texto."}
    bit = min(max(int(bit), 0), len(original) * 8 - 1)
    modificado = bytearray(original)
    modificado[bit // 8] ^= 1 << (bit % 8)
    a, b = (hashlib.new(algoritmo, x).digest() for x in (original, bytes(modificado)))
    bits_a = "".join(f"{x:08b}" for x in a)
    bits_b = "".join(f"{x:08b}" for x in b)
    dif = "".join("1" if p != q else "0" for p, q in zip(bits_a, bits_b))
    return {"max_bit": len(original) * 8 - 1, "bit": bit, "entrada_hex": original.hex(" "),
            "modificado_hex": modificado.hex(" "), "hex_a": a.hex(), "hex_b": b.hex(),
            "bits_a": bits_a, "bits_b": bits_b, "dif": dif, "n_dif": dif.count("1"), "total": len(dif)}


# ---------------------------------------------------------------- 3. sal y crackeo
def pbkdf2(clave, sal, iteraciones):
    """PBKDF2-HMAC-SHA256 (RFC 2898) escrito a mano. El Python del navegador no trae hashlib.pbkdf2_hmac.
    Idea: aplicar HMAC una y otra vez y mezclar (XOR) todos los resultados. Cada vuelta cuesta tiempo."""
    u = hmac.digest(clave, sal + b"\x00\x00\x00\x01", "sha256")  # primer bloque de 32 bytes
    t = int.from_bytes(u, "big")
    for _ in range(iteraciones - 1):
        u = hmac.digest(clave, u, "sha256")
        t ^= int.from_bytes(u, "big")
    return t.to_bytes(32, "big")


def _hash(modo, clave, sal):
    if modo == "plano":
        return hashlib.sha256(clave.encode()).hexdigest()
    if modo == "sal":
        return hashlib.sha256((sal + clave).encode()).hexdigest()
    return pbkdf2(clave.encode(), sal.encode(), ITERACIONES).hex()


def base_datos(modo):
    """Crea la 'base de datos robada': cada usuario con el hash de su contraseña."""
    filas = []
    for usuario, clave in USUARIOS:
        sal = "" if modo == "plano" else secrets.token_hex(4)  # sal distinta POR USUARIO
        filas.append({"usuario": usuario, "sal": sal, "hash": _hash(modo, clave, sal), "clave": None})
    _bd.update(modo=modo, filas=filas, claves=dict(USUARIOS))
    return {"filas": _con_grupos(filas), "iteraciones": ITERACIONES if modo == "pbkdf2" else 0}


def _con_grupos(filas):
    """Marca con el mismo número a los usuarios con el MISMO hash (delata contraseñas repetidas)."""
    vistos = {}
    for f in filas:
        f["grupo"] = vistos.setdefault(f["hash"], len(vistos)) if sum(g["hash"] == f["hash"] for g in filas) > 1 else None
    return filas


def crackear():
    modo, filas, t0, calculos = _bd["modo"], _bd["filas"], time.perf_counter(), 0
    if modo == "plano":
        # Sin sal, UNA tabla de hashes sirve para todos los usuarios a la vez
        tabla = {_hash(modo, c, ""): c for c in DICCIONARIO}
        calculos = len(DICCIONARIO)
        for f in filas:
            f["clave"] = tabla.get(f["hash"])
    else:
        for f in filas:
            for c in DICCIONARIO:
                calculos += 1
                if _hash(modo, c, f["sal"]) == f["hash"]:
                    f["clave"] = c
                    break
    t = max(time.perf_counter() - t0, 1e-9)
    return {"filas": _con_grupos(filas), "calculos": calculos, "segundos": round(t, 3),
            "encontradas": sum(f["clave"] is not None for f in filas), "total": len(filas)}


def benchmark(segundos=0.2):
    """¿Cuántos hashes por segundo calcula ESTE navegador? Cuanto más rápido, peor para guardar contraseñas."""
    pruebas = [("MD5", lambda: hashlib.md5(b"clave").digest()),
               ("SHA-256", lambda: hashlib.sha256(b"clave").digest()),
               (f"PBKDF2-SHA256 ({ITERACIONES:,} iter.)".replace(",", "."),
                lambda: pbkdf2(b"clave", b"sal", ITERACIONES))]
    filas = []
    for nombre, f in pruebas:
        n, t0 = 0, time.perf_counter()
        while time.perf_counter() - t0 < segundos:
            f()
            n += 1
        filas.append({"nombre": nombre, "por_segundo": round(n / (time.perf_counter() - t0))})
    return filas
