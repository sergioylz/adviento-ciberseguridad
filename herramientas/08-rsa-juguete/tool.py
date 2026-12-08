"""RSA de juguete: claves pequeñas para ver cómo funciona y por qué el tamaño de la clave importa.
Con números reales (de cientos de dígitos) el paso de factorizar sería imposible en la práctica."""
import math
import re
import unicodedata

ALFABETO = "ABCDEFGHIJKLMNÑOPQRSTUVWXYZ"
LIMITE_FACTORIZAR = 10**12  # por encima, la búsqueda por tanteo tardaría demasiado en el navegador
LIMITE_PRIMO = 10**12       # comprobar que p y q son primos también es por tanteo


def _letras(texto):
    # NFC primero: así «Ñ» y «N + tilde suelta» llegan como un solo carácter; la Ñ se conserva y las demás tildes se quitan.
    out = []
    for c in unicodedata.normalize("NFC", texto).upper():
        if c != "Ñ":
            c = "".join(x for x in unicodedata.normalize("NFD", c) if unicodedata.category(x) != "Mn")
        if len(c) == 1 and c in ALFABETO:
            out.append(c)
    return out


def es_primo(n):
    if n < 2:
        return False
    i = 2
    while i * i <= n:
        if n % i == 0:
            return False
        i += 1
    return True


def _entero(x):
    # Acepta texto de la caja («61») o números; todo lo demás (decimales, NaN, letras) es un error.
    if isinstance(x, str):
        if not re.fullmatch(r"[0-9]+", x.strip()):
            raise ValueError("p, q y e deben ser números enteros.")
        return int(x)
    if not float(x).is_integer():
        raise ValueError("p, q y e deben ser números enteros.")
    return int(x)


def claves(p, q, e=17):
    p, q, e = _entero(p), _entero(q), _entero(e)
    if max(p, q) > LIMITE_PRIMO:
        raise ValueError("Usa primos de hasta 12 cifras para que la demo responda rápido.")
    if not (es_primo(p) and es_primo(q)) or p == q:
        raise ValueError("p y q deben ser dos primos distintos.")
    n, phi = p * q, (p - 1) * (q - 1)
    if n <= len(ALFABETO) + 1:
        raise ValueError("n tiene que ser mayor que 28 para poder cifrar el alfabeto.")
    if not (1 < e < phi) or math.gcd(e, phi) != 1:
        raise ValueError(f"e debe ser un número entre 2 y {phi - 1} que no comparta divisores con {phi}.")
    return {"n": n, "e": e, "d": pow(e, -1, phi), "phi": phi, "bits": n.bit_length()}


def pasos(texto, n, e):
    """Una fila por letra: la letra, su número (A=1 ... Z=27) y el resultado de elevarlo a e módulo n."""
    letras = _letras(texto)
    if not letras:
        raise ValueError("El mensaje no tiene letras del alfabeto.")
    return [{"letra": c, "numero": ALFABETO.index(c) + 1, "cifra": pow(ALFABETO.index(c) + 1, e, n)} for c in letras]


def descifrar_sin_privada(cifra, n, e):
    """Lo que saldría de «descifrar» con la clave pública en vez de la privada: basura (? si no es una letra)."""
    return "".join(ALFABETO[v - 1] if 1 <= (v := pow(c, e, n)) <= len(ALFABETO) else "?" for c in cifra)


def cifrar(texto, n, e):
    valores = [ALFABETO.index(c) + 1 for c in _letras(texto)]  # A=1 ... Z=27: nunca cero
    if not valores:
        raise ValueError("El mensaje no tiene letras del alfabeto.")
    return [pow(m, e, n) for m in valores]


def descifrar(cifra, n, d):
    return "".join(ALFABETO[pow(c, d, n) - 1] for c in cifra)


def factorizar(n):
    if n > LIMITE_FACTORIZAR:
        raise ValueError("Demasiado grande para esta demo: el límite es 10^12.")
    pasos = 0
    for candidato in range(2, math.isqrt(n) + 1):
        pasos += 1
        if n % candidato == 0:
            return {"p": candidato, "q": n // candidato, "pasos": pasos}
    raise ValueError(f"{n} es primo: no tiene dos factores.")


def romper(cifra, n, e):
    f = factorizar(n)
    d = pow(e, -1, (f["p"] - 1) * (f["q"] - 1))
    return {"p": f["p"], "q": f["q"], "d": d, "pasos": f["pasos"],
            "texto": descifrar(cifra, n, d)}
