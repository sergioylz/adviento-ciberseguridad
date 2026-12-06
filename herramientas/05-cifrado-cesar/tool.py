"""Día 5 - Cifrado César.
Desplaza cada letra un número fijo de puestos en el alfabeto español de 27 letras (con Ñ). Aquí lo cifras,
lo ves letra a letra y lo rompes de dos formas: probando las 27 claves y contando letras."""
import unicodedata

ALFABETO = "ABCDEFGHIJKLMNÑOPQRSTUVWXYZ"
N = len(ALFABETO)  # 27
SIN_TILDES = str.maketrans("ÁÉÍÓÚÜ", "AEIOUU")  # la Ñ no se toca: es una letra propia

# Frecuencias del español en %. Fuente: Fletcher Pratt, "Secret and Urgent" (1939), pp. 254-255,
# recogidas en Wikipedia (es), "Frecuencia de aparición de letras".
_ES = {"A": 12.53, "B": 1.42, "C": 4.68, "D": 5.86, "E": 13.68, "F": 0.69, "G": 1.01, "H": 0.70, "I": 6.25,
       "J": 0.44, "K": 0.02, "L": 4.97, "M": 3.15, "N": 6.71, "Ñ": 0.31, "O": 8.68, "P": 2.51, "Q": 0.88,
       "R": 6.87, "S": 7.98, "T": 4.63, "U": 3.93, "V": 0.90, "W": 0.01, "X": 0.22, "Y": 0.90, "Z": 0.52}


def _texto(texto):
    """Comprueba que es str y lo pasa a mayúsculas sin tildes."""
    if not isinstance(texto, str):
        raise TypeError("El texto debe ser una cadena (str).")
    return unicodedata.normalize("NFC", texto).upper().translate(SIN_TILDES)


def _clave(clave):
    """Comprueba que la clave es un entero entre 0 y 26."""
    if isinstance(clave, bool) or not isinstance(clave, int):
        raise TypeError("La clave debe ser un número entero.")
    if not 0 <= clave < N:
        raise ValueError("La clave debe estar entre 0 y 26.")
    return clave


def _mover(texto, salto):
    """Desplaza cada letra del alfabeto 'salto' puestos; el resto queda igual."""
    return "".join(ALFABETO[(ALFABETO.index(c) + salto) % N] if c in ALFABETO else c for c in texto)


def alfabeto():
    """Las 27 letras del alfabeto español."""
    return ALFABETO


def cifrar(texto, clave):
    """César: cada letra avanza 'clave' puestos (Z + 1 = A). Espacios, signos y dígitos no cambian."""
    return _mover(_texto(texto), _clave(clave))


def descifrar(texto, clave):
    """La inversa: cada letra retrocede 'clave' puestos."""
    return _mover(_texto(texto), -_clave(clave))


def pasos(texto, clave):
    """Letra a letra: qué entra y qué sale (solo letras del alfabeto)."""
    t, k = _texto(texto), _clave(clave)
    return [{"entra": c, "sale": _mover(c, k)} for c in t if c in ALFABETO]


def todas_las_claves(texto):
    """Fuerza bruta: el texto descifrado con cada una de las 27 claves."""
    t = _texto(texto)
    return [{"clave": k, "texto": _mover(t, -k)} for k in range(N)]


def frecuencias(texto):
    """Porcentaje de cada una de las 27 letras en el texto (1 decimal). Sin letras, todo 0.0."""
    letras = [c for c in _texto(texto) if c in ALFABETO]
    total = len(letras)
    return {c: round(100 * letras.count(c) / total, 1) if total else 0.0 for c in ALFABETO}


def frecuencias_es():
    """Frecuencias de referencia del español, en %."""
    return dict(_ES)


def candidatos(texto):
    """La clave cuyo descifrado se parece más al español (menor chi-cuadrado)."""
    t = _texto(texto)
    letras = "".join(c for c in t if c in ALFABETO)
    if not letras:
        return {"clave": 0, "texto": ""}
    esperado = {c: len(letras) * p / 100 for c, p in _ES.items()}

    def chi(k):
        plano = _mover(letras, -k)
        return sum((plano.count(c) - e) ** 2 / e for c, e in esperado.items())

    mejor = min(range(N), key=chi)
    return {"clave": mejor, "texto": _mover(t, -mejor)}
