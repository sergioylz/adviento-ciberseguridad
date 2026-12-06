"""Día 6 - Cifrado de Vigenère.
Como el César, pero cada letra se desplaza según una letra de una palabra clave que se repite. Aquí lo cifras,
lo ves letra a letra, adivinas la longitud de la clave con el índice de coincidencia y lo rompes columna a columna."""
import unicodedata

ALFABETO = "ABCDEFGHIJKLMNÑOPQRSTUVWXYZ"
N = len(ALFABETO)  # 27
SIN_TILDES = str.maketrans("ÁÉÍÓÚÜ", "AEIOUU")  # la Ñ no se toca: es una letra propia

# Frecuencias del español en %. Fuente: Fletcher Pratt, "Secret and Urgent" (1939), pp. 254-255,
# recogidas en Wikipedia (es), "Frecuencia de aparición de letras". Las mismas que el día 5.
_ES = {"A": 12.53, "B": 1.42, "C": 4.68, "D": 5.86, "E": 13.68, "F": 0.69, "G": 1.01, "H": 0.70, "I": 6.25,
       "J": 0.44, "K": 0.02, "L": 4.97, "M": 3.15, "N": 6.71, "Ñ": 0.31, "O": 8.68, "P": 2.51, "Q": 0.88,
       "R": 6.87, "S": 7.98, "T": 4.63, "U": 3.93, "V": 0.90, "W": 0.01, "X": 0.22, "Y": 0.90, "Z": 0.52}


def _texto(texto):
    """Comprueba que es str y lo pasa a mayúsculas sin tildes."""
    if not isinstance(texto, str):
        raise TypeError("El texto debe ser una cadena (str).")
    return unicodedata.normalize("NFC", texto).upper().translate(SIN_TILDES)


def _letras(texto):
    """Solo las letras del alfabeto, en mayúsculas y sin tildes."""
    return "".join(c for c in _texto(texto) if c in ALFABETO)


def _clave(clave):
    """La clave como lista de desplazamientos (A = 0, B = 1...). Necesita al menos una letra."""
    k = _letras(clave)
    if not k:
        raise ValueError("La clave necesita al menos una letra.")
    return [ALFABETO.index(c) for c in k]


def _aplicar(texto, saltos, signo):
    """Mueve cada letra según la letra de clave que toca; la clave solo avanza con letras del mensaje."""
    out, i = [], 0
    for c in _texto(texto):
        if c in ALFABETO:
            out.append(ALFABETO[(ALFABETO.index(c) + signo * saltos[i % len(saltos)]) % N])
            i += 1
        else:
            out.append(c)
    return "".join(out)


def alfabeto():
    """Las 27 letras del alfabeto español."""
    return ALFABETO


def cifrar(texto, clave):
    """Vigenère: cada letra avanza tantos puestos como vale la letra de la clave que le toca (A = 0)."""
    return _aplicar(texto, _clave(clave), 1)


def descifrar(texto, clave):
    """La inversa: cada letra retrocede lo que vale su letra de clave."""
    return _aplicar(texto, _clave(clave), -1)


def pasos(texto, clave):
    """Letra a letra: qué entra, con qué letra de la clave y qué sale (solo letras del mensaje)."""
    saltos = _clave(clave)
    return [{"entra": c, "clave": ALFABETO[saltos[i % len(saltos)]],
             "sale": ALFABETO[(ALFABETO.index(c) + saltos[i % len(saltos)]) % N]}
            for i, c in enumerate(_letras(texto))]


def tabla():
    """La tabla de Vigenère: fila i = el alfabeto desplazado i puestos."""
    return [ALFABETO[i:] + ALFABETO[:i] for i in range(N)]


def indice_coincidencia(texto):
    """Probabilidad de que dos letras sacadas al azar del texto sean iguales: sum(f*(f-1)) / (L*(L-1)).
    Sin normalizar: el español ronda 0.07-0.08 y un texto de letras al azar 1/27 = 0.037. Con menos de 2 letras, 0.0."""
    letras = _letras(texto)
    total = len(letras)
    if total < 2:
        return 0.0
    return sum(letras.count(c) * (letras.count(c) - 1) for c in ALFABETO) / (total * (total - 1))


def _columnas(letras, n):
    """Reparte las letras en n grupos: el grupo j son las letras cifradas con la letra j de la clave."""
    return [letras[j::n] for j in range(n)]


def longitud_clave_probable(texto, maximo=10):
    """Para cada longitud n de 1 a maximo, índice de coincidencia medio de sus n columnas, de mayor a menor.
    Con la longitud buena cada columna es un César y su índice se parece al del español."""
    if isinstance(maximo, bool) or not isinstance(maximo, int) or maximo < 1:
        raise ValueError("El máximo debe ser un entero mayor que 0.")
    letras = _letras(texto)
    res = [{"longitud": n, "indice": sum(map(indice_coincidencia, _columnas(letras, n))) / n}
           for n in range(1, maximo + 1) if len(letras) >= 2 * n]
    return sorted(res, key=lambda r: -r["indice"])


def _mejor_salto(columna):
    """El desplazamiento cuya columna descifrada se parece más al español (menor chi-cuadrado)."""
    esperado = {c: len(columna) * p / 100 for c, p in _ES.items()}

    def chi(k):
        plano = "".join(ALFABETO[(ALFABETO.index(c) - k) % N] for c in columna)
        return sum((plano.count(c) - e) ** 2 / e for c, e in esperado.items())

    return min(range(N), key=chi)


def romper_por_bloques(texto, longitud):
    """Rompe el Vigenère sabiendo la longitud de la clave: cada columna es un César que se resuelve con frecuencias."""
    if isinstance(longitud, bool) or not isinstance(longitud, int) or longitud < 1:
        raise ValueError("La longitud debe ser un entero mayor que 0.")
    letras = _letras(texto)
    if not letras:
        return {"clave": "", "texto": texto}
    clave = "".join(ALFABETO[_mejor_salto(col)] for col in _columnas(letras, longitud) if col)
    return {"clave": clave, "texto": descifrar(texto, clave)}
