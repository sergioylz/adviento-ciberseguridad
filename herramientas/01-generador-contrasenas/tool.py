"""Día 1 - Laboratorio de contraseñas.
Este archivo se ejecuta tal cual en tu navegador (Pyodide = Python compilado a WebAssembly).
La página solo dibuja: todo el cálculo está aquí."""
import math
import re
import secrets
import string
from functools import lru_cache

# ---------------------------------------------------------------- datos
SIMBOLOS = "!@#$%^&*()-_=+[]{};:,.?"
PARECIDOS = "lIO01"  # se confunden al leerlos: l/I/1 y O/0
PALABRAS = (
    "abeja acero aguila alba arbol arena astro aurora bahia balsa barco bosque brisa bruma cabra cacto "
    "calle campo canal canto cerro cielo cobre coral costa cueva dado delta duna eco encina escudo "
    "estrella faro fuego flor fuente gato glaciar grano grulla halcon hielo hoguera huerto isla jarra "
    "jungla lago lampara lava leon libro lince llama lobo luna lluvia madera mapa marea melon mesa miel "
    "monte muelle musgo nevada nido niebla nube ocaso oasis ola olivo orilla oso paloma panal pared pez "
    "piedra pino plata playa pluma polen pozo prado puente puerto queso rama raton rayo remo rio roble "
    "roca rosa sal selva sierra sol tigre tinta torre trigo trueno valle vela viento volcan zorro"
).split()
# Lista breve para detectar patrones incluso cuando el archivo local no está disponible.
COMUNES = (
    "123456 password 123456789 12345678 12345 qwerty abc123 111111 123123 iloveyou admin welcome monkey "
    "dragon letmein football contrasena password1 qwerty123 1q2w3e4r sunshine princess master hola1234 "
    "barcelona realmadrid amor teamo secreto test pass login michael shadow superman trustno1 654321 "
    "666666 121212 000000 1234 passw0rd azerty hunter2 freedom whatever starwars sergio maria carlos "
    "david javier daniel pablo laura sofia lucas ana juan verano invierno futbol"
).split()
SECUENCIAS = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm", "qazwsxedc"]
LEET_INV = str.maketrans({"4": "a", "@": "a", "3": "e", "1": "i", "0": "o", "5": "s", "$": "s", "7": "t"})
VOCABULARIO = 20_000  # cuántas palabras asumimos en un diccionario real
SEGUNDOS_ANIO = 31_536_000

LIMITE_COMUNES = 10_000
_comunes = {}
SUFIJO = re.compile(r"(?:[0-9]{1,6}[^\w\s]*|[^\w\s]+)$")
RITMO_RAPIDO = 100_000_000_000
ATACANTES = [
    ("Web con límite de intentos", 10),
    ("Web sin límite de intentos", 1_000),
    ("Copia robada, protección lenta (bcrypt)", 20_000),
    ("Copia robada, protección rápida (MD5, GPU)", RITMO_RAPIDO),
]


def _entero(numero):
    return f"{numero:,}".replace(",", ".")


def humano(segundos):
    """Convierte segundos en una frase legible."""
    if segundos < 1:
        return "menos de 1 segundo"
    for nombre, unidad in (("año", SEGUNDOS_ANIO), ("día", 86_400), ("hora", 3_600),
                           ("minuto", 60), ("segundo", 1)):
        if segundos >= unidad:
            valor = segundos / unidad
            if valor >= 1e9:
                return "más de mil millones de años (mucho más que la edad del universo)"
            cifra = round(valor, 1) if valor < 10 else round(valor)
            cantidad = _entero(int(cifra)) if cifra == int(cifra) else str(cifra).replace(".", ",")
            plural = nombre + ("s" if cifra != 1 else "")
            return f"{cantidad} {plural}"


def nivel(bits):
    """0 muy débil - 1 débil - 2 aceptable - 3 fuerte."""
    return 0 if bits < 36 else 1 if bits < 60 else 2 if bits < 80 else 3


def tiempos(bits):
    """Calcula el tiempo medio de probar un espacio de 2^bits candidatos."""
    medio = (2.0 ** bits + 1) / 2
    return [{"nombre": nombre, "vel": f"{_entero(ritmo)}/s", "tiempo": humano(medio / ritmo)}
            for nombre, ritmo in ATACANTES]


def _resumen(combinaciones):
    bits = math.log2(combinaciones)
    return {
        "nivel": nivel(bits), "bits": round(bits, 1), "combinaciones": _entero(combinaciones),
        "tiempo": humano((combinaciones + 1) / (2 * RITMO_RAPIDO)),
    }


def generar(longitud, simbolos, sin_parecidos, minusculas=True, mayusculas=True,
            digitos=True, excluir="", garantizar=False):
    """Elige uniformemente entre las claves que cumplen las opciones."""
    if type(longitud) is not int or not 1 <= longitud <= 128:
        return {"error": "Elige una longitud de 1 a 128 caracteres."}
    opciones = ((minusculas, string.ascii_lowercase), (mayusculas, string.ascii_uppercase),
                (digitos, string.digits), (simbolos, SIMBOLOS))
    vetados = set(excluir + (PARECIDOS if sin_parecidos else ""))
    clases = ["".join(c for c in grupo if c not in vetados) for activa, grupo in opciones if activa]
    if not any(clases):
        return {"error": "Deja disponible al menos un carácter."}
    if garantizar and (not all(clases) or longitud < len(clases)):
        return {"error": "Cada clase marcada necesita un carácter disponible y una posición."}
    alfabeto = "".join(clases)
    if not garantizar:
        clave = "".join(secrets.choice(alfabeto) for _ in range(longitud))
        return {"texto": clave, **_resumen(len(alfabeto) ** longitud)}

    # Cada rama se pesa por sus terminaciones válidas para elegir sin sesgo.
    @lru_cache(maxsize=None)
    def contar(restantes, faltan):
        if not faltan:
            return len(alfabeto) ** restantes
        if not restantes:
            return 0
        return sum(len(clase) * contar(restantes - 1, faltan & ~(1 << i))
                   for i, clase in enumerate(clases))

    faltan = (1 << len(clases)) - 1
    combinaciones = contar(longitud, faltan)
    indice = secrets.randbelow(combinaciones)
    clave = []
    for restantes in range(longitud - 1, -1, -1):
        for i, clase in enumerate(clases):
            nuevas_faltantes = faltan & ~(1 << i)
            por_caracter = contar(restantes, nuevas_faltantes)
            bloque = len(clase) * por_caracter
            if indice < bloque:
                posicion, indice = divmod(indice, por_caracter)
                clave.append(clase[posicion])
                faltan = nuevas_faltantes
                break
            indice -= bloque
    return {"texto": "".join(clave), **_resumen(combinaciones)}


def frase(palabras, separador, mayusculas, numero):
    """Elige palabras con reemplazo y, opcionalmente, un número de dos cifras."""
    if type(palabras) is not int or not 3 <= palabras <= 16:
        return {"error": "Elige de 3 a 16 palabras."}
    if not re.fullmatch(r"[^a-zA-Z0-9]{0,3}", separador):
        return {"error": "Usa hasta tres espacios o símbolos como separador."}
    # Sin separador, esta lista permite recuperar cada palabra sin ambigüedad.
    lista = PALABRAS if separador else [
        p for p in PALABRAS if not any(q != p and p.startswith(q) for q in PALABRAS)
    ]
    elegidas = [secrets.choice(lista) for _ in range(palabras)]
    if mayusculas:
        elegidas = [p.capitalize() for p in elegidas]
    texto = separador.join(elegidas)
    combinaciones = len(lista) ** palabras
    if numero:
        texto += separador + f"{secrets.randbelow(100):02d}"
        combinaciones *= 100
    return {"texto": texto, **_resumen(combinaciones),
            "nota": f"Cada palabra se elige al azar de una lista de {len(lista)} palabras."}


def pin(longitud):
    """Genera un PIN uniforme, incluidos los que empiezan por cero."""
    if type(longitud) is not int or not 4 <= longitud <= 12:
        return {"error": "Elige un PIN de 4 a 12 dígitos."}
    espacio = 10 ** longitud
    return {"texto": str(secrets.randbelow(espacio)).zfill(longitud), **_resumen(espacio)}


def pronunciable(silabas):
    """Alterna consonante y vocal para poder leer la clave en voz alta."""
    if type(silabas) is not int or not 4 <= silabas <= 16:
        return {"error": "Elige de 4 a 16 sílabas."}
    consonantes, vocales = "bdfjlmnprst", "aeiou"
    texto = "".join(secrets.choice(consonantes) + secrets.choice(vocales) for _ in range(silabas))
    return {"texto": texto, **_resumen((len(consonantes) * len(vocales)) ** silabas)}


def cargar_comunes(texto):
    """Conserva la posición de la primera aparición de cada entrada."""
    _comunes.clear()
    entradas = [linea for linea in texto.splitlines() if linea.strip()]
    if len(entradas) < LIMITE_COMUNES:
        return False
    for puesto, entrada in enumerate(entradas[:LIMITE_COMUNES], 1):
        _comunes.setdefault(entrada, puesto)
    return True


def _coincidencia(texto, normalizar=False):
    candidatos = (texto.lower(), texto.lower().translate(LEET_INV)) if normalizar else (texto,)
    for entrada in candidatos:
        if entrada in _comunes and (not normalizar or entrada != texto):
            return {"texto": texto, "entrada": entrada, "puesto": _entero(_comunes[entrada])}
    return None


def _comparar_comunes(pw):
    if not _comunes:
        return None
    exacta = _coincidencia(pw)
    normalizada = _coincidencia(pw, normalizar=True)
    variante = None
    sufijo = SUFIJO.search(pw)
    if sufijo and sufijo.start() >= 3:
        base = pw[:sufijo.start()]
        variante = _coincidencia(base) or _coincidencia(base, normalizar=True)
        if variante:
            variante["sufijo"] = sufijo.group()
    return {"exacta": exacta, "normalizada": normalizada, "variante": variante}


def _tamano_alfabeto(pw):
    t = 0
    t += 26 if re.search("[a-z]", pw) else 0
    t += 26 if re.search("[A-Z]", pw) else 0
    t += 10 if re.search("[0-9]", pw) else 0
    t += 33 if re.search("[^a-zA-Z0-9]", pw) else 0
    return max(t, 1)


def _mejor_trozo(pw, i, bits_car):
    """¿Empieza en la posición i algún patrón predecible? Devuelve (largo, tipo, bits) o None."""
    resto, bajo = pw[i:], pw[i:].lower()
    norm = bajo.translate(LEET_INV)
    cands = []
    for lista, tipo, bits in ((COMUNES, "contraseña típica", math.log2(len(COMUNES))),
                              (PALABRAS, "palabra de diccionario", math.log2(VOCABULARIO))):
        for w in lista:
            n = len(w)
            if n < 3:
                continue
            if bajo.startswith(w):
                cands.append((n, tipo, bits + (1 if resto[:n] != bajo[:n] else 0)))  # +1: ¿mayúscula?
            elif norm.startswith(w):
                cands.append((n, tipo + " con letras sustituidas", bits + 2))
    # Entradas de la lista de filtraciones (si se cargó): basta mirar los prefijos.
    for n in range(4, len(resto) + 1):
        if bajo[:n] in _comunes:
            cands.append((n, "contraseña filtrada", math.log2(_comunes[bajo[:n]]) + (1 if resto[:n] != bajo[:n] else 0)))
        elif norm[:n] in _comunes:
            cands.append((n, "contraseña filtrada con letras sustituidas", math.log2(_comunes[norm[:n]]) + 2))
    if re.match(r"(19|20)\d\d", resto):
        cands.append((4, "año", math.log2(130)))
    for s in SECUENCIAS:
        for sec in (s, s[::-1]):
            k = 0
            while k < len(bajo) and bajo[: k + 1] in sec:
                k += 1
            if k >= 3:
                cands.append((k, "secuencia", 5.0))
    k = len(resto) - len(resto.lstrip(resto[0]))
    if k >= 3:
        cands.append((k, "repetición", bits_car + math.log2(k)))
    cands = [c for c in cands if c[2] < c[0] * bits_car]  # solo si es más barato que adivinar al azar
    return max(cands, key=lambda c: (c[0], -c[2])) if cands else None


def analizar(pw):
    """Estima la dificultad a partir de patrones y de la lista local."""
    pw = pw[:128]
    if not pw:
        return {"vacio": True}
    tam = _tamano_alfabeto(pw)
    bits_car = math.log2(tam)
    piezas, i = [], 0
    while i < len(pw):
        t = _mejor_trozo(pw, i, bits_car)
        if t:
            piezas.append({"texto": pw[i:i + t[0]], "tipo": t[1], "bits": round(t[2], 1)})
            i += t[0]
        else:
            piezas.append({"texto": pw[i], "tipo": "carácter", "bits": round(bits_car, 1)})
            i += 1
    reales = sum(p["bits"] for p in piezas)
    teoricos = len(pw) * bits_car
    comunes = _comparar_comunes(pw)
    if comunes:
        # Los multiplicadores son heurísticos y no representan un orden real de prueba.
        for clave, factor in (("exacta", 1), ("normalizada", 16), ("variante", 256)):
            coincidencia = comunes[clave]
            if coincidencia:
                puesto = _comunes[coincidencia["entrada"]]
                reales = min(reales, math.log2(puesto * factor))
    reales = min(reales, teoricos)
    consejos = []
    if len(pw) < 14:
        consejos.append("Alarga: apunta a 14 caracteres o más. Cada carácter extra multiplica el trabajo.")
    if any(p["tipo"] != "carácter" for p in piezas) or (comunes and any(comunes.values())):
        consejos.append("Evita palabras, años y secuencias: el atacante las prueba antes que nada.")
    if tam < 62:
        consejos.append("Mezcla mayúsculas, minúsculas y números (o mejor: una frase de varias palabras al azar).")
    consejos.append("Lo ideal: un gestor de contraseñas y una distinta para cada sitio.")
    resumen = _resumen(round(2 ** reales))
    resumen["bits"] = round(reales, 1)
    resumen["nivel"] = nivel(reales)
    return {"vacio": False, "teoricos": round(teoricos, 1), "reales": resumen["bits"],
            **resumen, "piezas": piezas, "comunes": comunes, "tiempos": tiempos(reales), "consejos": consejos}
