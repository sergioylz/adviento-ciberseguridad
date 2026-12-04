"""Día 1 · Laboratorio de contraseñas.
Este archivo se ejecuta tal cual en tu navegador (Pyodide = Python compilado a WebAssembly).
La página solo dibuja: todo el cálculo está aquí."""
import itertools
import math
import re
import secrets
import string
import time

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
# Contraseñas que cualquier atacante prueba primero (mini-lista; las reales tienen millones).
COMUNES = (
    "123456 password 123456789 12345678 12345 qwerty abc123 111111 123123 iloveyou admin welcome monkey "
    "dragon letmein football contrasena password1 qwerty123 1q2w3e4r sunshine princess master hola1234 "
    "barcelona realmadrid amor teamo secreto test pass login michael shadow superman trustno1 654321 "
    "666666 121212 000000 1234 passw0rd azerty hunter2 freedom whatever starwars sergio maria carlos "
    "david javier daniel pablo laura sofia lucas ana juan verano invierno futbol"
).split()
SECUENCIAS = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm", "qazwsxedc"]
LEET = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5"}
LEET_TAB = str.maketrans(LEET)  # texto -> l33t
LEET_INV = str.maketrans({"4": "a", "@": "a", "3": "e", "1": "i", "0": "o", "5": "s", "$": "s", "7": "t"})
VOCABULARIO = 20_000  # cuántas palabras asumimos en un diccionario real
SEGUNDOS_ANIO = 31_536_000

# Atacantes: intentos por segundo (órdenes de magnitud, no cifras exactas)
ATACANTES = [
    ("Web con límite de intentos", 10),
    ("Web sin límite", 1_000),
    ("Offline · hash lento (bcrypt)", 20_000),
    ("Offline · GPU · hash rápido (MD5)", 100_000_000_000),
]


# ---------------------------------------------------------------- utilidades
def humano(segundos):
    """Convierte segundos en una frase legible."""
    if segundos < 1:
        return "menos de 1 segundo"
    for nombre, d in (("años", SEGUNDOS_ANIO), ("días", 86_400), ("horas", 3_600), ("minutos", 60), ("segundos", 1)):
        if segundos >= d:
            v = segundos / d
            if nombre == "años" and v >= 1e9:
                return f"{v:.1e} años"
            return (f"{v:,.1f}" if v < 10 else f"{v:,.0f}").replace(",", ".") + f" {nombre}"


def barra(bits, ancho=32):
    lleno = min(ancho, round(bits / 128 * ancho))
    return "█" * lleno + "░" * (ancho - lleno)


def nivel(bits):
    """0 muy débil · 1 débil · 2 aceptable · 3 fuerte"""
    return 0 if bits < 36 else 1 if bits < 60 else 2 if bits < 80 else 3


def _fila(nombre, velocidad, segundos):
    return {"nombre": nombre, "vel": f"{velocidad:,}/s".replace(",", "."), "tiempo": humano(segundos)}


def tiempos(bits):
    """Tiempo MEDIO de romperla (la mitad del espacio) para cada tipo de atacante."""
    medio = 2.0 ** min(bits, 1000) / 2
    return [_fila(n, v, medio / v) for n, v in ATACANTES]


# ---------------------------------------------------------------- 1. generar
def generar(longitud, simbolos, sin_parecidos):
    """Contraseña aleatoria. secrets usa el generador criptográfico del sistema; `random` NO sirve aquí."""
    alfabeto = string.ascii_letters + string.digits + (SIMBOLOS if simbolos else "")
    if sin_parecidos:
        alfabeto = "".join(c for c in alfabeto if c not in PARECIDOS)
    clave = "".join(secrets.choice(alfabeto) for _ in range(longitud))
    combinaciones = len(alfabeto) ** longitud  # entero exacto: Python no desborda
    bits = longitud * math.log2(len(alfabeto))
    return {
        "texto": clave, "alfabeto": len(alfabeto), "bits": bits, "barra": barra(bits), "nivel": nivel(bits),
        "combinaciones": f"{float(combinaciones):.2e}", "cifras": len(str(combinaciones)), "tiempos": tiempos(bits),
    }


def frase(palabras, separador, mayusculas, numero):
    """Passphrase: palabras elegidas al azar. Cada palabra aporta log2(tamaño de la lista) bits."""
    elegidas = [secrets.choice(PALABRAS) for _ in range(palabras)]
    if mayusculas:
        elegidas = [p.capitalize() for p in elegidas]
    texto = separador.join(elegidas)
    bits = palabras * math.log2(len(PALABRAS))
    if numero:
        texto += separador + str(secrets.randbelow(100))
        bits += math.log2(100)
    return {"texto": texto, "alfabeto": len(PALABRAS), "bits": bits, "barra": barra(bits), "nivel": nivel(bits),
            "combinaciones": f"{2.0 ** bits:.2e}", "cifras": int(bits * 0.30103) + 1, "tiempos": tiempos(bits),
            "nota": f"Lista de solo {len(PALABRAS)} palabras ({math.log2(len(PALABRAS)):.1f} bits/palabra). "
                    "Con una lista real de 7.776 (Diceware) serían 12,9 bits/palabra."}


# ---------------------------------------------------------------- 2. analizar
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
                cands.append((n, tipo + " con sustituciones (l33t)", bits + 2))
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
    """Descompone la contraseña en piezas y estima su fuerza REAL (no la teórica)."""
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
    consejos = []
    if len(pw) < 14:
        consejos.append("Alarga: apunta a 14 caracteres o más. Cada carácter extra multiplica el trabajo.")
    if any(p["tipo"] != "carácter" for p in piezas):
        consejos.append("Evita palabras, años y secuencias: el atacante las prueba antes que nada.")
    if tam < 62:
        consejos.append("Mezcla mayúsculas, minúsculas y números (o mejor: una frase de varias palabras al azar).")
    consejos.append("Lo ideal: un gestor de contraseñas y una distinta para cada sitio.")
    return {"vacio": False, "longitud": len(pw), "alfabeto": tam, "teoricos": round(teoricos, 1),
            "reales": round(reales, 1), "nivel": nivel(reales), "barra": barra(reales), "piezas": piezas,
            "tiempos": tiempos(reales), "consejos": consejos}


# ---------------------------------------------------------------- 3. atacar
_ALFA_BF = string.ascii_lowercase + string.digits
_SUFIJOS = ["", "1", "12", "123", "1234", "!", "1!", "*", "#"] + [str(a) for a in range(2015, 2027)] \
    + [f"{a}!" for a in range(2020, 2027)]
_ataque = {}


def _mutaciones(base):
    """Lo que hace un atacante listo con cada palabra: mayúscula, l33t y un sufijo típico."""
    for v in sorted({base, base.capitalize(), base.upper(), base.translate(LEET_TAB), base.capitalize().translate(LEET_TAB)}):
        for s in _SUFIJOS:
            yield v + s


def _diccionario():
    for base in COMUNES + PALABRAS:
        yield from _mutaciones(base)


def _fuerza_bruta():
    for largo in range(1, 5):
        for t in itertools.product(_ALFA_BF, repeat=largo):
            yield "".join(t)


def iniciar_ataque(objetivo, modo):
    if not objetivo:
        return {"error": "Escribe una contraseña objetivo."}
    if modo == "bruta":
        if len(objetivo) > 4 or any(c not in _ALFA_BF for c in objetivo):
            return {"error": "En vivo: máximo 4 caracteres, solo a-z y 0-9. Más largo tardaría demasiado: mira el análisis."}
        gen, espacio = _fuerza_bruta(), sum(36 ** k for k in range(1, 5))
    else:
        gen, espacio = _diccionario(), sum(1 for _ in _diccionario())
    _ataque.clear()
    _ataque.update(gen=gen, objetivo=objetivo, probados=0, cpu=0.0, espacio=espacio)
    return {"espacio": espacio}


def paso_ataque(n):
    """Prueba hasta n candidatos y devuelve el estado. La página lo llama en bucle para animar.
    El ritmo se mide solo con el tiempo de cálculo (no con las pausas entre fotogramas)."""
    a, ultimo, encontrado, agotado = _ataque, "", False, False
    t0 = time.perf_counter()
    for _ in range(n):
        try:
            ultimo = next(a["gen"])
        except StopIteration:
            agotado = True
            break
        a["probados"] += 1
        if ultimo == a["objetivo"]:
            encontrado = True
            break
    a["cpu"] += time.perf_counter() - t0
    t = max(a["cpu"], 1e-9)
    return {"probados": a["probados"], "espacio": a["espacio"], "ultimo": ultimo, "encontrado": encontrado,
            "agotado": agotado, "segundos": round(t, 2), "ritmo": round(a["probados"] / t)}


def estimar(espacio, ritmo):
    """¿Cuánto tardaría el mismo espacio con otros atacantes? (tiempo medio)"""
    medio = espacio / 2
    filas = [_fila("Tu navegador ahora (Python)", ritmo, medio / max(ritmo, 1))]
    return filas + [_fila(n, v, medio / v) for n, v in ATACANTES[2:]]
