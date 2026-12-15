"""Esteganografía en imágenes (LSB): tres retos con bandera final y laboratorio interactivo.
Esconde y extrae mensajes cambiando el bit menos significativo de cada píxel (sin dependencias externas).
Las respuestas no están escritas en claro aquí: solo sus huellas SHA-256."""
import base64
import hashlib
import math
import struct
import zlib

ANCHO = 220
ALTO = 110
MAX_MSG = 400
_CANALES = {"RGB": (0, 1, 2), "R": (0,), "G": (1,), "B": (2,)}

_HUELLAS = {
    1: "c86a3aaa0ca2b3ae8c7bc71e4bcbfce911c66ced9a8c3c1de9d26cf1f03f8432",
    2: "b5962be931bfd4cb06f53b8c29eb19a82bca8d2c5e824aceeee3a847904fe45d",
    3: "7dec9a4104fd5144244dd0dce102d5ba41e50679fdceab85da214c48f34316bf",
}

_CARGAS = {
    1: "UHJpbWVyIHNlbGxvIGVuY29udHJhZG86IExVQ0VSTy4gRW4gUE5HLCBjYW1iaWFyIGVsIGJpdCBtZW5vcyBzaWduaWZpY2F0aXZvIGRlIGNhZGEgY2FuYWwgUkdCIGVzIGludmlzaWJsZSBhbCBvam8u",
    2: "QnVlbiBvam8gY29uIGxvcyBjYW5hbGVzLiBFbCBzZWd1bmRvIHNlbGxvIGVzOiBGQVJPTC4gTG9zIGNhbmFsZXMgRyB5IEIgc29sbyB0ZW5pYW4gcnVpZG8u",
    3: "QXF1aSBubyBlc3RhIGxhIGJhbmRlcmEuIEFicmUgZWwgdmlzb3IgZGUgcGxhbm8gZGUgYml0cyB5IG1pcmEgZWwgY2FuYWwgVmVyZGUgKEcpLCBiaXQgMC4=",
    "3_vis": "QURWe0JJVC1PQ1VMVE8tMTV9",
}

# Fuente pixel-art 5x7 para dibujar mensajes en el plano de bits (Reto 3)
_FUENTE = {
    "A": ["01110", "10001", "10001", "11111", "10001", "10001", "10001"],
    "B": ["11110", "10001", "10001", "11110", "10001", "10001", "11110"],
    "C": ["01110", "10001", "10000", "10000", "10000", "10001", "01110"],
    "D": ["11110", "10001", "10001", "10001", "10001", "10001", "11110"],
    "I": ["11111", "00100", "00100", "00100", "00100", "00100", "11111"],
    "L": ["10000", "10000", "10000", "10000", "10000", "10000", "11111"],
    "O": ["01110", "10001", "10001", "10001", "10001", "10001", "01110"],
    "T": ["11111", "00100", "00100", "00100", "00100", "00100", "00100"],
    "U": ["10001", "10001", "10001", "10001", "10001", "10001", "01110"],
    "V": ["10001", "10001", "10001", "10001", "10001", "01010", "00100"],
    "1": ["00100", "01100", "00100", "00100", "00100", "00100", "01110"],
    "5": ["11111", "10000", "11110", "00001", "00001", "10001", "01110"],
    "-": ["00000", "00000", "00000", "11111", "00000", "00000", "00000"],
    "{": ["00110", "01000", "01000", "10000", "01000", "01000", "00110"],
    "}": ["01100", "00010", "00010", "00001", "00010", "00010", "01100"],
}

_RETOS_META = [
    {
        "id": 1,
        "titulo": "Imagen 1 · Noche en la sierra (LSB clásico en RGB)",
        "historia": "Nos han pasado esta postal invernal en PNG. A simple vista es solo un cielo estrellado, pero alguien escondió un mensaje en el último bit de cada píxel.",
        "pide": "Escribe el primer sello (la palabra en mayúsculas del mensaje oculto).",
        "pistas": [
            "En esteganografía LSB clásica, el mensaje se reparte por orden en los tres canales (RGB), usando el bit 0 (el menos significativo).",
            "Selecciona Canal = RGB y Bit = 0 en el inspector y pulsa «Extraer texto».",
            "El sello es la palabra en mayúsculas que aparece tras «Primer sello encontrado:».",
        ],
        "explicacion": "Cambiar el bit 0 de cada canal RGB modifica el color en como mucho ±1 sobre 255: el ojo humano no lo nota, pero el mensaje viaja íntegro en PNG.",
    },
    {
        "id": 2,
        "titulo": "Imagen 2 · Faro al atardecer (secreto en un solo canal)",
        "historia": "Esta segunda imagen también lleva un mensaje, pero si intentas leer los tres canales a la vez (RGB) solo saldrá texto sin sentido.",
        "pide": "Escribe el segundo sello.",
        "pistas": [
            "No siempre se usan los tres canales RGB. Prueba a extraer eligiendo un único canal: R (rojo), G (verde) o B (azul).",
            "Si miras el visor de plano de bits en Bit 0 cambiando de canal, verás que el Rojo (R) tiene una franja superior distinta al ruido del resto.",
            "Extrae con Canal = R y Bit = 0 para leer el segundo sello.",
        ],
        "explicacion": "Esconder datos en un solo canal reduce la capacidad a un tercio, pero evita que los extractores genéricos en RGB lo encuentren a la primera.",
    },
    {
        "id": 3,
        "titulo": "Imagen 3 · Radar ártico (la bandera a plena vista)",
        "historia": "Última imagen. Extraer texto en RGB solo te dará una pista: la bandera final no está codificada como texto ASCII, sino dibujada directamente dentro de un plano de bits.",
        "pide": "Escribe la bandera completa con formato ADV{...}.",
        "pistas": [
            "Extrae primero en Canal = RGB, Bit = 0 para leer la pista que dejaron escondida.",
            "Usa el «Visor de plano de bits» (sin extraer texto): pon Bit = 0 y ve probando los canales R, G y B.",
            "En el canal Verde (G), Bit = 0, la bandera aparece dibujada directamente en blanco sobre negro.",
        ],
        "explicacion": "En los CTFs reales (y herramientas como StegSolve) no siempre hay texto ASCII: a veces se oculta una imagen entera o un código QR en el plano de bit 0 de un canal.",
    },
]


def _a_bytes(datos):
    if hasattr(datos, "to_py"):
        datos = datos.to_py()
    if isinstance(datos, (bytes, bytearray, memoryview)):
        return bytearray(datos)
    if isinstance(datos, list):
        return bytearray(int(x) & 0xFF for x in datos)
    raise TypeError("Los píxeles deben llegar como bytes o lista de enteros.")


def _validar_dims(rgba, ancho, alto):
    if type(ancho) is not int or type(alto) is not int or ancho < 1 or alto < 1:
        raise ValueError("Dimensiones de imagen no válidas.")
    if len(rgba) != ancho * alto * 4:
        raise ValueError("El número de bytes RGBA no coincide con ancho × alto × 4.")


def _validar_canal_bit(canal, bit):
    if canal not in _CANALES:
        raise ValueError("Canal desconocido (usa RGB, R, G o B).")
    if type(bit) is not int or not 0 <= bit <= 7:
        raise ValueError("El plano de bit debe ser un entero entre 0 y 7.")


def _codificar_png(rgba, ancho, alto):
    """Genera un PNG válido (RGBA, sin compresión con pérdida) usando solo stdlib."""
    def chunk(tipo, data):
        crc = zlib.crc32(tipo + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tipo + data + struct.pack(">I", crc)

    raw = bytearray()
    stride = ancho * 4
    for y in range(alto):
        raw.append(0)  # filtro None
        raw.extend(rgba[y * stride:(y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", ancho, alto, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw), 6)) + chunk(b"IEND", b"")


def _incrustar_texto(rgba, texto, canal="RGB", bit=0):
    datos = texto.encode("utf-8") + b"\x00"
    bits = []
    for byte in datos:
        for k in range(7, -1, -1):
            bits.append((byte >> k) & 1)
    canales = _CANALES[canal]
    capacidad = (len(rgba) // 4) * len(canales)
    if len(bits) > capacidad:
        raise ValueError(f"El mensaje no cabe en esta imagen (máximo {capacidad // 8 - 1} bytes en canal {canal}).")
    mask_clear = ~(1 << bit) & 0xFF
    idx = 0
    for px in range(0, len(rgba), 4):
        for c in canales:
            if idx >= len(bits):
                return len(bits)
            rgba[px + c] = (rgba[px + c] & mask_clear) | (bits[idx] << bit)
            idx += 1
    return len(bits)


def _dibujar_texto_plano(rgba, ancho, alto, texto, canal_idx=1, bit=0):
    """Pone a 0 el bit elegido en todo el canal (tras las 3 primeras filas) y dibuja texto en bit=1."""
    mask_clear = ~(1 << bit) & 0xFF
    bit_on = 1 << bit
    # Limpiar desde la fila 6 hacia abajo para no pisar la pista de las 2 primeras filas
    for y in range(6, alto):
        for x in range(ancho):
            p = (y * ancho + x) * 4 + canal_idx
            rgba[p] &= mask_clear

    escala = 2
    ancho_char = 6 * escala
    total_w = len(texto) * ancho_char - escala
    ox = max(4, (ancho - total_w) // 2)
    oy = max(12, (alto - 7 * escala) // 2)

    # Si es demasiado ancho con escala 2, usar escala 1 con marco
    if total_w > ancho - 8:
        escala = 1
        ancho_char = 6
        total_w = len(texto) * ancho_char - 1
        ox = max(4, (ancho - total_w) // 2)
        oy = max(12, (alto - 7) // 2)

    # Marco sutil alrededor de la bandera para hacerla inconfundible
    for x in range(ox - 6, ox + total_w + 6):
        if 0 <= x < ancho:
            for y in (oy - 6, oy + 7 * escala + 5):
                if 6 <= y < alto:
                    rgba[(y * ancho + x) * 4 + canal_idx] |= bit_on
    for y in range(oy - 6, oy + 7 * escala + 6):
        if 6 <= y < alto:
            for x in (ox - 6, ox + total_w + 5):
                if 0 <= x < ancho:
                    rgba[(y * ancho + x) * 4 + canal_idx] |= bit_on

    for idx, ch in enumerate(texto):
        glifo = _FUENTE.get(ch)
        if not glifo:
            continue
        gx = ox + idx * ancho_char
        for gy, fila in enumerate(glifo):
            for gx_off, bit_px in enumerate(fila):
                if bit_px == "1":
                    for sy in range(escala):
                        for sx in range(escala):
                            px = gx + gx_off * escala + sx
                            py = oy + gy * escala + sy
                            if 0 <= px < ancho and 6 <= py < alto:
                                rgba[(py * ancho + px) * 4 + canal_idx] |= bit_on


def _escena_sierra(ancho, alto):
    """Escena 1: noche estrellada sobre montañas nevadas."""
    buf = bytearray(ancho * alto * 4)
    for y in range(alto):
        t = y / alto
        for x in range(ancho):
            p = (y * ancho + x) * 4
            # Cielo degradado nocturno
            r = int(12 + 18 * t)
            g = int(20 + 36 * t)
            b = int(48 + 72 * t)
            # Luna
            dx, dy = x - 172, y - 24
            if dx * dx + dy * dy < 110:
                r, g, b = 236, 240, 212
            # Montañas (dos capas)
            m1 = int(68 + 16 * math.sin(x * 0.045) + 8 * math.cos(x * 0.11))
            m2 = int(80 + 12 * math.sin(x * 0.06 + 1.8) + 6 * math.cos(x * 0.15))
            if y > m1:
                r, g, b = 34, 48, 72
                if y < m1 + 5:
                    r, g, b = 188, 204, 224
            if y > m2:
                r, g, b = 18, 28, 44
            # Estrellas deterministas
            if y < m1 - 6 and ((x * 73 + y * 139) % 197) == 0:
                r, g, b = 240, 244, 255
            buf[p], buf[p + 1], buf[p + 2], buf[p + 3] = r, g, b, 255
    return buf


def _escena_faro(ancho, alto):
    """Escena 2: faro junto al mar al atardecer."""
    buf = bytearray(ancho * alto * 4)
    for y in range(alto):
        t = y / alto
        for x in range(ancho):
            p = (y * ancho + x) * 4
            if y < 68:  # cielo cálido
                r = int(46 + 175 * (y / 68))
                g = int(34 + 92 * (y / 68))
                b = int(86 + 38 * (1 - y / 68))
            else:  # mar
                onda = int(10 * math.sin(x * 0.12 + y * 0.4))
                r = max(0, min(255, 22 + onda))
                g = max(0, min(255, 58 + onda))
                b = max(0, min(255, 98 + onda))
            # Sol en el horizonte
            dx, dy = x - 72, y - 64
            if y < 68 and dx * dx + dy * dy < 260:
                r, g, b = 252, 206, 112
            # Torre del faro a la derecha
            if 152 <= x <= 166 and 28 <= y <= 76:
                r, g, b = (232, 232, 236) if ((y // 8) % 2 == 0) else (196, 48, 48)
            if 154 <= x <= 164 and 20 <= y < 28:
                r, g, b = 254, 238, 132
            # Ruido natural leve en G y B para que parezca foto real
            ruido = (x * 31 + y * 17) & 3
            buf[p] = max(0, min(255, r))
            buf[p + 1] = max(0, min(255, g ^ (ruido & 1)))
            buf[p + 2] = max(0, min(255, b ^ ((ruido >> 1) & 1)))
            buf[p + 3] = 255
    return buf


def _escena_radar(ancho, alto):
    """Escena 3: pantalla de radar verde/azul sobre paisaje ártico."""
    buf = bytearray(ancho * alto * 4)
    cx, cy = ancho // 2, alto // 2
    for y in range(alto):
        for x in range(ancho):
            p = (y * ancho + x) * 4
            dist = math.hypot(x - cx, y - cy)
            r = int(14 + 16 * (y / alto))
            g = int(42 + 48 * (1 - abs(x - cx) / ancho))
            b = int(58 + 52 * (y / alto))
            # Anillos concéntricos de radar
            if abs((dist % 18) - 9) < 0.75:
                r, g, b = 36, 132, 112
            if x == cx or y == cy:
                r, g, b = 28, 104, 92
            # Puntos de eco
            for ex, ey in ((60, 32), (168, 42), (144, 82)):
                if (x - ex) ** 2 + (y - ey) ** 2 < 10:
                    r, g, b = 120, 234, 176
            buf[p], buf[p + 1], buf[p + 2], buf[p + 3] = r, g, b, 255
    return buf


_CACHE_RETOS = {}


def _generar_reto_rgba(reto_id):
    if reto_id in _CACHE_RETOS:
        return bytearray(_CACHE_RETOS[reto_id])
    if reto_id == 1:
        rgba = _escena_sierra(ANCHO, ALTO)
        _incrustar_texto(rgba, base64.b64decode(_CARGAS[1]).decode(), canal="RGB", bit=0)
    elif reto_id == 2:
        rgba = _escena_faro(ANCHO, ALTO)
        _incrustar_texto(rgba, base64.b64decode(_CARGAS[2]).decode(), canal="R", bit=0)
    elif reto_id == 3:
        rgba = _escena_radar(ANCHO, ALTO)
        _incrustar_texto(rgba, base64.b64decode(_CARGAS[3]).decode(), canal="RGB", bit=0)
        _dibujar_texto_plano(rgba, ANCHO, ALTO, base64.b64decode(_CARGAS["3_vis"]).decode(), canal_idx=1, bit=0)
    else:
        raise ValueError("Reto desconocido.")
    _CACHE_RETOS[reto_id] = bytes(rgba)
    return rgba


# ==============================================================================
# API pública para index.html y tests
# ==============================================================================

def retos():
    salida = []
    for meta in _RETOS_META:
        rgba = _generar_reto_rgba(meta["id"])
        png_b64 = base64.b64encode(_codificar_png(rgba, ANCHO, ALTO)).decode()
        salida.append({
            "id": meta["id"],
            "titulo": meta["titulo"],
            "historia": meta["historia"],
            "pide": meta["pide"],
            "n_pistas": len(meta["pistas"]),
            "ancho": ANCHO,
            "alto": ALTO,
            "imagen": "data:image/png;base64," + png_b64,
        })
    return salida


def reto_pixeles(reto_id):
    if type(reto_id) is not int or reto_id not in (1, 2, 3):
        raise ValueError("Reto desconocido.")
    return {"ancho": ANCHO, "alto": ALTO, "rgba": list(_generar_reto_rgba(reto_id))}


def pista(reto_id, indice):
    if type(reto_id) is not int or not 1 <= reto_id <= len(_RETOS_META):
        raise ValueError("Reto desconocido.")
    pistas = _RETOS_META[reto_id - 1]["pistas"]
    if type(indice) is not int or not 0 <= indice < len(pistas):
        raise ValueError("Pista desconocida.")
    return pistas[indice]


def comprobar(reto_id, respuesta):
    if type(reto_id) is not int or reto_id not in _HUELLAS:
        raise ValueError("Reto desconocido.")
    if not isinstance(respuesta, str):
        raise TypeError("La respuesta debe ser texto.")
    huella = hashlib.sha256(respuesta.strip().casefold().encode()).hexdigest()
    ok = huella == _HUELLAS[reto_id]
    return {
        "correcto": ok,
        "explicacion": _RETOS_META[reto_id - 1]["explicacion"] if ok else "No coincide. Revisa el canal y el plano de bit en el inspector.",
    }


def extraer_lsb(rgba_datos, ancho, alto, canal="RGB", bit=0, max_chars=240):
    rgba = _a_bytes(rgba_datos)
    _validar_dims(rgba, ancho, alto)
    _validar_canal_bit(canal, bit)
    if type(max_chars) is not int or not 1 <= max_chars <= 2000:
        raise ValueError("Límite de caracteres no válido.")

    canales = _CANALES[canal]
    out = bytearray()
    byte_actual = 0
    cuenta = 0
    terminado = False
    for px in range(0, len(rgba), 4):
        for c in canales:
            b = (rgba[px + c] >> bit) & 1
            byte_actual = (byte_actual << 1) | b
            cuenta += 1
            if cuenta == 8:
                if byte_actual == 0:
                    terminado = True
                    break
                out.append(byte_actual)
                byte_actual = 0
                cuenta = 0
                if len(out) >= max_chars:
                    break
        if terminado or len(out) >= max_chars:
            break

    texto = out.decode("utf-8", errors="replace")
    imprimibles = sum(32 <= ord(ch) <= 126 or ch in "áéíóúñÁÉÍÓÚÑ¡¿" for ch in texto)
    legible = bool(texto) and (imprimibles / max(1, len(texto))) >= 0.85
    muestra = "".join(ch if (32 <= ord(ch) <= 126 or ch in "áéíóúñÁÉÍÓÚÑ¡¿") else "·" for ch in texto)
    return {
        "texto": muestra,
        "legible": legible,
        "terminado": terminado,
        "bytes": len(out),
    }


def plano_bits(rgba_datos, ancho, alto, canal="R", bit=0):
    rgba = _a_bytes(rgba_datos)
    _validar_dims(rgba, ancho, alto)
    _validar_canal_bit(canal, bit)

    canales = _CANALES[canal]
    out = bytearray(len(rgba))
    unos = 0
    total = ancho * alto
    for px in range(0, len(rgba), 4):
        if len(canales) == 1:
            v = 255 if ((rgba[px + canales[0]] >> bit) & 1) else 0
            out[px] = v
            out[px + 1] = v
            out[px + 2] = v
            if v:
                unos += 1
        else:
            r = 255 if ((rgba[px] >> bit) & 1) else 0
            g = 255 if ((rgba[px + 1] >> bit) & 1) else 0
            b = 255 if ((rgba[px + 2] >> bit) & 1) else 0
            out[px], out[px + 1], out[px + 2] = r, g, b
            if r or g or b:
                unos += 1
        out[px + 3] = 255
    return {
        "rgba": list(out),
        "porcentaje_unos": round(unos * 100 / max(1, total), 1),
    }


def ocultar_lsb(rgba_datos, ancho, alto, mensaje, canal="RGB"):
    rgba = _a_bytes(rgba_datos)
    _validar_dims(rgba, ancho, alto)
    _validar_canal_bit(canal, 0)
    if not isinstance(mensaje, str):
        raise TypeError("El mensaje debe ser texto.")
    if not mensaje.strip():
        raise ValueError("Escribe un mensaje para esconder.")
    if len(mensaje) > MAX_MSG:
        raise ValueError(f"El mensaje es demasiado largo (máximo {MAX_MSG} caracteres).")

    original = bytearray(rgba)
    modificado = bytearray(rgba)
    bits_usados = _incrustar_texto(modificado, mensaje, canal=canal, bit=0)

    # Mapa de diferencias amplificado (blanco donde cambió algún bit, negro donde no)
    diff = bytearray(len(rgba))
    pixeles_tocados = 0
    primer_cambio = None
    for px in range(0, len(rgba), 4):
        c0 = original[px] != modificado[px]
        c1 = original[px + 1] != modificado[px + 1]
        c2 = original[px + 2] != modificado[px + 2]
        if c0 or c1 or c2:
            pixeles_tocados += 1
            diff[px], diff[px + 1], diff[px + 2] = 255, 176, 0
            if primer_cambio is None:
                ch = 0 if c0 else 1 if c1 else 2
                nombre_ch = ("Rojo (R)", "Verde (G)", "Azul (B)")[ch]
                a, b = original[px + ch], modificado[px + ch]
                primer_cambio = {
                    "pixel": px // 4,
                    "canal": nombre_ch,
                    "antes": a, "despues": b,
                    "bin_antes": format(a, "08b"),
                    "bin_despues": format(b, "08b"),
                }
        diff[px + 3] = 255

    png_b64 = base64.b64encode(_codificar_png(modificado, ancho, alto)).decode()
    capacidad_bytes = ((ancho * alto) * len(_CANALES[canal])) // 8 - 1
    return {
        "rgba": list(modificado),
        "diff": list(diff),
        "png": "data:image/png;base64," + png_b64,
        "bits_usados": bits_usados,
        "pixeles_tocados": pixeles_tocados,
        "capacidad_bytes": capacidad_bytes,
        "primer_cambio": primer_cambio,
    }
