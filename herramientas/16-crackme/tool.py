"""Crackme: ingeniería inversa de juguete sobre una máquina virtual de 16 instrucciones.
Los cinco programas están ya ensamblados (solo bytes): para entenderlos hay que leerlos con el
desensamblador, seguirlos paso a paso, parchearlos o fabricar una clave. Ninguna clave está escrita
en claro: el acceso lo decide la propia ejecución. También incluye un ensamblador para el taller libre."""
import base64
import json
import re

PASOS_MAX = 2000
TRAZA_MAX = 400
LARGO_MAX = 24
INSTR_MAX = 64
PARCHES_MAX = 4
REGS = "ABC"

# código: (mnemónico, operandos)  r = registro, i = número 0-255, a = nº de instrucción destino
OPS = {
    0: ("NOP", ""), 1: ("MOV", "ri"), 2: ("MOV", "rr"), 3: ("LDB", "ri"), 4: ("LDR", "rr"),
    5: ("ADD", "ri"), 6: ("ADD", "rr"), 7: ("XOR", "ri"), 8: ("XOR", "rr"),
    9: ("CMP", "ri"), 10: ("CMP", "rr"), 11: ("JMP", "a"), 12: ("JE", "a"), 13: ("JNE", "a"),
    14: ("OK", ""), 15: ("NO", ""),
}
ASM = {clave: codigo for codigo, clave in OPS.items()}
_MNEMONICOS = {m for m, _ in ASM}
_SALTOS = ("JMP", "JE", "JNE")
_ETIQUETA = re.compile(r"^[A-Za-z_]\w*$")

# Programas ya ensamblados: tres bytes por instrucción (operación, operando 1, operando 2).
_PROGRAMAS = {
    1: bytes.fromhex("0300000900540d16000300010900520d16000300020900490d160003000309004e0d16000300040900450d160003000509004f0d16000300060900000d16000e00000f0000"),
    2: bytes.fromhex("03000005000709004c0d240003000105000709005a0d240003000205000709004a0d24000300030500070900480d24000300040500070900590d240003000505000709004a0d240003000605000709004f0d24000300070500070900480d24000300080900000d24000e00000f0000"),
    3: bytes.fromhex("0101170300000800010900500d280005010303000108000109005b0d28000501030300020800010900510d280005010303000308000109006c0d28000501030300040800010900660d28000501030300050800010900720d28000501030300060800010900680d28000501030300070900000d28000e00000f0000"),
    4: bytes.fromhex("01000c01010a0a00010d08000102000902010d08000e00000f0000"),
    5: bytes.fromhex("0102000101000400010900000c08000602000501010b02000901080d10000902ba0d10000300000900410d10000e00000f0000"),
}

_BANDERA = "QURWe2NyYWNrbWUtMTZ9"

_MENSAJES = {
    "ok": "ACCESO CONCEDIDO",
    "no": "ACCESO DENEGADO",
    "bucle": "El programa no termina nunca (bucle infinito).",
    "fin": "El programa se salió de su código sin decidir.",
}

_RETOS = [
    {
        "id": 1, "modo": "clave",
        "titulo": "Nivel 1 · La clave a la vista",
        "historia": "Un programa antiguo pide una clave de acceso. No tienes su código fuente, solo lo que ves en el desensamblador. Cada bloque LDB / CMP / JNE comprueba un carácter de la clave.",
        "pide": "Escribe la clave que concede ACCESO.",
        "pistas": [
            "LDB A, n carga el carácter nº n de la clave en el registro A. CMP lo compara con un número y JNE salta a NO si no coincide.",
            "Tras cada CMP, el comentario que empieza por ; te dice qué letra es ese número. Las letras se comprueban en el orden de las posiciones 0, 1, 2...",
            "Junta, en orden, las letras de todos los CMP. El último bloque (una posición contra 0) solo comprueba que la clave termina justo ahí.",
        ],
        "explicacion": "Lo que acabas de hacer es ingeniería inversa: entender un programa sin su código fuente. Guardar la clave como constantes dentro del programa no protege nada: cualquiera con un desensamblador la lee.",
    },
    {
        "id": 2, "modo": "clave",
        "titulo": "Nivel 2 · Letras con disfraz",
        "historia": "El programa ya no compara tu clave tal cual: primero le hace algo a cada carácter. El número que ves en el CMP no es la letra buena.",
        "pide": "Escribe la clave que concede ACCESO.",
        "pistas": [
            "ADD A, 7 suma 7 al carácter antes de compararlo. Para saber qué letra espera el programa, hay que deshacer esa suma.",
            "El comentario ; del CMP enseña la letra que sale tras sumar, no la que debes escribir. La letra buena es siete posiciones antes en el alfabeto.",
            "Resta 7 a cada número del CMP y conviértelo en letra (0x41 es A). Es un cifrado César con desplazamiento 7, igual que el del día 5.",
        ],
        "explicacion": "Ofuscar con una suma no cambia nada: una operación reversible se deshace. Los programas reales mezclan esto con tablas y bucles, pero el método es el mismo: entender la transformación y aplicarla al revés.",
    },
    {
        "id": 3, "modo": "clave",
        "titulo": "Nivel 3 · La clave que cambia",
        "historia": "Ahora el valor con el que se mezcla cada letra cambia en cada vuelta: el registro B es una especie de contador secreto. Leer el código no basta; conviene verlo funcionar.",
        "pide": "Escribe la clave que concede ACCESO.",
        "pistas": [
            "B empieza en un valor fijo y sube la misma cantidad en cada letra. Cada carácter se mezcla con B usando XOR antes del CMP.",
            "XOR se deshace con XOR: si la letra XOR B da el número del CMP, entonces la letra es ese número XOR B. Con «Paso a paso» ves cuánto vale B en cada letra.",
            "Anota los valores de B (sumando lo que sube cada vez) y calcula, para cada posición, el número del CMP XOR el B de esa posición.",
        ],
        "explicacion": "Esto es un cifrado de flujo de juguete: una secuencia de claves que cambia. Un depurador (el «Paso a paso») muestra los registros en cada instrucción, y por eso es la herramienta principal de quien analiza malware.",
    },
    {
        "id": 4, "modo": "parche",
        "titulo": "Nivel 4 · La licencia caducada",
        "historia": "Este programa no pide clave: comprueba una fecha y siempre responde que la licencia caducó. No hay nada que adivinar. Pero un programa es solo datos en tu máquina, y los datos se pueden cambiar.",
        "pide": "Parchea los saltos para que el programa conceda ACCESO.",
        "pistas": [
            "Las comprobaciones comparan dos valores que nunca son iguales. No hay entrada que lo arregle: hay que cambiar el programa.",
            "Busca los saltos JNE que mandan a NO. Pulsa «⚙» en la fila de un salto para cambiar su operación (por ejemplo a NOP, que no hace nada).",
            "Hay dos comprobaciones. Anula el salto de cada una (o cámbialas a JE) y ejecuta.",
        ],
        "explicacion": "Parchear es modificar el binario para saltarse una comprobación. Por eso los programas serios comprueban su propia integridad, firman su código y no confían en que el atacante respete sus reglas: quien controla la máquina controla el programa.",
    },
    {
        "id": 5, "modo": "keygen",
        "titulo": "Nivel 5 · El keygen",
        "historia": "Jefe final. Una licencia con una regla en vez de una clave concreta: hay muchas claves válidas. Quien entiende la regla puede fabricar las que quiera (un keygen).",
        "pide": "Fabrica una clave que concede ACCESO (vale cualquiera que cumpla la regla).",
        "pistas": [
            "Lee el bucle: B es el contador de posiciones, A el carácter actual y C acumula una suma. El bucle acaba cuando encuentra un carácter vacío (0).",
            "Para pasar, la clave debe tener 8 caracteres, el primero tiene un valor fijo, y la suma de todos los códigos (módulo 256) debe ser el número del CMP sobre C.",
            "Fija el primer carácter. Reparte lo que falta entre los otros 7, usando caracteres imprimibles (de 0x21 a 0x7E), hasta que tu suma, módulo 256, coincida. Si te pasas de 255, réstale 256.",
        ],
        "explicacion": "Un keygen no adivina: entiende la regla de validación y la satisface a propósito. Por eso una comprobación de licencia que se ejecuta en el equipo del usuario nunca es del todo segura.",
    },
]


def _meta(nivel):
    if type(nivel) is not int or not 1 <= nivel <= len(_RETOS):
        raise ValueError("Nivel desconocido.")
    return _RETOS[nivel - 1]


def _cargar(nivel):
    _meta(nivel)
    datos = _PROGRAMAS[nivel]
    return [tuple(datos[i:i + 3]) for i in range(0, len(datos), 3)]


def _texto(op, x, y):
    m, t = OPS[op]
    if t == "":
        return m
    if t == "a":
        return f"{m} {x:02d}"
    if t == "rr":
        return f"{m} {REGS[x]}, {REGS[y]}"
    if m == "LDB":
        return f"{m} {REGS[x]}, {y}"
    texto = f"{m} {REGS[x]}, 0x{y:02X}"
    if m in ("MOV", "CMP", "XOR") and 32 < y < 127:
        texto += f"   ; '{chr(y)}'"
    return texto


def _desensamblar(prog):
    return [{"i": i, "texto": _texto(*ins), "salto": OPS[ins[0]][0] in _SALTOS} for i, ins in enumerate(prog)]


def _numero(token):
    try:
        if len(token) == 3 and token[0] == token[2] == "'":
            valor = ord(token[1])
        else:
            valor = int(token, 0)
    except ValueError:
        raise ValueError(f"no entiendo «{token}».") from None
    if not 0 <= valor <= 255:
        raise ValueError(f"{token} no cabe en un byte (0 a 255).")
    return valor


def _codificar(m, args, etiquetas, total):
    if m not in _MNEMONICOS:
        raise ValueError(f"instrucción desconocida: {m}.")
    if m in _SALTOS:
        if len(args) != 1:
            raise ValueError(f"{m} necesita un destino.")
        d = args[0]
        if d in etiquetas:
            destino = etiquetas[d]
        elif _ETIQUETA.match(d):
            raise ValueError(f"la etiqueta «{d}» no existe.")
        else:
            destino = _numero(d)
        if not 0 <= destino < total:
            raise ValueError("el destino cae fuera del programa.")
        return (ASM[(m, "a")], destino, 0)
    if len(args) > 2:
        raise ValueError(f"{m} admite como mucho dos operandos.")
    tipos, valores = "", []
    for a in args:
        if a.upper() in tuple(REGS):
            tipos += "r"
            valores.append(REGS.index(a.upper()))
        else:
            tipos += "i"
            valores.append(_numero(a))
    if (m, tipos) not in ASM:
        raise ValueError(f"{m} no admite esos operandos.")
    return (ASM[(m, tipos)], *(valores + [0, 0])[:2])


def ensamblar(texto):
    """Convierte código ensamblador (con etiquetas y comentarios ;) en bytes de la máquina."""
    if not isinstance(texto, str):
        raise TypeError("El programa debe ser texto.")
    if len(texto) > 3000:
        raise ValueError("El programa es demasiado largo.")
    filas, etiquetas = [], {}
    for n, crudo in enumerate(texto.splitlines(), 1):
        linea = crudo.split(";")[0].strip()
        while ":" in linea:
            nombre, linea = (s.strip() for s in linea.split(":", 1))
            if not _ETIQUETA.match(nombre) or nombre.upper() in _MNEMONICOS:
                raise ValueError(f"Línea {n}: etiqueta no válida «{nombre}».")
            if nombre in etiquetas:
                raise ValueError(f"Línea {n}: la etiqueta «{nombre}» está repetida.")
            etiquetas[nombre] = len(filas)
        if linea:
            filas.append((n, linea))
    if not filas:
        raise ValueError("El programa está vacío.")
    if len(filas) > INSTR_MAX:
        raise ValueError(f"Demasiadas instrucciones (máximo {INSTR_MAX}).")
    salida = bytearray()
    for n, linea in filas:
        m, resto = (linea.split(None, 1) + [""])[:2]  # admite espacios y tabuladores
        args = [a.strip() for a in resto.split(",")] if resto.strip() else []
        try:
            salida.extend(_codificar(m.upper(), args, etiquetas, len(filas)))
        except ValueError as e:
            raise ValueError(f"Línea {n}: {e}") from None
    return bytes(salida)


def _entrada(texto):
    if not isinstance(texto, str):
        raise TypeError("La entrada debe ser texto.")
    if len(texto) > LARGO_MAX:
        raise ValueError(f"La entrada admite como máximo {LARGO_MAX} caracteres.")
    if not texto.isascii() or not texto.isprintable():
        raise ValueError("Usa solo caracteres ASCII imprimibles.")
    return texto.encode("ascii")


def _aplicar(nivel, parches):
    prog = _cargar(nivel)
    lista = json.loads(parches) if isinstance(parches, str) and parches.strip() else []
    if not lista:
        return prog
    if nivel != 4:
        raise ValueError("En este nivel no se puede parchear.")
    if not isinstance(lista, list) or len(lista) > PARCHES_MAX:
        raise ValueError("Parches no válidos.")
    vistos = set()
    for item in lista:
        if not isinstance(item, list) or len(item) != 2:
            raise ValueError("Parches no válidos.")
        i, nuevo = item
        if type(i) is not int or not 0 <= i < len(prog) or i in vistos:
            raise ValueError("Parche fuera del programa o repetido.")
        if nuevo not in ("NOP", "JMP", "JE", "JNE") or OPS[prog[i][0]][0] not in _SALTOS:
            raise ValueError("Solo se pueden cambiar saltos a NOP, JMP, JE o JNE.")
        vistos.add(i)
        prog[i] = (0, 0, 0) if nuevo == "NOP" else (ASM[(nuevo, "a")], prog[i][1], 0)
    return prog


def _correr(prog, datos):
    r, z, pc, pasos, estado = [0, 0, 0], False, 0, 0, "bucle"
    traza = [{"pc": 0, "a": 0, "b": 0, "c": 0, "z": False}]
    leer = lambda i: datos[i] if 0 <= i < len(datos) else 0
    while pasos < PASOS_MAX:
        if not 0 <= pc < len(prog):
            estado = "fin"
            break
        op, x, y = prog[pc]
        m, t = OPS[op]
        pasos += 1
        sig = pc + 1
        if m in ("OK", "NO"):
            traza.append({"pc": pc, "a": r[0], "b": r[1], "c": r[2], "z": z})
            estado = m.lower()
            break
        v = y if t == "ri" else r[y] if t == "rr" else 0
        if m == "MOV":
            r[x] = v
        elif m == "LDB":
            r[x] = leer(y)
        elif m == "LDR":
            r[x] = leer(r[y])
        elif m == "ADD":
            r[x] = (r[x] + v) & 255
        elif m == "XOR":
            r[x] ^= v
        elif m == "CMP":
            z = r[x] == v
        elif m == "JMP" or (m == "JE" and z) or (m == "JNE" and not z):
            sig = x
        pc = sig
        traza.append({"pc": pc, "a": r[0], "b": r[1], "c": r[2], "z": z})
    return estado, pasos, traza


def _resultado(prog, datos):
    estado, pasos, traza = _correr(prog, datos)
    return {
        "correcto": estado == "ok", "estado": estado, "mensaje": _MENSAJES[estado], "pasos": pasos,
        "traza": traza[:TRAZA_MAX], "truncada": len(traza) > TRAZA_MAX,
    }


def retos():
    return [{k: r[k] for k in ("id", "modo", "titulo", "historia", "pide", "explicacion")} | {"n_pistas": len(r["pistas"])}
            for r in _RETOS]


def programa(nivel, parches="[]"):
    return {"instrucciones": _desensamblar(_aplicar(nivel, parches)), "largo_max": LARGO_MAX}


def ejecutar(nivel, entrada, parches="[]"):
    return _resultado(_aplicar(nivel, parches), _entrada(entrada))


def pista(nivel, i):
    pistas = _meta(nivel)["pistas"]
    if type(i) is not int or not 0 <= i < len(pistas):
        raise ValueError("Pista inexistente.")
    return pistas[i]


def taller(texto, entrada=""):
    codigo = ensamblar(texto)
    prog = [tuple(codigo[i:i + 3]) for i in range(0, len(codigo), 3)]
    return _resultado(prog, _entrada(entrada)) | {"instrucciones": _desensamblar(prog)}


def bandera(datos):
    """Comprueba los cinco niveles (claves y parches guardados por la página) y entrega la bandera."""
    d = json.loads(datos)
    if not isinstance(d, dict):
        raise ValueError("Formato no válido.")
    for n in (1, 2, 3, 5):
        if not ejecutar(n, d.get(str(n), ""))["correcto"]:
            raise ValueError(f"El nivel {n} no está resuelto.")
    if not ejecutar(4, "", json.dumps(d.get("4", [])))["correcto"]:
        raise ValueError("El nivel 4 no está resuelto.")
    return {"bandera": base64.b64decode(_BANDERA).decode()}
