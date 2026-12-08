"""Día 9 - Laboratorio de inyección SQL.
Una tienda ficticia con una base SQLite en memoria (datos inventados, nada toca red ni disco).
Nivel 1: la consulta se arma pegando el texto del usuario (vulnerable a propósito).
Nivel 2: un filtro de palabras prohibidas, que también falla a propósito.
Nivel 3: consultas parametrizadas, que es la defensa correcta."""
import hashlib
import re
import sqlite3

MAX_ENTRADA = 200
MAX_FILAS = 200      # tope de filas que se devuelven
MAX_PASOS = 2000     # cada paso son 1000 instrucciones de SQLite: corta consultas que no terminan
MAX_BYTES = 100_000  # tamaño máximo de un texto o blob dentro de la base
BANDERA = "ADV{inyeccion-sql-9}"
USUARIOS = [("admin", "Sup3rS3creta!", "admin"), ("ana", "ana2024", "user"),
            ("luis", "123456", "user"), ("marta", "qwerty", "user")]
PRODUCTOS = [("Cable USB-C", 9.9, "accesorios", 1), ("Cargador rápido", 19.5, "accesorios", 1),
             ("Auriculares", 29.0, "audio", 1), ("Teclado mecánico", 59.9, "perifericos", 1),
             ("Ratón inalámbrico", 24.5, "perifericos", 1), ("Cable HDMI", 7.5, "accesorios", 1),
             ("Prototipo sin lanzar", 199.0, "interno", 0), ("Lote de pruebas", 1.0, "interno", 0)]
PROHIBIDAS = ("--", ";", "OR", "UNION", "SELECT")  # lista negra: se evade, y por eso es un mal método

SQL_LOGIN = "SELECT id, usuario, rol FROM usuarios WHERE usuario = {u} AND clave_hash = {c}"
SQL_BUSCAR = "SELECT nombre, precio, categoria FROM productos WHERE publico = 1 AND nombre LIKE {t}"


def hash_clave(texto):
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def _base():
    db = sqlite3.connect(":memory:")
    db.executescript("""
        CREATE TABLE usuarios (id INTEGER PRIMARY KEY, usuario TEXT, clave_hash TEXT, rol TEXT);
        CREATE TABLE productos (id INTEGER PRIMARY KEY, nombre TEXT, precio REAL, categoria TEXT, publico INTEGER);
        CREATE TABLE secretos (id INTEGER PRIMARY KEY, nombre TEXT, valor TEXT);""")
    db.executemany("INSERT INTO usuarios (usuario, clave_hash, rol) VALUES (?, ?, ?)",
                   [(u, hash_clave(c), r) for u, c, r in USUARIOS])
    db.executemany("INSERT INTO productos (nombre, precio, categoria, publico) VALUES (?, ?, ?, ?)", PRODUCTOS)
    db.execute("INSERT INTO secretos (nombre, valor) VALUES (?, ?)", ("bandera", BANDERA))
    return db


def _limitar(db):
    """Un payload con una consulta recursiva o un blob enorme congelaría la pestaña: se corta antes."""
    pasos = [0]

    def tope():
        pasos[0] += 1
        return pasos[0] > MAX_PASOS  # distinto de 0 = abortar

    db.set_progress_handler(tope, 1000)
    db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_BYTES)


def _ejecutar(sql, params=()):
    """Devuelve (columnas, filas, error). sqlite3 rechaza varias sentencias a la vez, y eso se muestra tal cual."""
    db = _base()
    _limitar(db)
    try:
        cur = db.execute(sql, params)
        columnas = [c[0] for c in cur.description or []]
        return columnas, [list(f) for f in cur.fetchmany(MAX_FILAS)], None
    except (sqlite3.Error, sqlite3.Warning) as e:
        return [], [], str(e)
    finally:
        db.close()


def _validar(texto, nivel):
    if not isinstance(texto, str):
        raise TypeError("La entrada debe ser texto.")
    if len(texto) > MAX_ENTRADA:
        raise ValueError("La entrada es demasiado larga para esta demo.")
    try:
        texto.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("La entrada contiene caracteres que no se pueden representar.") from None
    if type(nivel) is not int or nivel not in (1, 2, 3):
        raise ValueError("El nivel debe ser 1, 2 o 3.")


def _filtrar(texto, nivel):
    if nivel != 2:
        return texto
    for palabra in PROHIBIDAS:  # una sola pasada, sensible a mayúsculas: UNUNIONION sobrevive
        texto = texto.replace(palabra, "")
    return texto


def alertas_ids(texto):
    """Patrones típicos de inyección en la entrada original, como los vería un sistema de detección."""
    reglas = [
        (r"'", "comilla simple", "Una comilla intenta cerrar el texto de la consulta."),
        (r"--|/\*", "comentario SQL", "Un comentario corta el resto de la consulta original."),
        (r"union\s+(all\s+)?select", "UNION SELECT", "Intenta añadir datos de otra tabla a la respuesta."),
        (r"\b(or|and)\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+", "condición siempre verdadera",
         "Algo como OR 1=1 hace que la condición se cumpla siempre."),
        (r";", "punto y coma", "Intenta encadenar otra sentencia."),
        (r"\b(drop|delete|insert|update|pragma|attach|sleep)\b", "sentencia peligrosa",
         "Palabra propia de un comando que modifica o inspecciona la base."),
    ]
    return [{"patron": p, "detalle": d} for rx, p, d in reglas if re.search(rx, texto, re.I)]


def esquema():
    db = _base()
    tablas = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")]
    out = {t: [c[1] for c in db.execute(f"PRAGMA table_info({t})")] for t in tablas}
    db.close()
    return out


def _literal(valor):
    return "'" + valor + "'"  # a propósito sin escapar: aquí está la vulnerabilidad


def login(usuario, clave, nivel):
    _validar(usuario, nivel)
    _validar(clave, nivel)
    h = hash_clave(clave)
    usada = _filtrar(usuario, nivel)
    plantilla = SQL_LOGIN.format(u="?", c="?")
    if nivel == 3:
        consulta, params = plantilla, [usuario, h]
    else:
        consulta, params = SQL_LOGIN.format(u=_literal(usada), c=_literal(h)), []
    _, filas, error = _ejecutar(consulta, params)
    _, esperadas, _ = _ejecutar(plantilla, [usada, h])
    return {"consulta": consulta, "parametros": params, "entrada_usada": usada, "ok": bool(filas),
            "usuario": filas[0][1] if filas else None, "rol": filas[0][2] if filas else None,
            "error": error, "inyeccion": nivel != 3 and filas != esperadas, "alertas": alertas_ids(usuario)}


def buscar(texto, nivel):
    _validar(texto, nivel)
    usada = _filtrar(texto, nivel)
    plantilla = SQL_BUSCAR.format(t="?")
    if nivel == 3:
        consulta, params = plantilla, [f"%{texto}%"]
    else:
        consulta, params = SQL_BUSCAR.format(t=_literal(f"%{usada}%")), []
    columnas, filas, error = _ejecutar(consulta, params)
    _, esperadas, _ = _ejecutar(plantilla, [f"%{usada}%"])
    return {"consulta": consulta, "parametros": params, "entrada_usada": usada, "columnas": columnas,
            "filas": filas, "error": error, "inyeccion": nivel != 3 and filas != esperadas,
            "alertas": alertas_ids(texto)}
