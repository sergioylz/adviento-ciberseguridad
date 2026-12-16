"""Terminal Linux guiada: ocho misiones para repasar los comandos básicos, al estilo de OverTheWire pero muy sencillo.
Todo ocurre en un sistema de archivos ficticio en memoria: no se toca nada de tu equipo.
Las contraseñas no están escritas aquí: se derivan con SHA-256 y los archivos se construyen al empezar cada misión."""
import base64
import fnmatch
import hashlib
import json
import posixpath
import re
import shlex

HOME = "/home/usuario"
LARGO_LINEA = 300
SALIDA_MAX = 60000
ETAPAS_MAX = 6
PATRON_MAX = 60
CAMPOS_MAX = 1000
ARCHIVO_MAX = 50000
NODOS_MAX = 2000

_est = {"nivel": 0, "fs": {}, "cwd": HOME, "limpiar": False, "plantilla": ""}


def _clave(nivel):
    return hashlib.sha256(f"adv17:{nivel}".encode()).hexdigest()[:10]


def _dirs(fs, ruta):
    while ruta not in fs:
        fs[ruta] = {"t": "d", "d": "", "m": 0o755}
        ruta = posixpath.dirname(ruta)


def _arch(fs, ruta, texto, modo=0o644):
    _dirs(fs, posixpath.dirname(ruta))
    fs[ruta] = {"t": "f", "d": texto, "m": modo}


def _base():
    fs = {"/": {"t": "d", "d": "", "m": 0o755}}
    for d in (HOME, "/etc", "/var/log", "/tmp", "/usr/share"):
        _dirs(fs, d)
    _arch(fs, "/etc/hostname", "adviento\n")
    _arch(fs, HOME + "/documentos/agenda.txt", "Lunes: repasar Linux\nMartes: practicar grep\n")
    _arch(fs, HOME + "/descargas/foto.png", "(archivo binario)\n")
    return fs


def _m1(fs, pw):
    _arch(fs, HOME + "/nota.txt", f"Bienvenido a la terminal.\nLa contraseña de esta misión es: {pw}\n")


def _m2(fs, pw):
    _arch(fs, HOME + "/ver-esto.txt", "Aquí no hay nada interesante.\n")
    _arch(fs, HOME + "/.oculto", f"Los archivos que empiezan por punto no salen con ls a secas.\nContraseña: {pw}\n")


def _m3(fs, pw):
    for anio in ("2018", "2019", "2020"):
        for estacion in ("verano", "otono", "invierno"):
            _arch(fs, f"{HOME}/archivo/{anio}/{estacion}/notas.txt", f"Notas de {estacion} de {anio}.\n")
    _arch(fs, HOME + "/archivo/2019/otono/papeles/clave.txt", f"Encontraste el archivo.\nContraseña: {pw}\n")
    _arch(fs, HOME + "/archivo/2018/verano/clave.txt.bak", "Copia vieja: no sirve.\n")
    _arch(fs, HOME + "/archivo/2020/invierno/claves-viejas.txt", "Nada que ver aquí.\n")


def _m4(fs, pw):
    servicios, mensajes = ("sshd", "cron", "nginx", "systemd", "kernel"), (
        "sesión iniciada", "tarea completada", "conexión cerrada", "servicio activo", "comprobación correcta")
    lineas = [f"2026-12-01 {i // 60 % 24:02d}:{i % 60:02d}:{i * 7 % 60:02d} {servicios[i % 5]}[{1000 + i}]: {mensajes[i * 3 % 5]}"
              for i in range(400)]
    lineas[257] = f"2026-12-01 04:17:59 sistema[1999]: CLAVE={pw}"
    lineas[120] = "2026-12-01 02:00:00 sistema[1500]: aviso: la clave del servicio caduca pronto"
    _arch(fs, HOME + "/registro.log", "\n".join(lineas) + "\n")


def _m5(fs, pw):
    frutas = ["manzana", "pera", "uva", "kiwi", "melón", "sandía", "fresa", "cereza", "mango", "piña", "limón", "naranja",
              "plátano", "higo", "ciruela", "papaya", "lima", "coco", "granada", "mora", "melocotón", "albaricoque",
              "pomelo", "mandarina", "frambuesa", "arándano", "dátil", "guayaba", "níspero", "caqui"]
    lineas = [l for _, l in sorted((hashlib.sha256(f"m5{i}".encode()).hexdigest(), l)
                                   for i, l in enumerate(frutas * 2 + [pw]))]
    _arch(fs, HOME + "/lista.txt", "\n".join(lineas) + "\n")


def _m6(fs, pw):
    frases = ("el viento cruza el valle", "las luces se encienden", "un tren pasa a lo lejos", "la lluvia moja el tejado")
    lineas = [f"Línea {n}: {frases[n % 4]}" for n in range(1, 81)]
    lineas[41] = f"Línea 42: la contraseña es {pw}"
    _arch(fs, HOME + "/libro.txt", "\n".join(lineas) + "\n")


def _m7(fs, pw):
    _arch(fs, HOME + "/caja/leeme.txt", "El archivo secreto.txt no se puede leer. Mira sus permisos.\n")
    _arch(fs, HOME + "/caja/secreto.txt", f"Ahora sí puedes leerlo.\nContraseña: {pw}\n", 0o000)


def _m8(fs, pw):
    _est["plantilla"] = "Hola equipo\nBienvenidos al repaso de Linux\n"
    _arch(fs, HOME + "/plantilla.txt", _est["plantilla"])


_MISIONES = [
    {"id": 1, "titulo": "Misión 1 · Tu primer paso", "comandos": "pwd · ls · cat", "construir": _m1,
     "historia": "Acabas de abrir una terminal. Estás en tu carpeta personal y no sabes qué hay en ella.",
     "objetivo": "Mira qué archivos hay, lee la nota y escribe la contraseña que contiene.",
     "pistas": ["ls lista lo que hay en la carpeta actual. pwd te dice en qué carpeta estás.",
                "cat nombre-del-archivo muestra el contenido de un archivo de texto.",
                "Prueba: cat nota.txt"],
     "explicacion": "pwd (dónde estoy), ls (qué hay) y cat (muéstrame el contenido) son lo primero que se aprende. Con ellos ya puedes explorar cualquier sistema."},
    {"id": 2, "titulo": "Misión 2 · Lo que no se ve", "comandos": "ls -a · cat", "construir": _m2,
     "historia": "En Linux, los archivos cuyo nombre empieza por un punto están ocultos: ls no los enseña a menos que se lo pidas.",
     "objetivo": "Encuentra el archivo oculto de tu carpeta y lee su contraseña.",
     "pistas": ["ls a secas no lo enseña todo. Añádele una opción para ver los archivos ocultos.",
                "La opción es -a (de «all», todos): ls -a",
                "El archivo oculto se llama .oculto: cat .oculto"],
     "explicacion": "Los archivos de configuración suelen ser ocultos (.bashrc, .ssh...). Quien investiga un equipo siempre mira con ls -a."},
    {"id": 3, "titulo": "Misión 3 · Una aguja en un pajar", "comandos": "find · cd", "construir": _m3,
     "historia": "Hay un archivo llamado clave.txt escondido en algún lugar dentro de tu carpeta, entre muchas carpetas de años y estaciones.",
     "objetivo": "Localiza clave.txt (cuidado con los que se le parecen) y lee su contraseña.",
     "pistas": ["No hace falta abrir carpeta por carpeta: find busca archivos por nombre en todo un árbol.",
                "find . -name clave.txt busca desde la carpeta actual un archivo con exactamente ese nombre.",
                "find te dará la ruta. Luego: cat esa-ruta"],
     "explicacion": "find recorre carpetas por ti. Con -name filtras por nombre (admite comodines como *.txt) y con -type f o -type d por tipo."},
    {"id": 4, "titulo": "Misión 4 · Buscar en un registro", "comandos": "grep", "construir": _m4,
     "historia": "El archivo registro.log tiene cientos de líneas. En una de ellas, alguien escribió por error la contraseña, en una línea que contiene CLAVE=.",
     "objetivo": "Encuentra esa línea sin leer las 400 y escribe la contraseña.",
     "pistas": ["grep busca líneas que contengan un texto dentro de un archivo.",
                "La forma es: grep texto archivo. Cuidado con las mayúsculas, que importan.",
                "Prueba: grep CLAVE registro.log (la contraseña va después del =)"],
     "explicacion": "grep es la herramienta que más se usa para revisar registros. Con -i ignora mayúsculas, con -n enseña el número de línea y con -r busca dentro de carpetas."},
    {"id": 5, "titulo": "Misión 5 · Tuberías", "comandos": "sort · uniq · |", "construir": _m5,
     "historia": "lista.txt tiene muchas palabras repetidas dos veces. Solo una línea aparece una única vez: esa es la contraseña.",
     "objetivo": "Encuentra la única línea que no se repite.",
     "pistas": ["uniq trabaja con líneas repetidas, pero solo detecta las que están seguidas. Antes hay que ordenar.",
                "sort ordena las líneas, y uniq -u muestra solo las que aparecen una vez. Se unen con una tubería: |",
                "Prueba: sort lista.txt | uniq -u"],
     "explicacion": "La tubería (|) pasa la salida de un comando como entrada del siguiente. Encadenar comandos pequeños es la gran idea de la terminal."},
    {"id": 6, "titulo": "Misión 6 · La línea 42", "comandos": "head · tail · wc", "construir": _m6,
     "historia": "libro.txt tiene 80 líneas numeradas. La contraseña está en la línea número 42, y no quieres leerlas todas.",
     "objetivo": "Saca solo la línea 42 y escribe la contraseña.",
     "pistas": ["head -n 42 archivo muestra las primeras 42 líneas. tail -n 1 muestra la última línea de lo que reciba.",
                "Si juntas los dos con una tubería, de las primeras 42 te quedas con la última.",
                "Prueba: head -n 42 libro.txt | tail -n 1"],
     "explicacion": "head y tail cortan por el principio y por el final; wc -l cuenta líneas. Con tuberías se puede extraer cualquier trozo de un archivo grande."},
    {"id": 7, "titulo": "Misión 7 · Permiso denegado", "comandos": "ls -l · chmod", "construir": _m7,
     "historia": "Entras en la carpeta caja y descubres que secreto.txt no se puede leer: «Permiso denegado». Pero el archivo es tuyo.",
     "objetivo": "Dale permiso de lectura y lee la contraseña.",
     "pistas": ["ls -l enseña los permisos de cada archivo (rwx = leer, escribir, ejecutar). Mira los de secreto.txt.",
                "chmod cambia los permisos. chmod u+r añade lectura para el dueño (u = user).",
                "Prueba: chmod u+r caja/secreto.txt y luego cat caja/secreto.txt"],
     "explicacion": "Los permisos son una de las defensas básicas de Linux. chmod 600 deja un archivo legible solo para su dueño; chmod 777 (todos pueden todo) casi nunca es buena idea."},
    {"id": 8, "titulo": "Misión 8 · Poner orden", "comandos": "mkdir · cp · rm · revisar", "construir": _m8,
     "historia": "Te piden organizar un paquete: crear una carpeta, copiar dentro una plantilla con otro nombre y borrar el original. Un revisor automático te dará la contraseña si queda bien.",
     "objetivo": "Crea la carpeta paquete, copia plantilla.txt dentro con el nombre leeme.txt, borra plantilla.txt y ejecuta revisar.",
     "pistas": ["mkdir crea una carpeta. cp origen destino copia un archivo. rm borra un archivo.",
                "Puedes copiar y cambiar el nombre a la vez: cp plantilla.txt paquete/leeme.txt",
                "Los tres pasos: mkdir paquete, cp plantilla.txt paquete/leeme.txt, rm plantilla.txt. Después: revisar"],
     "explicacion": "mkdir, cp, mv y rm son el día a día. Ojo con rm: en Linux no hay papelera, lo borrado se pierde."},
]

_CHULETA = [
    ("pwd", "Muestra en qué carpeta estás", "pwd"),
    ("ls", "Lista archivos (-a ocultos, -l detalles)", "ls -la"),
    ("cd", "Cambia de carpeta (.. sube, ~ es tu carpeta)", "cd documentos"),
    ("cat", "Muestra el contenido de un archivo", "cat nota.txt"),
    ("head / tail", "Primeras / últimas líneas (-n cuántas)", "tail -n 5 registro.log"),
    ("wc", "Cuenta líneas (-l), palabras (-w) o bytes (-c)", "wc -l registro.log"),
    ("grep", "Busca líneas con un texto (-i, -n, -v, -c, -r)", "grep -i error registro.log"),
    ("find", "Busca archivos (-name, -type f|d)", "find . -name '*.txt'"),
    ("sort / uniq", "Ordena líneas / quita o cuenta repetidas (-u, -c)", "sort lista.txt | uniq -c"),
    ("cut", "Corta columnas de un texto (-d separador, -f campo)", "cut -d: -f1 usuarios.txt"),
    ("echo", "Escribe un texto (con > guarda en un archivo)", "echo hola > saludo.txt"),
    ("mkdir / touch", "Crea carpetas (-p con padres) / archivos vacíos", "mkdir -p a/b/c"),
    ("cp / mv", "Copia (-r carpetas) / mueve o renombra", "mv viejo.txt nuevo.txt"),
    ("rm", "Borra (-r carpetas). No hay papelera", "rm -r carpeta"),
    ("chmod", "Cambia permisos (u+r, 644, 755...)", "chmod 600 secreto.txt"),
    ("|  >  >>  &&", "Tubería, escribir, añadir y encadenar", "ls | wc -l"),
]


def _ruta(r):
    if r == "~" or r.startswith("~/"):
        r = HOME + r[1:]
    if not r.startswith("/"):
        r = posixpath.join(_est["cwd"], r)
    p = posixpath.normpath(r)
    return "/" + p.lstrip("/") if p.startswith("//") else p


def _nodo(r):
    return _est["fs"].get(_ruta(r))


def _hijos(d):
    return sorted(posixpath.basename(k) for k in _est["fs"] if k != "/" and posixpath.dirname(k) == d)


def _flags(args, validas, con_valor=()):
    flags, valores, resto, i = set(), {}, [], 0
    while i < len(args):
        a = args[i]
        if a == "--":
            resto += args[i + 1:]
            break
        if a.startswith("-") and len(a) > 1 and not a[1:].isdigit():
            letras = a[1:]
            for j, c in enumerate(letras):
                if c in con_valor:
                    if letras[j + 1:]:
                        valores[c] = letras[j + 1:]
                    elif i + 1 < len(args):
                        i += 1
                        valores[c] = args[i]
                    else:
                        raise ValueError(f"la opción -{c} necesita un argumento")
                    break
                if c not in validas:
                    raise ValueError(f"opción no válida -- '{c}'")
                flags.add(c)
        else:
            resto.append(a)
        i += 1
    return flags, valores, resto


def _texto(cmd, arg):
    n = _nodo(arg)
    if n is None:
        return None, f"{cmd}: {arg}: No existe el archivo o el directorio"
    if n["t"] == "d":
        return None, f"{cmd}: {arg}: es un directorio"
    if not n["m"] & 0o400:
        return None, f"{cmd}: {arg}: Permiso denegado"
    return n["d"], None


def _entradas(cmd, args, stdin):
    if not args:
        return [("-", stdin or "")], []
    ok, errs = [], []
    for a in args:
        t, e = _texto(cmd, a)
        if e:
            errs.append(e)
        else:
            ok.append((a, t))
    return ok, errs


def _lineas(lista):
    return "\n".join(lista) + "\n" if lista else ""


def _perm(modo, dir_):
    return ("d" if dir_ else "-") + "".join(c if modo & (1 << (8 - i)) else "-" for i, c in enumerate("rwxrwxrwx"))


def _ls(args, stdin):
    flags, _, rutas = _flags(args, set("al"))
    salida, errs = [], []
    rutas = rutas or ["."]

    def fila(nombre, n):
        if "l" not in flags:
            return nombre
        tam = 4096 if n["t"] == "d" else len(n["d"].encode())
        return f"{_perm(n['m'], n['t'] == 'd')} 1 usuario usuario {tam:>5} dic 14 10:02 {nombre}"

    for r in rutas:
        n = _nodo(r)
        if n is None:
            errs.append(f"ls: no se puede acceder a '{r}': No existe el archivo o el directorio")
        elif n["t"] == "f":
            salida.append(fila(r, n))
        else:
            if len(rutas) > 1:
                salida.append(f"{r}:")
            base = _ruta(r)
            nombres = [h for h in _hijos(base) if "a" in flags or not h.startswith(".")]
            if "a" in flags:
                nombres = [".", ".."] + nombres
            nombres.sort(key=lambda s: s.lower().lstrip("."))
            salida += [fila(h, _est["fs"].get(posixpath.join(base, h), n)) for h in nombres]
    return _lineas(salida), "\n".join(errs), 2 if errs else 0


def _cd(args, stdin):
    if len(args) > 1:
        raise ValueError("demasiados argumentos")
    nombre = args[0] if args else "~"
    destino = _ruta(nombre)
    n = _est["fs"].get(destino)
    if n is None:
        raise ValueError(f"{nombre}: No existe el archivo o el directorio")
    if n["t"] != "d":
        raise ValueError(f"{nombre}: No es un directorio")
    _est["cwd"] = destino
    return "", "", 0


def _pwd(args, stdin):
    return _est["cwd"] + "\n", "", 0


def _cat(args, stdin):
    entradas, errs = _entradas("cat", args, stdin)
    return "".join(t for _, t in entradas), "\n".join(errs), 1 if errs else 0


def _head_tail(cmd, args, stdin, inicio):
    _, val, resto = _flags(args, set(), ("n",))
    n = 10
    if "n" in val:
        if not val["n"].isdigit():
            raise ValueError(f"número de líneas no válido: '{val['n']}'")
        n = int(val["n"])
    for a in list(resto):
        if re.fullmatch(r"-\d+", a):
            n = int(a[1:])
            resto.remove(a)
    entradas, errs = _entradas(cmd, resto, stdin)
    salida = []
    for nombre, t in entradas:
        if len(entradas) > 1:
            salida.append(f"==> {nombre} <==")
        ls = t.splitlines()
        salida += ls[:n] if inicio else (ls[-n:] if n else [])
    return _lineas(salida), "\n".join(errs), 1 if errs else 0


def _head(args, stdin):
    return _head_tail("head", args, stdin, True)


def _tail(args, stdin):
    return _head_tail("tail", args, stdin, False)


def _wc(args, stdin):
    flags, _, resto = _flags(args, set("lwc"))
    entradas, errs = _entradas("wc", resto, stdin)
    elegidos = [f for f in "lwc" if f in flags] or list("lwc")
    salida, total = [], [0, 0, 0]
    for nombre, t in entradas:
        cifras = {"l": t.count("\n"), "w": len(t.split()), "c": len(t.encode())}
        total = [total[i] + cifras[k] for i, k in enumerate("lwc")]
        salida.append(" ".join(str(cifras[k]) for k in elegidos) + ("" if nombre == "-" else f" {nombre}"))
    if len(entradas) > 1:
        salida.append(" ".join(str(total["lwc".index(k)]) for k in elegidos) + " total")
    return _lineas(salida), "\n".join(errs), 1 if errs else 0


def _recorrer(arg):
    base = _ruta(arg)
    if base not in _est["fs"]:
        return None
    out = []
    for k in sorted(_est["fs"]):
        if k == base or k.startswith(base.rstrip("/") + "/"):
            out.append((arg.rstrip("/") + k[len(base.rstrip("/")):] if arg != "/" else k, k))
    return out


def _grep(args, stdin):
    flags, _, resto = _flags(args, set("inrvcE"))
    if not resto:
        raise ValueError("falta el patrón")
    if len(resto[0]) > PATRON_MAX or re.search(r"[)][*+{]", resto[0]):
        raise ValueError("patrón demasiado complejo (sin repetir grupos)")
    try:
        rx = re.compile(resto[0], re.I if "i" in flags else 0)
    except (re.error, OverflowError, RecursionError):
        raise ValueError("expresión regular no válida") from None
    entradas, errs = [], []
    if "r" in flags:
        for a in resto[1:] or ["."]:
            arbol = _recorrer(a)
            if arbol is None:
                errs.append(f"grep: {a}: No existe el archivo o el directorio")
                continue
            for mostrar, real in arbol:
                if _est["fs"][real]["t"] == "f":
                    sin = mostrar[2:] if not resto[1:] and mostrar.startswith("./") else mostrar
                    t, e = _texto("grep", real)
                    entradas.append((sin, t)) if t is not None else errs.append(e)
    else:
        entradas, errs = _entradas("grep", resto[1:], stdin)
    prefijo = len(entradas) > 1 or "r" in flags
    salida, hubo = [], False
    for nombre, t in entradas:
        sel = [(n, l) for n, l in enumerate(t.splitlines(), 1) if bool(rx.search(l)) != ("v" in flags)]
        hubo = hubo or bool(sel)
        if "c" in flags:
            salida.append((f"{nombre}:" if prefijo else "") + str(len(sel)))
            continue
        for n, l in sel:
            salida.append((f"{nombre}:" if prefijo else "") + (f"{n}:" if "n" in flags else "") + l)
    return _lineas(salida), "\n".join(errs), 0 if hubo or "c" in flags else 1


def _find(args, stdin):
    rutas, patron, tipo, i = [], None, None, 0
    while i < len(args):
        a = args[i]
        if a in ("-name", "-type"):
            if i + 1 >= len(args):
                raise ValueError(f"falta el argumento de '{a}'")
            if a == "-name":
                patron = args[i + 1]
            else:
                tipo = args[i + 1]
                if tipo not in ("f", "d"):
                    raise ValueError("-type solo admite f o d")
            i += 2
        elif a.startswith("-"):
            raise ValueError(f"predicado desconocido '{a}'")
        else:
            rutas.append(a)
            i += 1
    salida, errs = [], []
    for r in rutas or ["."]:
        arbol = _recorrer(r)
        if arbol is None:
            errs.append(f"find: '{r}': No existe el archivo o el directorio")
            continue
        for mostrar, real in arbol:
            nodo = _est["fs"][real]
            if patron and not fnmatch.fnmatchcase(posixpath.basename(real), patron):
                continue
            if tipo and (nodo["t"] == "d") != (tipo == "d"):
                continue
            salida.append(mostrar)
    return _lineas(salida), "\n".join(errs), 1 if errs else 0


def _sort(args, stdin):
    flags, _, resto = _flags(args, set("rnu"))
    entradas, errs = _entradas("sort", resto, stdin)
    ls = [l for _, t in entradas for l in t.splitlines()]

    def clave(s):
        m = re.match(r"\s*(-?\d+(?:\.\d+)?)", s)
        return float(m.group(1)) if m else 0.0

    ls.sort(key=clave if "n" in flags else None, reverse="r" in flags)
    if "u" in flags:
        ls = [l for i, l in enumerate(ls) if i == 0 or l != ls[i - 1]]
    return _lineas(ls), "\n".join(errs), 1 if errs else 0


def _uniq(args, stdin):
    flags, _, resto = _flags(args, set("cud"))
    entradas, errs = _entradas("uniq", resto[:1], stdin)
    grupos = []
    for l in entradas[0][1].splitlines() if entradas else []:
        if grupos and grupos[-1][0] == l:
            grupos[-1][1] += 1
        else:
            grupos.append([l, 1])
    if "u" in flags:
        grupos = [g for g in grupos if g[1] == 1]
    if "d" in flags:
        grupos = [g for g in grupos if g[1] > 1]
    return _lineas([f"{n:>7} {l}" if "c" in flags else l for l, n in grupos]), "\n".join(errs), 1 if errs else 0


def _cut(args, stdin):
    _, val, resto = _flags(args, set(), ("d", "f"))
    if "f" not in val:
        raise ValueError("indica los campos con -f")
    sep, campos = val.get("d", "\t"), []
    for parte in val["f"].split(","):
        m = re.fullmatch(r"(\d+)(?:-(\d+))?", parte)
        if not m or int(m.group(1)) < 1:
            raise ValueError("lista de campos no válida")
        if int(m.group(2) or m.group(1)) > CAMPOS_MAX:
            raise ValueError("número de campo demasiado grande")
        campos += range(int(m.group(1)), int(m.group(2) or m.group(1)) + 1)
    entradas, errs = _entradas("cut", resto, stdin)
    salida = []
    for _, t in entradas:
        for l in t.splitlines():
            partes = l.split(sep)
            salida.append(sep.join(partes[c - 1] for c in campos if c <= len(partes)) if len(partes) > 1 else l)
    return _lineas(salida), "\n".join(errs), 1 if errs else 0


def _echo(args, stdin):
    if args and args[0] == "-n":
        return " ".join(args[1:]), "", 0
    return " ".join(args) + "\n", "", 0


def _padre_ok(p):
    n = _est["fs"].get(posixpath.dirname(p))
    return n is not None and n["t"] == "d"


def _mkdir(args, stdin):
    flags, _, rutas = _flags(args, set("p"))
    if not rutas:
        raise ValueError("falta el nombre de la carpeta")
    errs = []
    for r in rutas:
        p = _ruta(r)
        if p in _est["fs"]:
            if "p" not in flags:
                errs.append(f"mkdir: no se puede crear el directorio '{r}': El archivo ya existe")
        elif "p" in flags or _padre_ok(p):
            _dirs(_est["fs"], p)
        else:
            errs.append(f"mkdir: no se puede crear el directorio '{r}': No existe el archivo o el directorio")
    return "", "\n".join(errs), 1 if errs else 0


def _touch(args, stdin):
    if not args:
        raise ValueError("falta el archivo")
    errs = []
    for r in args:
        p = _ruta(r)
        if p in _est["fs"]:
            continue
        if _padre_ok(p):
            _est["fs"][p] = {"t": "f", "d": "", "m": 0o644}
        else:
            errs.append(f"touch: no se puede hacer touch '{r}': No existe el archivo o el directorio")
    return "", "\n".join(errs), 1 if errs else 0


def _clonar(origen, destino):
    copia = [k for k in _est["fs"] if k == origen or k.startswith(origen.rstrip("/") + "/")]
    if len(_est["fs"]) + len(copia) > NODOS_MAX:
        raise ValueError("el sistema de archivos simulado está lleno")
    for k in copia:
        _est["fs"][destino + k[len(origen):]] = dict(_est["fs"][k])


def _borrar_arbol(p):
    for k in [k for k in _est["fs"] if k == p or k.startswith(p + "/")]:
        del _est["fs"][k]


def _copiar_mover(cmd, args, mover):
    flags, _, resto = _flags(args, set("r"))
    if len(resto) != 2:
        raise ValueError("uso: " + cmd + " origen destino")
    origen, destino = _ruta(resto[0]), _ruta(resto[1])
    if mover and origen in ("/", HOME):
        return "", f"mv: es peligroso mover '{resto[0]}'", 1
    n = _est["fs"].get(origen)
    if n is None:
        return "", f"{cmd}: no se puede hacer stat de '{resto[0]}': No existe el archivo o el directorio", 1
    if n["t"] == "d" and not mover and "r" not in flags:
        return "", f"{cmd}: -r no especificado; se omite el directorio '{resto[0]}'", 1
    if not mover and n["t"] == "f" and not n["m"] & 0o400:
        return "", f"{cmd}: no se puede abrir '{resto[0]}' para lectura: Permiso denegado", 1
    if _est["fs"].get(destino, {}).get("t") == "d":
        destino = posixpath.join(destino, posixpath.basename(origen))
    if destino == origen or destino.startswith(origen + "/"):
        return "", f"{cmd}: no se puede copiar o mover '{resto[0]}' dentro de sí mismo", 1
    if not _padre_ok(destino):
        return "", f"{cmd}: no se puede crear '{resto[1]}': No existe el archivo o el directorio", 1
    _borrar_arbol(destino)
    _clonar(origen, destino)
    if mover:
        _borrar_arbol(origen)
    return "", "", 0


def _cp(args, stdin):
    return _copiar_mover("cp", args, False)


def _mv(args, stdin):
    return _copiar_mover("mv", args, True)


def _rm(args, stdin):
    flags, _, rutas = _flags(args, set("rf"))
    if not rutas:
        raise ValueError("falta el archivo")
    errs = []
    for r in rutas:
        p = _ruta(r)
        n = _est["fs"].get(p)
        if p in ("/", HOME, posixpath.dirname(HOME)) or _est["cwd"].startswith(p.rstrip("/") + "/"):
            errs.append(f"rm: es peligroso borrar '{r}'")
        elif n is None:
            if "f" not in flags:
                errs.append(f"rm: no se puede borrar '{r}': No existe el archivo o el directorio")
        elif n["t"] == "d" and "r" not in flags:
            errs.append(f"rm: no se puede borrar '{r}': es un directorio")
        else:
            _borrar_arbol(p)
    return "", "\n".join(errs), 1 if errs else 0


def _modo(spec, actual):
    if re.fullmatch(r"[0-7]{3,4}", spec):
        return int(spec, 8) & 0o777
    m = actual
    for parte in spec.split(","):
        r = re.fullmatch(r"([ugoa]*)([+\-=])([rwx]*)", parte)
        if not r:
            raise ValueError(f"modo no válido: '{spec}'")
        quien, op, perms = r.groups()
        bits = (4 if "r" in perms else 0) | (2 if "w" in perms else 0) | (1 if "x" in perms else 0)
        for q in set("ugo" if not quien or "a" in quien else quien):
            sh = {"u": 6, "g": 3, "o": 0}[q]
            if op == "+":
                m |= bits << sh
            elif op == "-":
                m &= ~(bits << sh)
            else:
                m = (m & ~(7 << sh)) | (bits << sh)
    return m & 0o777


def _chmod(args, stdin):
    if len(args) < 2:
        raise ValueError("uso: chmod modo archivo")
    errs = []
    for r in args[1:]:
        n = _nodo(r)
        if n is None:
            errs.append(f"chmod: no se puede acceder a '{r}': No existe el archivo o el directorio")
        else:
            n["m"] = _modo(args[0], n["m"])
    return "", "\n".join(errs), 1 if errs else 0


def _whoami(args, stdin):
    return "usuario\n", "", 0


def _ayuda(args, stdin):
    return "Comandos: " + ", ".join(sorted(c for c in _CMDS if c != "revisar" or _est["nivel"] == 8)) + \
        "\nEscribe «man comando» para ver qué hace. Se pueden encadenar con | > >> &&\n", "", 0


def _man(args, stdin):
    if not args:
        raise ValueError("¿qué manual quieres? Por ejemplo: man grep")
    for cmd, para, ejemplo in _CHULETA:
        if args[0] in [c.strip() for c in cmd.split("/")]:
            return f"{args[0]}: {para}\nEjemplo: {ejemplo}\n", "", 0
    return "", f"man: no hay entrada de manual para {args[0]}", 1


def _revisar(args, stdin):
    fs, base = _est["fs"], HOME
    fallos = []
    if fs.get(base + "/paquete", {}).get("t") != "d":
        fallos.append("falta la carpeta paquete")
    elif fs.get(base + "/paquete/leeme.txt", {}).get("d") != _est["plantilla"]:
        fallos.append("paquete/leeme.txt no existe o no es copia de la plantilla")
    if base + "/plantilla.txt" in fs:
        fallos.append("plantilla.txt todavía existe")
    if fallos:
        return "", "revisar: " + "; ".join(fallos), 1
    return f"Todo en orden. La contraseña es: {_clave(8)}\n", "", 0


_CMDS = {"ls": _ls, "cd": _cd, "pwd": _pwd, "cat": _cat, "head": _head, "tail": _tail, "wc": _wc, "grep": _grep,
         "find": _find, "sort": _sort, "uniq": _uniq, "cut": _cut, "echo": _echo, "mkdir": _mkdir, "touch": _touch,
         "cp": _cp, "mv": _mv, "rm": _rm, "chmod": _chmod, "whoami": _whoami, "ayuda": _ayuda, "help": _ayuda,
         "man": _man, "revisar": _revisar}
_OPERADORES = ("|", ">", ">>", ";", "&&")


class _Lit(str):
    """Texto que venía entre comillas: nunca se interpreta como operador."""


def _op(t):
    return type(t) is str and t in _OPERADORES


def _tokenizar(linea):
    lex = shlex.shlex(linea, posix=False, punctuation_chars=True)
    lex.whitespace_split = True
    tokens = []
    for t in lex:
        if len(t) >= 2 and t[0] == t[-1] and t[0] in "'\"":
            tokens.append(_Lit(t[1:-1]))
        elif t not in _OPERADORES and all(c in "();<>|&" for c in t):
            raise ValueError(f"operador no soportado: {t}")
        else:
            tokens.append(t)
    return tokens


def _correr(argv, stdin):
    nombre, args = argv[0], argv[1:]
    if nombre == "clear":
        _est["limpiar"] = True
        return "", "", 0
    f = _CMDS.get(nombre)
    if f is None or (nombre == "revisar" and _est["nivel"] != 8):
        return "", f"{nombre}: orden no encontrada (escribe «ayuda»)", 127
    try:
        return f(args, stdin)
    except ValueError as e:
        return "", f"{nombre}: {e}", 2


def _escribir(destino, texto, anexar):
    p = _ruta(destino)
    n = _est["fs"].get(p)
    if n is not None and n["t"] == "d":
        return f"bash: {destino}: es un directorio"
    if n is not None and not n["m"] & 0o200:
        return f"bash: {destino}: Permiso denegado"
    if n is None and not _padre_ok(p):
        return f"bash: {destino}: No existe el archivo o el directorio"
    nuevo = (n["d"] if n and anexar else "") + texto
    if len(nuevo) > ARCHIVO_MAX or (n is None and len(_est["fs"]) >= NODOS_MAX):
        return "bash: el sistema de archivos simulado está lleno"
    _est["fs"][p] = {"t": "f", "d": nuevo, "m": n["m"] if n else 0o644}
    return None


def _pipeline(tokens, visible):
    etapas, actual = [], []
    for t in tokens:
        if _op(t) and t == "|":
            etapas.append(actual)
            actual = []
        else:
            actual.append(t)
    etapas.append(actual)
    if len(etapas) > ETAPAS_MAX:
        visible.append("bash: demasiadas tuberías")
        return 2
    stdin, code = None, 0
    for k, etapa in enumerate(etapas):
        redir = None
        for j, t in enumerate(etapa):
            if _op(t) and t in (">", ">>"):
                if j + 1 >= len(etapa):
                    visible.append("bash: error de sintaxis cerca de la redirección")
                    return 2
                redir, etapa = (t, etapa[j + 1]), etapa[:j] + etapa[j + 2:]
                break
        if not etapa or any(_op(t) for t in etapa):
            visible.append("bash: error de sintaxis")
            return 2
        out, err, code = _correr(etapa, stdin)
        if err:
            visible.append(err)
        if redir:
            fallo = _escribir(redir[1], out, redir[0] == ">>")
            if fallo:
                visible.append(fallo)
                code = 1
            out = ""
        stdin = out
    if stdin:
        visible.append(stdin[:-1] if stdin.endswith("\n") else stdin)
    return code


def _respuesta(visible):
    texto = "\n".join(visible)
    if len(texto) > SALIDA_MAX:
        texto = texto[:SALIDA_MAX] + "\n(salida recortada)"
    cwd = _est["cwd"]
    return {"salida": texto, "cwd": "~" + cwd[len(HOME):] if cwd == HOME or cwd.startswith(HOME + "/") else cwd,
            "limpiar": _est["limpiar"]}


def ejecutar(linea):
    """Ejecuta una línea en la terminal simulada de la misión en curso."""
    if not isinstance(linea, str):
        raise TypeError("La línea debe ser texto.")
    if _est["nivel"] == 0:
        raise ValueError("Elige una misión primero.")
    if len(linea) > LARGO_LINEA:
        raise ValueError(f"Máximo {LARGO_LINEA} caracteres por línea.")
    _est["limpiar"] = False
    visible = []
    try:
        tokens = _tokenizar(linea)
    except ValueError as e:
        return _respuesta([f"bash: {e}" if "operador" in str(e) else "bash: comillas sin cerrar"])
    bloques, actual, conector = [], [], ";"
    for t in tokens + [";"]:
        if _op(t) and t in (";", "&&"):
            if actual:
                bloques.append((conector, actual))
            actual, conector = [], t
        else:
            actual.append(t)
    estado = 0
    for con, toks in bloques:
        if con == "&&" and estado != 0:
            continue  # el estado sigue siendo de error: los && siguientes también se saltan, un ; no
        estado = _pipeline(toks, visible)
    return _respuesta(visible)


def iniciar(nivel):
    if type(nivel) is not int or not 1 <= nivel <= len(_MISIONES):
        raise ValueError("Misión desconocida.")
    fs = _base()
    _MISIONES[nivel - 1]["construir"](fs, _clave(nivel))
    _est.update(nivel=nivel, fs=fs, cwd=HOME, limpiar=False)
    return _respuesta([])


def misiones():
    return [{k: m[k] for k in ("id", "titulo", "comandos", "historia", "objetivo", "explicacion")} | {"n_pistas": len(m["pistas"])}
            for m in _MISIONES]


def pista(nivel, i):
    if type(nivel) is not int or not 1 <= nivel <= len(_MISIONES):
        raise ValueError("Misión desconocida.")
    pistas = _MISIONES[nivel - 1]["pistas"]
    if type(i) is not int or not 0 <= i < len(pistas):
        raise ValueError("Pista inexistente.")
    return pistas[i]


def comprobar(nivel, respuesta):
    if not isinstance(respuesta, str):
        raise TypeError("La respuesta debe ser texto.")
    if type(nivel) is not int or not 1 <= nivel <= len(_MISIONES):
        raise ValueError("Misión desconocida.")
    return {"correcto": respuesta.strip() == _clave(nivel)}


def chuleta():
    return [{"cmd": c, "para": p, "ejemplo": e} for c, p, e in _CHULETA]


def bandera(datos):
    d = json.loads(datos)
    if not isinstance(d, dict):
        raise ValueError("Formato no válido.")
    for n in range(1, len(_MISIONES) + 1):
        if not comprobar(n, str(d.get(str(n), "")))["correcto"]:
            raise ValueError(f"La misión {n} no está resuelta.")
    return {"bandera": base64.b64decode("QURWe2xhLXRlcm1pbmFsLWVzLXR1eWEtMTd9").decode()}
