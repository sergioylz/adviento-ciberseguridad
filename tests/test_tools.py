"""Comprobaciones de la lógica Python de las herramientas. Ejecuta:  python tests/test_tools.py"""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent / "herramientas"


def cargar(carpeta):
    spec = importlib.util.spec_from_file_location(carpeta, RAIZ / carpeta / "tool.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_dia1_contrasenas():
    t = cargar("01-generador-contrasenas")
    g = t.generar(16, True, True)
    assert len(g["texto"]) == 16 and g["bits"] > 90
    assert t.frase(5, "-", True, True)["texto"].count("-") == 5
    assert t.analizar("qwerty")["reales"] < 20          # secuencia: muy predecible
    assert t.analizar("P4ssw0rd")["reales"] < 15        # l33t sobre una contraseña típica
    assert t.analizar("Kx9#mQ2$vL7!zR4p")["nivel"] == 3
    assert t.analizar("")["vacio"]
    lista = Path(RAIZ / "01-generador-contrasenas" / "comunes.txt").read_text(encoding="utf-8")
    t.cargar_comunes(lista)
    assert len(t.pin(6)["texto"]) == 6 and t.pin(6)["texto"].isdigit()
    assert t.pronunciable(4)["texto"]
    assert str(t.analizar("password")["comunes"]["exacta"]["puesto"]) == "1"
    assert t.analizar("Kx9#mQ2$vL7!zR4p")["comunes"]["exacta"] is None
    assert t.analizar("Summer2024!")["comunes"]["variante"] or t.analizar("Summer2024!")["comunes"]["normalizada"]
    # el desglose marca también la palabra filtrada, no solo el año
    assert {"texto": "Summer", "tipo": "contraseña filtrada"}.items() <= t.analizar("Summer2024!")["piezas"][0].items()
    assert "mil millones de años" in t.humano(1e40)


def test_dia2_puertos():
    t = cargar("02-explicador-puertos")
    assert t.parsear_puertos("22,80,8000-8002") == ([22, 80, 8000, 8001, 8002], None)
    for malo in ["abc", "0", "70000", "5-", "²", "1-2000", "", "10-5"]:
        assert t.parsear_puertos(malo)[0] is None, malo
    r = t.escanear("pc", "135,445,3389,22", "syn", "rapido")
    assert r["cuenta"]["open"] == 3 and r["ids"]["alerta"] is False  # 4 puertos: bajo el umbral
    assert t.escanear("db", "1-1024", "syn", "rapido")["ids"]["alerta"]
    assert t.escanear("db", "5432", "syn", "lento")["filas"][0]["estado"] == "open"
    assert "error" in t.escanear("nope", "80", "syn", "lento")


def test_dia3_hashes():
    t = cargar("03-hash-sha256")

    class JsBytes:  # imita un Uint8Array de JavaScript
        def to_py(self):
            return memoryview(b"hola")

    sha = hashlib.sha256(b"hola").hexdigest()
    assert t.hashes("hola")["filas"][2]["hex"] == sha == t.hashes(JsBytes())["filas"][2]["hex"]
    assert t.verificar(sha.upper() + " ", "hola")["coincide"] and not t.verificar(sha, "hola!")["coincide"]
    assert "error" in t.verificar("abc", "x")
    assert 90 < t.avalancha("hola", 0, "sha256")["n_dif"] < 166   # ~50 % de 256 bits
    for it in (1, 2, 2000):
        assert t.pbkdf2(b"clave", b"sal", it) == hashlib.pbkdf2_hmac("sha256", b"clave", b"sal", it, 32)
    f = t.base_datos("plano")["filas"]
    assert f[0]["grupo"] == f[3]["grupo"] is not None              # ana y pablo repiten contraseña
    assert t.crackear()["encontradas"] == 5
    assert all(x["grupo"] is None for x in t.base_datos("sal")["filas"])


def test_dia4_jwt():
    t = cargar("04-base64-vs-cifrado")
    jwt_io = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
              "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")  # vector público de referencia
    assert t.verificar(jwt_io, "your-256-bit-secret")["acepta"] and not t.verificar(jwt_io, "otra")["acepta"]
    for txt in ["", "M", "Ma", "Man", "Hola, ñandú"]:
        assert t.pasos(txt)["base64"] == base64.b64encode(txt.encode()).decode()
    assert t.decodificar("SG9sYQ")["texto"] == "Hola" and "error" in t.decodificar("¡no!")
    assert "error" in t.analizar("a.b")
    for _ in range(5):  # el secreto del servidor es aleatorio: probamos varios escenarios
        tk = t.escenario()["token"]
        assert t.servidor(tk, False)["acepta"]
        mod = t.ataque_modificar(tk, "admin")["token"]
        assert not t.servidor(mod, False)["acepta"] and not t.servidor(mod, True)["acepta"]
        none = t.ataque_none(tk, "admin")["token"]
        assert not t.servidor(none, False)["acepta"] and "admin" in t.servidor(none, True)["identidad"]
        secreto = t.ataque_secreto(tk)["secreto"]
        assert secreto == t._srv["secreto"]
        assert "admin" in t.servidor(t.ataque_firmar(tk, "admin", secreto)["token"], False)["identidad"]


def test_dia5_cesar():
    t = cargar("05-cifrado-cesar")
    assert len(t.alfabeto()) == 27
    assert t.cifrar("HOLA", 3) == "KRÑD"                  # con 27 letras, L+3 = Ñ (en el latino sería KROD)
    assert t.cifrar("XYZ", 3) == "ABC" and t.cifrar("N", 1) == "Ñ" and t.cifrar("Ñ", 1) == "O"
    assert t.cifrar("¡Hola, Ágata 2024!", 5) == "¡MTPF, FLFYF 2024!"   # tildes fuera; signos y dígitos igual
    assert t.descifrar(t.cifrar("Año de César", 11), 11) == "AÑO DE CESAR"
    assert [p["sale"] for p in t.pasos("Ho la", 3)] == list("KRÑD")
    assert len(t.todas_las_claves("abc")) == 27 and t.todas_las_claves("DEF")[3]["texto"] == "ABC"
    largo = ("En un lugar de la Mancha, de cuyo nombre no quiero acordarme, no ha mucho tiempo que vivía un hidalgo "
             "de los de lanza en astillero, adarga antigua, rocín flaco y galgo corredor.")
    assert t.candidatos(t.cifrar(largo, 7))["clave"] == 7
    assert t.candidatos("123 !?") == {"clave": 0, "texto": ""}
    assert 99 < sum(t.frecuencias_es().values()) < 101 and set(t.frecuencias("")) == set(t.alfabeto())
    assert t.frecuencias("aab")["A"] == 66.7
    for mala in (-1, 27):
        try:
            t.cifrar("HOLA", mala)
            assert False, mala
        except ValueError as e:
            assert str(e) == "La clave debe estar entre 0 y 26."
    try:
        t.cifrar(None, 3)
        assert False
    except TypeError:
        pass


def test_dia6_vigenere():
    t = cargar("06-vigenere")
    assert t.alfabeto() == "ABCDEFGHIJKLMNÑOPQRSTUVWXYZ"
    c = t.cifrar("ATACAR AL AMANECER", "LIMON")
    assert c == "LBMQNC IW OYLUPQQC"                       # el espacio no gasta letra de clave
    assert t.descifrar(c, "limón") == "ATACAR AL AMANECER"
    assert t.cifrar("¡A, b 1!", "B") == "¡B, C 1!"
    p = t.pasos("Ata car", "LIMON")
    assert [x["clave"] for x in p] == list("LIMONL") and "".join(x["sale"] for x in p) == "LBMQNC"
    tb = t.tabla()
    assert len(tb) == 27 and tb[0] == t.alfabeto() and tb[1].startswith("BC") and tb[26].startswith("ZA")
    for mala in ("", " 12 !"):
        try:
            t.cifrar("HOLA", mala)
            assert False, mala
        except ValueError as e:
            assert str(e) == "La clave necesita al menos una letra."
    largo = ("Cada mañana el panadero del barrio abre la persiana antes de que salga el sol y enciende el horno de "
             "leña que heredó de su abuela. Mientras la masa reposa en grandes cuencos de barro, barre la acera, "
             "saluda a los vecinos que van al trabajo y apunta en una libreta los encargos del día. A media mañana "
             "llegan los niños del colegio con monedas en la mano y preguntan siempre por las rosquillas de anís, "
             "que se acaban antes que ninguna otra cosa. Por la tarde el obrador se queda en silencio, el horno se "
             "enfría poco a poco y el panadero lee el periódico sentado en un taburete junto a la puerta, mirando "
             "pasar a la gente mientras piensa en la receta que probará al día siguiente.")
    cifrado = t.cifrar(largo, "CLAVE")
    assert sum(ch in t.alfabeto() for ch in cifrado) > 400
    assert t.indice_coincidencia(largo) > 0.06 > t.indice_coincidencia(cifrado)
    assert 5 in [r["longitud"] for r in t.longitud_clave_probable(cifrado)[:2]]
    roto = t.romper_por_bloques(cifrado, 5)
    assert roto["clave"] == "CLAVE" and roto["texto"] == t.descifrar(cifrado, "CLAVE")
    assert t.romper_por_bloques("123 !?", 3) == {"clave": "", "texto": "123 !?"}
    assert t.indice_coincidencia("a") == 0.0


def test_dia7_phishing():
    t = cargar("07-phishing")
    malo = """From: Banco Ejemplo <aviso@banco-ejemplo-seguridad.xyz>
Reply-To: soporte@otro-dominio.net
Subject: URGENTE: cuenta bloqueada

Estimado cliente, su cuenta será suspendida en 24 horas.
Confirme su contraseña y número de tarjeta aquí:
<a href="http://192.168.10.5/login">https://www.banco-ejemplo.es/acceso</a>
Adjunto: factura.exe"""
    r = t.analizar(malo)
    assert r["nivel"] == "alto"
    titulos = {s["titulo"] for s in r["senales"]}
    assert {"La respuesta va a otra dirección", "El texto del enlace miente", "Enlace a una dirección IP",
            "Enlace sin HTTPS", "Menciona un archivo peligroso", "Menciona datos sensibles", "Saludo genérico"} <= titulos
    normal = "From: Ana <ana@ejemplo.com>\nHola, ¿quedamos mañana? Te paso el enlace https://ejemplo.com/doc"
    assert t.analizar(normal)["nivel"] == "bajo"
    imita = "From: Soporte <soporte@amazon-envios.xyz>\n\nRevise su pedido en https://www.amazon.es/pedido"
    assert any(s["titulo"] == "El remitente imita a una marca" for s in t.analizar(imita)["senales"])
    assert t.analizar('<a href = "https://www.amazon.es/x">amazon.es</a> informe.js.pdf')["nivel"] == "bajo"
    assert any(x["titulo"] == "El texto del enlace miente" for x in t.analizar('<a href="https://evil.com">https://www.banco.es/x</a>')["senales"])
    assert t.analizar("<a " * 30000)["enlaces"] == 0
    try:
        t.analizar("x" * 100_001)
        assert False, "demasiado largo"
    except ValueError:
        pass
    try:
        t.analizar("  ")
        assert False, "texto vacío"
    except ValueError:
        pass


def test_dia8_rsa():
    t = cargar("08-rsa-juguete")
    k = t.claves(61, 53, 17)
    assert k["n"] == 3233 and k["d"] == 2753
    c = t.cifrar("Hola, ñandú", k["n"], k["e"])
    assert t.descifrar(c, k["n"], k["d"]) == "HOLAÑANDU"
    assert [f["cifra"] for f in t.pasos("Hola", 3233, 17)] == [2041, 134, 1730, 1]
    assert t.descifrar_sin_privada(c, k["n"], k["e"]) != "HOLAÑANDU" and "?" in t.descifrar_sin_privada(c, k["n"], k["e"])
    r = t.romper(c, k["n"], k["e"])
    assert r["p"] * r["q"] == 3233 and r["d"] == 2753 and r["texto"] == "HOLAÑANDU"
    for args in [(4, 53, 17), (61, 61, 17), (61, 53, 2), (float("nan"), 53, 17), (61.5, 53, 17), (10**13 + 37, 53, 17)]:
        try:
            t.claves(*args)
            assert False, args
        except ValueError:
            pass
    assert t.claves("61", " 53 ", "17")["n"] == 3233 and t._letras("ñÁ") == ["Ñ", "A"]
    try:
        t.factorizar(7)
        assert False, "primo"
    except ValueError:
        pass


def test_dia9_sql():
    t = cargar("09-sql-injection")
    assert t.login("ana", "ana2024", 1)["rol"] == "user" and not t.login("ana", "mala", 1)["ok"]
    r = t.login("' OR 1=1 --", "x", 1)
    assert r["ok"] and r["inyeccion"] and r["rol"] == "admin" and t.login("admin' --", "x", 1)["rol"] == "admin"
    filtrado = t.login("' OR 1=1 --", "x", 2)
    assert not filtrado["ok"] and filtrado["error"] and not filtrado["inyeccion"]   # el filtro quita OR y -- y deja la consulta rota
    assert t.login("admin' or '1'='1", "x", 2)["inyeccion"]              # pero se evade con minúsculas
    for u in ("' OR 1=1 --", "admin' --", "admin' or '1'='1"):      # nivel 3: no entra ni da error
        seguro = t.login(u, "x", 3)
        assert not seguro["ok"] and seguro["error"] is None
    union = "zzz' UNION SELECT usuario, clave_hash, rol FROM usuarios --"
    filas = t.buscar(union, 1)["filas"]
    assert ["admin", t.hash_clave("Sup3rS3creta!"), "admin"] in filas
    assert t.buscar(union, 2)["error"] and t.buscar(union, 3)["filas"] == []
    evasion = "zzz' UNUNIONION SELSELECTECT nombre, valor, id FROM secretos WHERE nombre LIKE '"
    assert t.buscar(evasion, 2)["filas"][0][1] == t.BANDERA and t.buscar(evasion, 3)["filas"] == []
    assert not t.buscar("SELECT", 2)["inyeccion"]                        # el filtro por sí solo no cuenta como inyección
    apilada = t.buscar("x'; DR" + "OP TABLE usuarios --", 1)               # sqlite no ejecuta varias sentencias
    assert "one statement" in apilada["error"]
    assert t.alertas_ids("cable") == [] and {a["patron"] for a in t.alertas_ids(union)} >= {"comilla simple", "UNION SELECT"}
    assert set(t.esquema()) == {"usuarios", "productos", "secretos"}
    bomba = "x' UNION SELECT 1, 2, 3 FROM (WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c) SELECT n FROM c) --"
    assert t.buscar(bomba, 1)["error"]                                    # una consulta que no termina se corta
    assert {a["patron"] for a in t.alertas_ids("x' UNION ALL SELECT 1")} >= {"UNION SELECT"}
    for malo in (("a", "b", 4), ("a", "b", True), ("a", "b", 1.0), ("a\ud800", "b", 1)):
        try:
            t.login(*malo)
            assert False, malo
        except ValueError:
            pass
    try:
        t.buscar("x" * 201, 1)
        assert False, "demasiado larga"
    except ValueError:
        pass
    for nulo in (lambda: t.buscar(None, 1), lambda: t.login(None, "x", 1)):
        try:
            nulo()
            assert False, "no es texto"
        except TypeError:
            pass
    try:
        t.buscar(None, 1)
        assert False, "no es texto"
    except TypeError:
        pass


def test_dia10_xss():
    t = cargar("10-xss")
    payload = "<img src=x onerror=alert(1)>"
    assert t.fragmento(payload, 1) == payload                      # nivel 1: sin defensa
    assert "<script>" not in t.fragmento("<script>x</script>", 2)
    assert "<script>" in t.fragmento("<scr<script>ipt>x", 2)        # la lista negra se evade
    assert "<" not in t.fragmento(payload, 3)                       # nivel 3: escapado
    c = t.comparar(payload)
    assert c["escapado"] != c["crudo"] and c["alertas"]
    assert "Content-Security-Policy" in t.pagina([], "hola", 3, True)
    assert "Content-Security-Policy" not in t.pagina([], "hola", 3, False)
    for malo in (lambda: t.fragmento("x" * 201, 1), lambda: t.fragmento("x", 4)):
        try:
            malo()
            assert False
        except ValueError:
            pass
    try:
        t.fragmento(None, 1)
        assert False
    except TypeError:
        pass


def test_dia11_siem():
    t = cargar("11-mini-siem")
    assert t.generar_logs(1) == t.generar_logs(1)                   # determinista
    ejemplo = t.puntuar(t.reglas_ejemplo(), 1)
    assert len(ejemplo["detectados"]) == 4 and ejemplo["falsos_positivos"]
    assert t.puntuar([], 1)["puntos"] == 0
    afinadas = [dict(r, excluir_ips=["10.0.0.20", "10.0.0.30"]) for r in t.reglas_ejemplo()]
    assert t.puntuar(afinadas, 1)["puntos"] > ejemplo["puntos"]
    try:
        t.puntuar([{"nombre": "x", "tipo": "nada"}], 1)
        assert False
    except (ValueError, TypeError):
        pass


def _falla(fn, *errores):
    try:
        fn()
    except errores:
        return
    assert False, "debía fallar"


def test_dia12_red():
    t = cargar("12-detective-red")
    todo = t.filtrar("")
    assert len(todo) > 500 and t.filtrar("") == t.filtrar("")        # determinista
    assert all(p["proto"] == "ARP" for p in t.filtrar("proto == arp"))
    assert t.estadisticas("dst", "proto == tls")[0]["valor"] == "203.0.113.77"   # la baliza
    assert len(t.filtrar("src == 192.168.1.50 and dport == 443")) == 60
    assert t.filtrar("info contains POST and info contains clave")[0]["src"] == "192.168.1.11"
    assert t.comprobar("arp", "192.168.1.66")["correcto"]
    assert not t.comprobar("arp", "192.168.1.30")["correcto"]        # la impresora es un señuelo
    assert not t.comprobar("arp", "192.168.1.12")["correcto"]        # y no se confunde con el router
    assert t.comprobar("dns", "192.168.1.12")["correcto"]
    assert t.comprobar("creds", "verano2024!")["correcto"]
    assert t.comprobar("beacon", "203.0.113.77")["correcto"]
    for malo in ("proto >> x", "foo == 1", "len contains 5", "dport == a", "x" * 300):
        _falla(lambda: t.filtrar(malo), ValueError)
    _falla(lambda: t.filtrar(None), TypeError)
    _falla(lambda: t.filtrar("", 0), ValueError)
    _falla(lambda: t.comprobar("nada", "x"), ValueError)
    fuente = (RAIZ / "12-detective-red" / "tool.py").read_text(encoding="utf-8")
    assert "Verano2024!" not in fuente.replace("clave=Verano2024!", "")   # la respuesta solo como huella


def test_dia13_ctf():
    t = cargar("13-ctf-cifrados")
    n = t.niveles()
    assert len(n) == 6
    assert "FAROLILLO" in t.base64_decodificar(n[0]["material"])
    assert "ALMENDRA" in next(x["texto"] for x in t.fuerza_cesar(n[1]["material"]) if x["clave"] == 11)
    material = n[2]["material"]
    mejor = max(t.longitudes(material), key=lambda x: x["ic"])
    assert mejor["longitud"] in (5, 10) and "ARRECIFE" in t.vigenere(material, "NIEVE")
    assert t.factorizar("100160063") == ["10007", "10009"] and t.rsa_privada(10007, 10009, 65537) == "35910881"
    assert t.rsa_descifrar("58521653 24561622 44485079 2169503 1727207 2169503 1 63184249 59844811",
                           "100160063", "35910881") == "MERIDIANO"
    token = n[4]["material"]
    assert t.jwt_verificar(token, "mandarina") and not t.jwt_verificar(token, "invierno")
    assert any(x["texto"] == "ADV{cifrados-rotos-13}" for x in t.xor_candidatos(n[5]["material"]))
    respuestas = {1: "farolillo", 2: "almendra", 3: "arrecife", 4: "meridiano", 6: "ADV{cifrados-rotos-13}"}
    for nivel, r in respuestas.items():
        assert t.comprobar(nivel, r)["correcto"] and not t.comprobar(nivel, "otra")["correcto"]
    admin = t.jwt_firmar('{"usuario":"invitado","rol":"admin"}', "mandarina")
    assert t.comprobar(5, admin)["correcto"]
    assert not t.comprobar(5, token)["correcto"]                                         # rol lector
    assert not t.comprobar(5, t.jwt_firmar('{"rol":"admin"}', "turron"))["correcto"]     # secreto equivocado
    assert t.comprobar(5, "no es un token")["correcto"] is False
    for malo in (lambda: t.factorizar("abc"), lambda: t.factorizar("97"), lambda: t.xor_hex("zz", 1),
                 lambda: t.xor_hex("00", 300), lambda: t.base64_decodificar("@@"), lambda: t.comprobar(9, "x"),
                 lambda: t.pista(1, 5), lambda: t.longitudes("abc", 99)):
        _falla(malo, ValueError)
    _falla(lambda: t.cesar(None, 1), TypeError)
    fuente = (RAIZ / "13-ctf-cifrados" / "tool.py").read_text(encoding="utf-8")
    assert '"almendra"' not in fuente and '"meridiano"' not in fuente   # solo huellas, no respuestas


def test_dia14_malware():
    t = cargar("14-laboratorio-malware")
    casos = t.listar()
    assert len(casos) == 5 and {c["id"] for c in casos} >= {"wannacry", "notpetya"}
    efectos = {"correo", "abrir", "correo_masivo", "archivos", "red", "nota", "pantalla", "macro", "banco", "nada"}
    for c in casos:
        f = t.ficha(c["id"])
        assert f["pasos"] and f["defensas"] and f["legado"]
        assert {p["efecto"] for p in f["pasos"]} <= efectos
    _falla(lambda: t.ficha("otro"), ValueError)
    assert len(t.tipos()) >= 10
    assert all(x["propagacion"] == "solo" for x in t.tipos("solo"))
    assert {x["id"] for x in t.tipos("usuario", "dinero")} == {"ransomware"}
    assert t.tipos("solo", "dinero") == []
    _falla(lambda: t.tipos("nada"), ValueError)
    q = t.quiz()
    assert len(q) == 6 and all("correcta" not in x for x in q)
    for i, x in enumerate(q):
        assert len([o for o in x["opciones"] if t.corregir(i, o)["correcto"]]) == 1
    _falla(lambda: t.corregir(0, "inventada"), ValueError)
    _falla(lambda: t.corregir(99, "x"), ValueError)

    # Simulación interactiva: los 5 casos
    s = t.sim_iniciar("iloveyou")
    assert s["ventana"]["tipo"] == "correo" and not s["extensiones_visibles"]
    assert t.sim_accion("toggle_extensiones")["extensiones_visibles"]
    s = t.sim_accion("abrir_adjunto")
    assert s["fase"] == "ejecutando" and s["siguiente_auto"]["accion"] == "tick_propagar"
    s = t.sim_accion("tick_propagar")
    assert s["fase"] == "propagando" and s["ventana"]["enviando"]
    s = t.sim_accion("tick_archivos")
    assert s["fase"] == "infectado" and any(a["estado"] == "vbs" for a in s["archivos"])
    assert t.sim_accion("abrir_archivo", "vacaciones")["modal"]["tipo"] == "archivo_mal"

    # WannaCry: parcheado vs sin parchear + kill-switch
    t.sim_iniciar("wannacry")
    t.sim_accion("instalar_parche")
    assert t.sim_accion("conectar_red")["fase"] == "evitado"
    t.sim_iniciar("wannacry")
    assert t.sim_accion("conectar_red")["fase"] == "escaneando"
    s = t.sim_accion("tick_cifrar")
    assert s["ventana"]["tipo"] == "wannacry" and all(a["estado"] == "wncry" for a in s["archivos"])
    assert t.sim_accion("kill_switch")["kill_switch"]

    # NotPetya: actualización -> chkdsk -> pantalla rescate -> clave falsa
    t.sim_iniciar("notpetya")
    assert t.sim_accion("instalar_actualizacion")["fase"] == "instalando"
    assert t.sim_accion("tick_propagar")["pantalla_completa"]["tipo"] == "chkdsk"
    assert t.sim_accion("tick_rescate")["pantalla_completa"]["tipo"] == "notpetya"
    assert "Incorrect key" in t.sim_accion("probar_clave", "1234")["pantalla_completa"]["error_clave"]

    # Emotet: correo -> word -> macros -> propagación
    t.sim_iniciar("emotet")
    assert t.sim_accion("abrir_adjunto")["ventana"]["tipo"] == "word"
    assert t.sim_accion("habilitar_macros")["fase"] == "ejecutando"
    assert t.sim_accion("tick_propagar")["fase"] == "infectado"

    # Zeus: banco limpio vs infectado -> saldo real
    t.sim_iniciar("zeus")
    assert not t.sim_accion("abrir_app", "banco")["ventana"]["inyectado"]
    t.sim_accion("abrir_adjunto")
    assert t.sim_accion("abrir_app", "banco")["ventana"]["inyectado"]
    assert t.sim_accion("login_banco")["fase"] == "banco_robado"
    assert t.sim_accion("ver_realidad")["ventana"]["mostrar_real"]
    _falla(lambda: t.sim_iniciar("otro"), ValueError)


def test_dia15_esteganografia():
    t = cargar("15-esteganografia")
    retos = t.retos()
    assert len(retos) == 3 and all(r["imagen"].startswith("data:image/png;base64,") for r in retos)

    # Reto 1: LSB en RGB bit 0
    p1 = t.reto_pixeles(1)
    r1 = t.extraer_lsb(p1["rgba"], p1["ancho"], p1["alto"], "RGB", 0)
    assert r1["legible"] and "LUCERO" in r1["texto"]
    assert t.comprobar(1, "lucero")["correcto"] and not t.comprobar(1, "otra")["correcto"]

    # Reto 2: solo canal R bit 0 (en RGB no sale el sello)
    p2 = t.reto_pixeles(2)
    assert "FAROL" not in t.extraer_lsb(p2["rgba"], p2["ancho"], p2["alto"], "RGB", 0)["texto"]
    r2 = t.extraer_lsb(p2["rgba"], p2["ancho"], p2["alto"], "R", 0)
    assert r2["legible"] and "FAROL" in r2["texto"]
    assert t.comprobar(2, "FAROL")["correcto"]

    # Reto 3: pista en RGB bit 0 + bandera dibujada en el plano G bit 0
    p3 = t.reto_pixeles(3)
    r3 = t.extraer_lsb(p3["rgba"], p3["ancho"], p3["alto"], "RGB", 0)
    assert r3["legible"] and "Verde" in r3["texto"]
    plano_g = t.plano_bits(p3["rgba"], p3["ancho"], p3["alto"], "G", 0)
    assert 1.0 < plano_g["porcentaje_unos"] < 35.0
    assert t.comprobar(3, "ADV{bit-oculto-15}")["correcto"] and not t.comprobar(3, "ADV{otra}")["correcto"]

    # Laboratorio libre: round-trip ocultar + extraer
    oc = t.ocultar_lsb(p1["rgba"], p1["ancho"], p1["alto"], "Mensaje secreto 2026!", "B")
    rec = t.extraer_lsb(oc["rgba"], p1["ancho"], p1["alto"], "B", 0)
    assert rec["texto"] == "Mensaje secreto 2026!" and oc["png"].startswith("data:image/png;base64,")

    # Validaciones y respuestas no en claro en tool.py
    for malo in (lambda: t.comprobar(9, "x"), lambda: t.pista(1, 9), lambda: t.extraer_lsb(p1["rgba"], 10, 10, "RGB", 0),
                 lambda: t.extraer_lsb(p1["rgba"], p1["ancho"], p1["alto"], "X", 0),
                 lambda: t.plano_bits(p1["rgba"], p1["ancho"], p1["alto"], "R", 9),
                 lambda: t.ocultar_lsb(p1["rgba"], p1["ancho"], p1["alto"], "   ", "RGB")):
        _falla(malo, ValueError)
    _falla(lambda: t.comprobar(1, None), TypeError)
    fuente = (RAIZ / "15-esteganografia" / "tool.py").read_text(encoding="utf-8")
    assert "LUCERO" not in fuente and "FAROL" not in fuente and "bit-oculto-15" not in fuente


def test_dia16_crackme():
    t = cargar("16-crackme")
    assert len(t.retos()) == 5 and all(r["n_pistas"] == 3 for r in t.retos())

    # Niveles 1-3: la clave se deduce leyendo el programa
    for nivel, clave in ((1, "TRINEO"), (2, "ESCARCHA"), (3, "GALLETA")):
        assert t.ejecutar(nivel, clave)["correcto"], nivel
        assert not t.ejecutar(nivel, clave[:-1] + "!")["correcto"]
        assert not t.ejecutar(nivel, "")["correcto"]
    assert not t.ejecutar(1, "TRINEOX")["correcto"]  # el largo también se comprueba

    # Nivel 4: sin parches siempre deniega; parcheando los dos saltos concede
    assert t.ejecutar(4, "")["estado"] == "no"
    assert t.ejecutar(4, "", '[[3, "NOP"], [6, "JE"]]')["correcto"]
    assert not t.ejecutar(4, "", '[[3, "NOP"]]')["correcto"]
    assert [i["salto"] for i in t.programa(4)["instrucciones"]].count(True) == 2

    # Nivel 5: keygen, vale cualquier clave que cumpla la regla (8 caracteres, empieza por A, suma ≡ 186 mod 256)
    assert t.ejecutar(5, "A[[[ZZZZ")["correcto"]
    assert not t.ejecutar(5, "AAAAAAAA")["correcto"] and not t.ejecutar(5, "B[[[ZZZZ")["correcto"]
    assert not t.ejecutar(5, "A[[[ZZZ")["correcto"]

    # Traza: el depurador devuelve el estado inicial y el estado tras cada instrucción
    res = t.ejecutar(1, "TR")
    assert res["estado"] == "no" and res["traza"][0]["pc"] == 0 and res["pasos"] == len(res["traza"]) - 1
    assert t.ejecutar(1, "T")["traza"][1]["a"] == ord("T")

    # Taller: ensamblador libre con etiquetas, caracteres y comentarios
    ok = t.taller("LDB A, 0\nCMP A, 'x'\nJE bien ; salta\nNO\nbien: OK", "x")
    assert ok["correcto"] and len(ok["instrucciones"]) == 5 and not t.taller("NO")["correcto"]
    assert t.taller("mov a, 0x2A\nok")["traza"][1]["a"] == 42
    bucle = t.taller("e: JMP e")
    assert bucle["estado"] == "bucle" and bucle["truncada"] and len(bucle["traza"]) == t.TRAZA_MAX
    assert t.taller("MOV A, 1")["estado"] == "fin"

    # Validaciones: nada raro llega a la máquina
    for malo in (lambda: t.ejecutar(9, "x"), lambda: t.ejecutar(1, "a" * 99), lambda: t.ejecutar(1, "ñ"),
                 lambda: t.ejecutar(1, "x", '[[0, "NOP"]]'),        # parchear fuera del nivel 4
                 lambda: t.ejecutar(4, "", '[[0, "NOP"]]'),         # la instrucción 0 no es un salto
                 lambda: t.ejecutar(4, "", '[[3, "OK"]]'),          # operación no permitida
                 lambda: t.ejecutar(4, "", '[[3, "NOP"], [3, "JE"]]'),
                 lambda: t.ejecutar(4, "", '[[3,"NOP"],[6,"NOP"],[3,"JE"],[6,"JE"],[3,"JMP"]]'),
                 lambda: t.pista(1, 3), lambda: t.programa(0),
                 lambda: t.taller("FOO A"), lambda: t.taller("JMP nada"), lambda: t.taller("MOV A, 300"),
                 lambda: t.taller("MOV A, 1\nMOV A, B, C"), lambda: t.taller(""), lambda: t.taller("a: a: OK"),
                 lambda: t.bandera('{"1": "TRINEO"}'), lambda: t.bandera("[]")):
        _falla(malo, ValueError)
    _falla(lambda: t.taller(5), TypeError)
    _falla(lambda: t.ejecutar(1, None), TypeError)

    # revisión: el ensamblador admite tabuladores igual que espacios
    assert t.taller("MOV\tA, 1\nOK", "") == t.taller("MOV A, 1\nOK", "")

    # La bandera solo sale con los cinco niveles resueltos; las respuestas no están en claro
    todo = '{"1": "TRINEO", "2": "ESCARCHA", "3": "GALLETA", "4": [[3, "NOP"], [6, "NOP"]], "5": "A[[[ZZZZ"}'
    assert t.bandera(todo)["bandera"] == "ADV{crackme-16}"
    fuente = (RAIZ / "16-crackme" / "tool.py").read_text(encoding="utf-8")
    for secreto in ("TRINEO", "ESCARCHA", "GALLETA", "ADV{crackme-16}", "A[[[ZZZZ"):
        assert secreto not in fuente, secreto


def test_dia17_terminal():
    t = cargar("17-terminal-linux")
    solucion = {1: "cat nota.txt", 2: "cat .oculto", 3: "cat archivo/2019/otono/papeles/clave.txt",
                4: "grep CLAVE registro.log", 5: "sort lista.txt | uniq -u", 6: "head -n 42 libro.txt | tail -n 1",
                7: "chmod u+r caja/secreto.txt && cat caja/secreto.txt"}
    for n, cmd in solucion.items():
        t.iniciar(n)
        assert t._clave(n) in t.ejecutar(cmd)["salida"], n
    t.iniciar(7)
    assert "Permiso denegado" in t.ejecutar("cat caja/secreto.txt")["salida"]
    t.iniciar(8)
    assert "falta la carpeta" in t.ejecutar("revisar")["salida"]
    t.ejecutar("mkdir paquete && cp plantilla.txt paquete/leeme.txt && rm plantilla.txt")
    assert t._clave(8) in t.ejecutar("revisar")["salida"]
    # tuberías, redirecciones y errores
    t.iniciar(1)
    assert t.ejecutar("echo hola > a.txt; echo mas >> a.txt; cat a.txt | wc -l")["salida"] == "2"
    assert t.ejecutar("cd documentos && pwd")["salida"].endswith("/documentos")
    assert "orden no encontrada" in t.ejecutar("foo")["salida"]
    assert "comillas" in t.ejecutar("echo 'x")["salida"]
    assert "peligroso" in t.ejecutar("rm -rf /")["salida"]
    assert "operador no soportado" in t.ejecutar("ls || ls")["salida"]
    # revisión: cd sin argumentos tras borrar HOME, && no corta los ; posteriores, operadores entrecomillados
    t.iniciar(1)
    assert "peligroso" in t.ejecutar("rm -r /home")["salida"] and "peligroso" in t.ejecutar("mv ~ /tmp/x")["salida"]
    assert t.ejecutar("cd")["cwd"] == "~"
    assert t.ejecutar("ls nope && echo a; echo b")["salida"].endswith("\nb")
    assert t.ejecutar("echo '>' '|' ';'")["salida"] == "> | ;"
    t.ejecutar("echo a:b > f.txt")
    assert t.ejecutar("cut -d ':' -f2 f.txt")["salida"] == "b"
    assert t.ejecutar("echo -n hola")["salida"] == "hola"
    assert t.ejecutar("cd / && find . -name hostname")["salida"] == "./etc/hostname"
    # límites: nada de memoria ni CPU sin tope
    for bomba in ("cut -f 1-999999999999 f.txt", "grep '(a+)+$' f.txt", "grep 'a{4294967295}' f.txt"):
        t.iniciar(1)
        t.ejecutar("echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab > f.txt")
        assert t.ejecutar(bomba)["salida"]  # responde con un error y no se cuelga
    t.iniciar(1)
    t.ejecutar("echo " + "x" * 200 + " > g.txt")
    for _ in range(12):
        t.ejecutar("cat g.txt g.txt >> g.txt")
    assert len(t._est["fs"]["/home/usuario/g.txt"]["d"]) <= t.ARCHIVO_MAX
    for _ in range(14):
        t.ejecutar("cp -r documentos documentos2; cp -r documentos2 documentos/x; cp -r documentos documentos2/x")
    assert len(t._est["fs"]) <= t.NODOS_MAX
    for malo in (lambda: t.ejecutar("x" * 301), lambda: t.iniciar(0), lambda: t.iniciar(True), lambda: t.pista(1, 9)):
        _falla(malo, ValueError)
    _falla(lambda: t.ejecutar(5), TypeError)
    todo = "{" + ", ".join(f'"{n}": "{t._clave(n)}"' for n in range(1, 9)) + "}"
    assert t.bandera(todo)["bandera"] == "ADV{la-terminal-es-tuya-17}"
    _falla(lambda: t.bandera('{"1": "x"}'), ValueError)
    assert "ADV{la-terminal-es-tuya-17}" not in (RAIZ / "17-terminal-linux" / "tool.py").read_text(encoding="utf-8")


def test_dia18_idor():
    t = cargar("18-idor")
    cab = t.iniciar(1)["cookie"]
    cabecera = "Cookie: " + cab
    r = lambda m, p, c="", b="", par=False: t.peticion(m, p, c, b, par)
    assert r("GET", "/api/pedidos/1041", cabecera)["estado"] == 200
    assert t._clave(1) in r("GET", "/api/pedidos/1040", cabecera)["texto"]
    assert r("GET", "/api/pedidos/1040", cabecera, par=True)["estado"] == 404
    assert r("GET", "/api/pedidos/1040")["estado"] == 401
    lista = json.loads(r("GET", "/api/tickets", cabecera)["texto"])
    tid = [x["id"] for x in lista if x["autor"] == "carla"][0]
    assert t._clave(2) in r("GET", "/api/tickets/" + tid, cabecera)["texto"]
    assert r("GET", "/api/tickets/" + tid, cabecera, par=True)["estado"] == 404
    assert r("GET", "/api/admin/panel", cabecera)["estado"] == 403
    t.iniciar(3)
    r("POST", "/api/perfil", cabecera, '{"nombre":"Ana","rol":"admin"}')
    assert t._clave(3) in r("GET", "/api/admin/panel", cabecera)["texto"]
    t.iniciar(4)  # reinicia el rol
    assert r("GET", "/api/admin/panel", cabecera)["estado"] == 403
    assert r("POST", "/api/perfil", cabecera, '{"nombre":"Ana","rol":"admin"}', True)["texto"].count('"admin"') == 0
    falso = cabecera.replace("rol=cliente", "rol=admin")
    assert t._clave(4) in r("GET", "/api/admin/usuarios", falso)["texto"]
    assert r("GET", "/api/admin/usuarios", falso, par=True)["estado"] == 403
    # el nivel defensivo: solo la opción B bloquea los cuatro ataques y da el código
    for o in "ACDE":
        assert t.arreglar(o)["bloqueados"] == 0 and t.arreglar(o)["codigo"] == ""
    b = t.arreglar("B")
    assert b["bloqueados"] == 4 and b["codigo"] == t._clave(5)
    # entradas inválidas
    for malo in (lambda: t.peticion("PATCH", "/api/x"), lambda: t.peticion("GET", "api/x"), lambda: t.peticion("GET", "/a b"),
                 lambda: t.peticion("GET", "/api/x", "sin dos puntos"), lambda: t.peticion("POST", "/api/perfil", cabecera, "x" * 2001),
                 lambda: t.arreglar("Z"), lambda: t.iniciar(9), lambda: t.pista(1, 9)):
        _falla(malo, ValueError)
    _falla(lambda: t.peticion("GET", 5), TypeError)
    assert r("POST", "/api/perfil", cabecera, "no json")["estado"] == 400
    assert r("POST", "/api/perfil", cabecera, "[" * 1900)["estado"] == 400  # JSON anidado sin colgarse
    # revisión: la versión corregida no hereda el rol escalado y no distingue «ajeno» de «inexistente»
    r("POST", "/api/perfil", cabecera, '{"rol":"admin"}')
    assert r("GET", "/api/admin/panel", cabecera, par=True)["estado"] == 403
    assert r("GET", "/api/pedidos/1040", cabecera, par=True)["estado"] == r("GET", "/api/pedidos/9999", cabecera, par=True)["estado"] == 404
    assert r("GET", "/api/tickets/" + tid, cabecera, par=True)["estado"] == 404
    todo = "{" + ", ".join(f'"{n}": "{t._clave(n)}"' for n in range(1, 6)) + "}"
    assert t.bandera(todo)["bandera"] == "ADV{sin-permiso-no-hay-acceso-18}"
    _falla(lambda: t.bandera('{"1": "x"}'), ValueError)
    assert "ADV{sin-permiso" not in (RAIZ / "18-idor" / "tool.py").read_text(encoding="utf-8")


def test_dia19_firewall():
    t = cargar("19-firewall")
    sol = {1: "permitir tcp cualquiera 10.0.0.10 80\npermitir tcp cualquiera 10.0.0.10 443",
           2: "permitir tcp cualquiera 10.0.0.10 80\npermitir tcp cualquiera 10.0.0.10 443\npermitir tcp 198.51.100.7 10.0.0.10 22",
           3: "bloquear todos 203.0.113.66 cualquiera *",
           4: "permitir tcp 192.0.2.50 10.0.0.10 443\nbloquear todos 192.0.2.0/24 10.0.0.10 *",
           5: ("permitir tcp cualquiera 10.0.0.10 80\npermitir tcp cualquiera 10.0.0.10 443\npermitir tcp 10.0.1.0/24 10.0.0.10 22\n"
               "permitir tcp 10.0.0.10 10.0.0.20 3306\npermitir tcp 10.0.0.10 cualquiera 443")}
    for n, reglas in sol.items():
        assert t.evaluar(n, reglas)["ok"], n
        assert not t.evaluar(n, "")["ok"], n
    # el orden y la precisión importan
    assert not t.evaluar(4, "bloquear todos 192.0.2.0/24 10.0.0.10 *\npermitir tcp 192.0.2.50 10.0.0.10 443")["ok"]
    assert not t.evaluar(1, "permitir tcp cualquiera 10.0.0.10 80-443")["ok"]
    assert not t.evaluar(3, "bloquear todos 203.0.113.0/24 cualquiera *")["ok"]
    assert not t.evaluar(2, sol[2].replace("198.51.100.7", "198.51.100.0/24"))["ok"]
    # límite de reglas: correcto pero con reglas de sobra
    assert t.evaluar(3, sol[3] + "\nbloquear todos 203.0.113.66 cualquiera *\nbloquear todos 203.0.113.66 cualquiera *")["exceso"]
    # comentarios, mayúsculas y líneas en blanco
    assert t.evaluar(3, "# atacante\n\nBLOQUEAR TODOS 203.0.113.66 CUALQUIERA *")["ok"]
    assert not t.evaluar(2, "permitir tcp cualquiera 10.0.0.10 80-443\npermitir tcp 198.51.100.7 10.0.0.10 22")["ok"]  # el rango 80-443 abre el 135
    for malo in ("foo", "permitir tcp x y 80", "permitir icmp 1.1.1.1 2.2.2.2 80", "permitir tcp cualquiera cualquiera ²",
                 "permitir tcp cualquiera cualquiera 70000",
                 "bloquear xxx 1.1.1.1 2.2.2.2 80", "permitir tcp cualquiera cualquiera 90-80", "x" * 4001,
                 "\n".join(["permitir tcp cualquiera cualquiera 80"] * 41)):
        _falla(lambda: t.evaluar(1, malo), ValueError)
    _falla(lambda: t.evaluar(1, 5), TypeError)
    _falla(lambda: t.evaluar(9, ""), ValueError)
    # taller
    assert t.probar("bloquear", sol[1], "tcp", "1.2.3.4", "10.0.0.10", 80) == {"veredicto": "permitir", "regla": 1}
    assert t.probar("bloquear", "", "icmp", "1.2.3.4", "10.0.0.10", 0) == {"veredicto": "bloquear", "regla": 0}
    for malo in (lambda: t.probar("x", "", "tcp", "1.1.1.1", "2.2.2.2", 1), lambda: t.probar("permitir", "", "tcp", "no", "2.2.2.2", 1),
                 lambda: t.probar("permitir", "", "tcp", "1.1.1.1", "2.2.2.2", -1), lambda: t.probar("permitir", "", "gre", "1.1.1.1", "2.2.2.2", 1)):
        _falla(malo, ValueError)
    todo = json.dumps({str(n): r for n, r in sol.items()})
    assert t.bandera(todo)["bandera"] == "ADV{cierra-todo-abre-lo-justo-19}"
    _falla(lambda: t.bandera('{"1": ""}'), ValueError)


if __name__ == "__main__":
    for nombre, fn in sorted(globals().items()):
        if nombre.startswith("test_"):
            fn()
            print("OK ", nombre)
