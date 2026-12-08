"""Día 10 - Laboratorio de XSS (Cross-Site Scripting).
Una red social ficticia donde el texto del usuario acaba dentro de una página HTML.
Nivel 1: se inserta tal cual (vulnerable a propósito).
Nivel 2: un filtro que quita <script> y se evade (inseguro a propósito).
Nivel 3: se escapa el HTML al mostrarlo, que es la defensa correcta.
Además, una política de seguridad de contenido (CSP) opcional como segunda barrera.
La página se pinta dentro de un iframe aislado (sandbox): lo que se ejecute ahí no puede tocar nada más."""
import html
import re
import secrets

MAX_TEXTO = 200
MAX_COMENTARIOS = 20
COMENTARIOS_INICIALES = [("Ana", "Muy buena tienda, el envío llegó rápido."),
                         ("Luis", "¿Tenéis más colores del teclado?")]
SESION = "SESION=ficticia-3f9a"  # hace de cookie de sesión: es inventada y no sale del iframe

PROHIBIDAS = ("<script>", "</script>")  # lista negra, y por eso se evade


def escapar(texto):
    """Convierte <, >, &, comillas en texto inofensivo: el navegador lo muestra, no lo interpreta."""
    return html.escape(texto, quote=True)


def _validar(texto, nivel):
    if not isinstance(texto, str):
        raise TypeError("La entrada debe ser texto.")
    if len(texto) > MAX_TEXTO:
        raise ValueError("La entrada es demasiado larga para esta demo.")
    try:
        texto.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("La entrada contiene caracteres que no se pueden representar.") from None
    if type(nivel) is not int or nivel not in (1, 2, 3):
        raise ValueError("El nivel debe ser 1, 2 o 3.")


def fragmento(texto, nivel):
    """El HTML que el servidor genera para un texto del usuario, según el nivel de defensa."""
    _validar(texto, nivel)
    if nivel == 1:
        return texto
    if nivel == 2:
        for p in PROHIBIDAS:  # una sola pasada y sensible a mayúsculas: <scr<script>ipt> sobrevive
            texto = texto.replace(p, "")
        return texto
    return escapar(texto)


def alertas_xss(texto):
    """Patrones típicos de XSS en la entrada original, como los vería un sistema de detección."""
    reglas = [
        (r"<\s*script", "etiqueta script", "Intenta ejecutar código con una etiqueta <script>."),
        (r"\bon\w+\s*=", "evento en línea", "Atributos como onerror= o onclick= ejecutan código sin necesitar <script>."),
        (r"javascript\s*:", "enlace javascript:", "Un enlace javascript: ejecuta código al pulsarlo."),
        (r"<\s*(img|svg|iframe|object|embed|body)\b", "etiqueta peligrosa", "Etiquetas que cargan recursos o disparan eventos."),
        (r"[<>]", "símbolos de etiqueta", "< y > son los que abren y cierran etiquetas HTML."),
    ]
    return [{"patron": p, "detalle": d} for rx, p, d in reglas if re.search(rx, texto, re.I)]


def comparar(texto):
    _validar(texto, 1)
    return {"crudo": texto, "escapado": escapar(texto), "alertas": alertas_xss(texto)}


def _cabecera_csp(nonce):
    # Sin 'unsafe-inline' en script-src: ni <script> ni onerror= del usuario se ejecutan. Solo vale el script con nonce.
    return (f"default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'nonce-{nonce}'")


def pagina(comentarios, busqueda, nivel, csp):
    """Documento HTML completo de la tienda. comentarios: lista de textos del visitante (almacenados);
    busqueda: texto que la página repite en pantalla (reflejado), o '' si no hay búsqueda."""
    _validar(busqueda, nivel)
    comentarios = comentarios.to_py() if hasattr(comentarios, "to_py") else comentarios  # lista de JavaScript
    if not isinstance(comentarios, (list, tuple)) or len(comentarios) > MAX_COMENTARIOS:
        raise ValueError("Demasiados comentarios para esta demo.")
    for c in comentarios:
        _validar(c, nivel)
    nonce = secrets.token_hex(8)
    meta = (f'<meta http-equiv="Content-Security-Policy" content="{_cabecera_csp(nonce)}">' if csp else "")
    items = [f"<li><b>{escapar(n)}</b>: {escapar(t)}</li>" for n, t in COMENTARIOS_INICIALES]
    items += [f"<li><b>Visitante</b>: {fragmento(c, nivel)}</li>" for c in comentarios]
    eco = f"<p class='eco'>Resultados para: {fragmento(busqueda, nivel)}</p>" if busqueda else ""
    return f"""<!doctype html><html><head><meta charset="utf-8">{meta}
<style>body{{font:15px sans-serif;background:#10131a;color:#dfe6f3;margin:12px}}h2{{margin:0 0 8px;font-size:16px}}
li{{margin:6px 0}}ul{{padding-left:18px}}.eco{{background:#1c2433;padding:6px 8px;margin:0 0 10px}}</style>
<script nonce="{nonce}">
const sesion = "{SESION}";
function avisar(m) {{ parent.postMessage({{tipo: "avisar", texto: String(m)}}, "*"); }}
function enviar(d) {{ parent.postMessage({{tipo: "exfil", texto: String(d)}}, "*"); }}
document.addEventListener("securitypolicyviolation", (e) => parent.postMessage({{tipo: "csp", texto: e.violatedDirective}}, "*"));
</script></head><body><h2>Tienda ficticia · comentarios</h2>{eco}<ul>{"".join(items)}</ul></body></html>"""
