"""Tests de seguridad estatica de la web del hito 4 (sin framework ni build).

Comprueban las reglas de la pagina: sin HTML dinamico (textContent), sin
almacenamiento del token, sin scripts en linea (CSP) y sin URL de la API
codificada (se lee de config.json, que genera el stack).
"""

from pathlib import Path

WEB_DIR = Path(__file__).resolve().parents[2] / "web"

# Frases prohibidas en el JS/HTML de la web.
PROHIBIDO_JS = {
    # Los datos de la API son datos, no HTML.
    "innerHTML": "usa textContent, nunca innerHTML",
    "outerHTML": "usa textContent",
    "insertAdjacentHTML": "usa textContent",
    "document.write": "usa textContent",
    # El token solo vive en memoria (variable adminToken).
    "localStorage": "el token no se guarda en almacenamiento",
    "sessionStorage": "el token no se guarda en almacenamiento",
    "document.cookie": "el token no se guarda en cookies",
    # Eval y similares: la CSP los bloquea y no hacen falta.
    "eval(": "sin eval",
    "new Function": "sin constructor Function",
}


def _js() -> str:
    return (WEB_DIR / "app.js").read_text(encoding="utf-8")


def _js_sin_comentarios() -> str:
    """Solo lineas de codigo: los comentarios pueden mencionar lo prohibido."""
    lineas = []
    for linea in _js().splitlines():
        limpia = linea.strip()
        if limpia.startswith(("//", "/*", "*", "*/")):
            continue
        lineas.append(linea)
    return "\n".join(lineas)


def _html() -> str:
    return (WEB_DIR / "index.html").read_text(encoding="utf-8")


def test_archivos_de_la_web():
    for nombre in ("index.html", "style.css", "app.js"):
        archivo = WEB_DIR / nombre
        assert archivo.is_file(), f"falta web/{nombre}"
        assert archivo.read_text(encoding="utf-8").strip(), f"web/{nombre} vacio"


def test_js_sin_html_dinamico_ni_almacenamiento():
    codigo = _js_sin_comentarios()
    for frase, motivo in PROHIBIDO_JS.items():
        assert frase not in codigo, f"web/app.js contiene {frase}: {motivo}"
    # Inyeccion segura: todo el texto se asigna por textContent.
    assert "textContent" in codigo
    assert codigo.count("textContent") >= 8


def test_js_sin_url_de_la_api_codificada():
    """La URL de la API llega en config.json; nada de endpoints hardcodeados."""
    for nombre in ("index.html", "app.js", "style.css"):
        contenido = (WEB_DIR / nombre).read_text(encoding="utf-8")
        assert "lambda-url" not in contenido, nombre
        assert ".on.aws" not in contenido, nombre
        assert ".amazonaws.com" not in contenido, nombre
    # La pagina lee la configuracion generada por el stack.
    assert 'fetch("config.json"' in _js()


def test_html_sin_scripts_ni_eventos_en_linea():
    """La CSP de CloudFront solo permite script-src 'self'."""
    html = _html()
    # Todo <script> tiene src y no hay <script>...</script> con cuerpo.
    assert "<script" in html
    for tag in _script_tags(html):
        assert "src=" in tag, f"script en linea prohibido por la CSP: {tag}"
    # Ningun manejador de eventos en linea (onclick, onload, ...).
    for atributo in (
        " onclick=",
        " onload=",
        " onerror=",
        " onmouseover=",
        " onsubmit=",
    ):
        assert atributo not in html, atributo
    # Estilos en linea tambien estan fuera de style-src 'self'.
    assert "<style" not in html
    assert 'style="' not in html


def test_html_es_una_pagina_en_espanol():
    html = _html()
    assert '<html lang="es">' in html
    assert '<meta charset="utf-8">' in html
    assert 'href="style.css"' in html
    assert 'src="app.js"' in html


def test_token_de_admin_solo_en_memoria():
    codigo = _js()
    # El campo se vacia al activar y el token no sale de la variable.
    assert "adminToken" in codigo
    assert '$("token").value = ""' in codigo
    # Y viaja solo en la cabecera de la peticion, nunca en la URL.
    assert '"x-admin-token"' in codigo
    assert "x-admin-token=" not in codigo, "el token no debe ir en la URL"


def test_config_json_lo_genera_el_stack():
    """web/ no contiene config.json: la crea el BucketDeployment."""
    assert not (WEB_DIR / "config.json").exists()


def _script_tags(html: str) -> list:
    etiquetas = []
    resto = html
    while "<script" in resto:
        inicio = resto.index("<script")
        fin = resto.index(">", inicio) + 1
        etiquetas.append(resto[inicio:fin])
        resto = resto[fin:]
    return etiquetas
