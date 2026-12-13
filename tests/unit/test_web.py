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


# --- Origen del incidente -----------------------------------------------------

def _css() -> str:
    return (WEB_DIR / "style.css").read_text(encoding="utf-8")


def _regla_css(selector: str) -> dict:
    """Propiedades de una regla CSS simple (`.selector { prop: valor; }`)."""
    import re

    coincidencia = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", _css())
    assert coincidencia, f"falta la regla {selector}"
    propiedades = {}
    for declaracion in coincidencia.group(1).split(";"):
        if ":" in declaracion:
            nombre, valor = declaracion.split(":", 1)
            propiedades[nombre.strip()] = valor.strip()
    return propiedades


def _luminancia(color: str) -> float:
    """Luminancia relativa de un color #rrggbb (WCAG 2.x)."""
    canales = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    lineales = [
        c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in canales
    ]
    return 0.2126 * lineales[0] + 0.7152 * lineales[1] + 0.0722 * lineales[2]


def _contraste(texto: str, fondo: str) -> float:
    claro, oscuro = sorted((_luminancia(texto), _luminancia(fondo)), reverse=True)
    return (claro + 0.05) / (oscuro + 0.05)


def test_etiqueta_de_origen_en_lista_y_detalle():
    """Lista: etiqueta "CloudTrail" o "Demo" junto al estado, con colores
    distintos y contraste AA (>= 4.5:1). Detalle: origen y hora del evento.
    Todo con textContent y clases de un mapa fijo (nunca del valor de la API)."""
    codigo = _js_sin_comentarios()

    # Textos visibles y clases, desde un mapa fijo por valor de `source`.
    assert 'cloudtrail: { texto: "CloudTrail", clase: "origen origen-cloudtrail" }' in codigo
    assert 'demo: { texto: "Demo", clase: "origen origen-demo" }' in codigo
    assert "hasOwnProperty.call(ORIGENES, source)" in codigo
    # La clase CSS nunca se compone con el valor de la API.
    assert '"origen-" +' not in codigo
    assert "origen-\" + String" not in codigo

    # Lista: la etiqueta va justo despues del estado.
    estado = codigo.index('nodo("span", "estado", String(incidente.status))')
    origen = codigo.index("etiquetaOrigen(incidente.source)")
    assert 0 < origen - estado < 120

    # Detalle: origen con la misma etiqueta y hora del evento.
    assert 'nodo("span", "etiqueta", "Origen")' in codigo
    assert codigo.count("etiquetaOrigen(incidente.source)") == 2
    assert '"Hora del evento", String(evento.time' in codigo

    # La etiqueta se crea con nodo() (textContent) y sin estilos en linea:
    # la CSP (style-src 'self') no cambia.
    assert "const etiqueta = nodo(" in codigo
    assert ".style." not in codigo
    assert "setAttribute(\"style\"" not in codigo

    # Colores distintos y contraste suficiente (WCAG AA, texto normal).
    cloudtrail = _regla_css(".origen-cloudtrail")
    demo = _regla_css(".origen-demo")
    otro = _regla_css(".origen-otro")
    fondos = {cloudtrail["background"], demo["background"], otro["background"]}
    assert len(fondos) == 3, "cada origen necesita un color distinto"
    for regla in (cloudtrail, demo, otro):
        assert _contraste(regla["color"], regla["background"]) >= 4.5, regla


# --- Pixel art: graficos, fuente local y contraste ----------------------------

import json
import re
import shutil
import subprocess

import pytest

# Pares texto/fondo que usa style.css (variables de :root). Cada uno debe
# cumplir WCAG AA para texto normal (>= 4.5:1).
PARES_DE_CONTRASTE = [
    ("texto", "noche", "texto general"),
    ("texto", "panel", "texto en paneles, botones y contadores"),
    ("texto", "borde", "boton con el raton encima"),
    ("apagado", "noche", "notas, etiquetas y botones deshabilitados"),
    ("apagado", "panel", "etiquetas de campo, id y nota de Bedrock"),
    ("cian", "noche", "titulo h1"),
    ("cian", "panel", "titulos h3 y enlace MITRE"),
    ("amarillo", "noche", "titulos h2"),
    ("verde", "noche", "mensaje correcto"),
    ("rojo", "noche", "mensaje de error"),
    ("rojo", "panel", "contador CRITICAL/HIGH"),
    ("amarillo", "panel", "contador MEDIUM y nota de decision no disponible"),
    ("verde", "panel", "contador LOW"),
    ("noche", "rojo", "etiqueta CRITICAL/HIGH y boton real activo"),
    ("noche", "amarillo", "etiqueta MEDIUM"),
    ("noche", "verde", "etiqueta LOW"),
    ("noche", "apagado", "etiqueta de severidad desconocida"),
]


def _variables_css() -> dict:
    raiz = re.search(r":root\s*\{([^}]*)\}", _css())
    assert raiz, "falta :root en style.css"
    return dict(re.findall(r"--([a-z-]+):\s*(#[0-9a-fA-F]{6})\s*;", raiz.group(1)))


def tabla_de_contrastes() -> list:
    """(texto, fondo, uso, ratio) de cada par; tambien las etiquetas de origen."""
    colores = _variables_css()
    filas = [
        (texto, fondo, uso, _contraste(colores[texto], colores[fondo]))
        for texto, fondo, uso in PARES_DE_CONTRASTE
    ]
    for selector in (".origen-cloudtrail", ".origen-demo", ".origen-otro"):
        regla = _regla_css(selector)
        filas.append((regla["color"], regla["background"], selector,
                      _contraste(regla["color"], regla["background"])))
    return filas


def test_paleta_reducida_y_contraste_aa_en_todo_el_texto():
    colores = _variables_css()
    # Paleta reducida: 8-12 colores distintos (incluido el negro de sombras).
    assert 8 <= len(set(colores.values())) <= 12, sorted(set(colores.values()))
    for texto, fondo, uso, ratio in tabla_de_contrastes():
        assert ratio >= 4.5, f"{uso}: {texto} sobre {fondo} = {ratio:.2f}"


def test_pixel_art_sin_border_radius_ni_sombras_con_blur():
    css = _css()
    assert "border-radius: 0" in css
    assert not re.search(r"border-radius:\s*(?!0[;\s])[0-9]", css)
    # Sombras duras: en box-shadow, el tercer valor (blur) siempre es 0.
    for sombra in re.findall(r"box-shadow:([^;]*);", css):
        # Cada calc(...) es un unico valor de longitud.
        sombra = re.sub(r"calc\((?:[^()]|\([^()]*\))*\)", "L", sombra)
        for capa in sombra.split(","):
            partes = capa.split()
            if len(partes) >= 3 and not partes[0].startswith("var("):
                assert partes[2] == "0", f"sombra con blur: {capa.strip()}"


def test_animaciones_desactivables_y_por_saltos():
    css = _css()
    assert "@media (prefers-reduced-motion: reduce)" in css
    assert "animation: none !important" in css
    # La sirena alterna dos colores a saltos.
    assert re.search(r"animation: sirena [0-9.]+s steps\(", css)


def test_fuente_pixel_local_con_licencia_y_sin_recursos_externos():
    fuentes = WEB_DIR / "fonts"
    woff2 = fuentes / "press-start-2p-latin-400-normal.woff2"
    assert woff2.read_bytes()[:4] == b"wOF2", "no es un woff2"
    assert "SIL Open Font License" in (fuentes / "OFL.txt").read_text(encoding="utf-8")
    css = _css()
    assert 'url("fonts/press-start-2p-latin-400-normal.woff2")' in css
    # Nada externo: la CSP solo permite el mismo origen.
    for nombre in ("index.html", "style.css", "app.js", "graficos.js"):
        texto = (WEB_DIR / nombre).read_text(encoding="utf-8")
        sin_comentarios = re.sub(r"/\*.*?\*/", "", texto, flags=re.S)
        for externo in re.findall(r"(?:src|href|url)\s*[=(]\s*[\"']?(https?:)?//", sin_comentarios):
            raise AssertionError(f"recurso externo en web/{nombre}")
        assert "@import" not in sin_comentarios


def test_graficos_js_seguro_y_cargado_antes_que_app_js():
    codigo = (WEB_DIR / "graficos.js").read_text(encoding="utf-8")
    sin_comentarios = "\n".join(
        linea for linea in codigo.splitlines()
        if not linea.strip().startswith(("//", "/*", "*", "*/"))
    )
    for frase, motivo in PROHIBIDO_JS.items():
        assert frase not in sin_comentarios, f"web/graficos.js contiene {frase}: {motivo}"
    assert ".style." not in sin_comentarios
    assert "fetch(" not in sin_comentarios, "graficos.js no hace peticiones"
    # SVG con createElementNS y decorativo (aria-hidden).
    assert "createElementNS(SVG_NS" in sin_comentarios
    assert 'setAttribute("aria-hidden", "true")' in sin_comentarios
    html = _html()
    assert html.index('<script src="graficos.js"></script>') < html.index(
        '<script src="app.js"></script>'
    )
    assert 'id="contadores"' in html


def test_iconos_con_emoji_de_respaldo():
    codigo = (WEB_DIR / "graficos.js").read_text(encoding="utf-8")
    for nombre, emoji in (("sirena", "🚨"), ("aviso", "⚠️"), ("info", "ℹ️"),
                          ("escudo", "🛡️"), ("candado", "🔒"), ("nube", "☁️"),
                          ("robot", "🤖")):
        bloque = re.search(nombre + r": \{\s*emoji: \"([^\"]+)\"", codigo)
        assert bloque and bloque.group(1) == emoji, nombre


_NODE = shutil.which("node")


@pytest.mark.skipif(_NODE is None, reason="node no disponible")
def test_contadores_y_barra_de_vida_con_node():
    """contarSeveridades, bloquesVida y esAlertaActiva son funciones puras de
    graficos.js: se ejecutan con Node sin navegador."""
    incidentes = [
        {"status": "ANALYZED", "report": {"severity": "CRITICAL"}},
        {"status": "ANALYZED", "report": {"severity": "HIGH"}},
        {"status": "APPROVED_SIMULATED", "report": {"severity": "HIGH"}},
        {"status": "REJECTED", "report": {"severity": "medium"}},
        {"status": "ANALYZED", "report": {"severity": "LOW"}},
        {"status": "NEW", "report": None},
        {"status": "FAILED", "report": {"error": "No se pudo completar el analisis"}},
        {"status": "ANALYZED", "report": {"severity": "<script>"}},
        None,
    ]
    programa = (
        "const g = require(process.argv[1]);"
        "const datos = JSON.parse(process.argv[2]);"
        "console.log(JSON.stringify({"
        " recuento: g.contarSeveridades(datos),"
        " abiertas: g.contarAlertasActivas(datos),"
        " noLista: g.contarSeveridades(null),"
        " vida: [0, 4, 5, 15, 50, 94, 95, 100, 150, -3, 'x', null].map(g.bloquesVida),"
        " alerta: [g.esAlertaActiva('HIGH', 'ANALYZED'),"
        "          g.esAlertaActiva('critical', 'NEW'),"
        "          g.esAlertaActiva('HIGH', 'APPROVED_EXECUTED'),"
        "          g.esAlertaActiva('HIGH', 'REJECTED'),"
        "          g.esAlertaActiva('MEDIUM', 'ANALYZED')],"
        " estados: ['APPROVED_SIMULATED', 'APPROVED_EXECUTED', 'REJECTED', 'DENIED',"
        "           'ANALYZED'].map(g.spriteDeEstado)"
        "}));"
    )
    salida = subprocess.run(
        [_NODE, "-e", programa, str(WEB_DIR / "graficos.js"), json.dumps(incidentes)],
        capture_output=True, text=True, check=True, timeout=30,
    )
    resultado = json.loads(salida.stdout)
    assert resultado["recuento"] == {
        "CRITICAL": 1, "HIGH": 2, "MEDIUM": 1, "LOW": 1, "PENDIENTE": 4
    }
    assert resultado["abiertas"] == {"CRITICAL": 1, "HIGH": 1}
    assert resultado["noLista"] == {
        "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "PENDIENTE": 0
    }
    assert resultado["vida"] == [0, 0, 1, 2, 5, 9, 10, 10, 10, 0, 0, 0]
    assert resultado["alerta"] == [True, True, False, False, False]
    assert resultado["estados"] == ["escudo", "escudo", "candado", "candado", None]



@pytest.mark.skipif(_NODE is None, reason="node no disponible")
def test_desplazamiento_al_detalle_y_nota_de_decision_con_node():
    """planDesplazamiento y notaSinDecision son puras: se prueban con Node."""
    programa = (
        "const g = require(process.argv[1]);"
        "console.log(JSON.stringify({"
        # Movil: el titulo del detalle queda por debajo de la ventana.
        " debajo: g.planDesplazamiento({top: 1500, bottom: 1530}, 800, 16, false),"
        " debajoReducido: g.planDesplazamiento({top: 1500, bottom: 1530}, 800, 16, true),"
        # Escritorio: el titulo ya se ve arriba -> sin salto.
        " visible: g.planDesplazamiento({top: 200, bottom: 230}, 800, 16, false),"
        # Asoma solo por abajo (movil, detalle bajo el listado) -> si se desplaza.
        " asoma: g.planDesplazamiento({top: 740, bottom: 770}, 800, 16, false),"
        # Tapado por una cabecera fija de 60 px -> si se desplaza.
        " tapado: g.planDesplazamiento({top: 40, bottom: 70}, 800, 60, false),"
        " encima: g.planDesplazamiento({top: -300, bottom: -270}, 800, 0, false),"
        " sinCaja: g.planDesplazamiento(null, 800, 0, false),"
        " sinVentana: g.planDesplazamiento({top: 1, bottom: 2}, 0, 0, false),"
        " notas: ['ANALYZED', 'APPROVED_SIMULATED', 'REJECTED', 'NEW', 'FAILED', null]"
        "        .map(g.notaSinDecision)"
        "}));"
    )
    salida = subprocess.run(
        [_NODE, "-e", programa, str(WEB_DIR / "graficos.js")],
        capture_output=True, text=True, check=True, timeout=30,
    )
    resultado = json.loads(salida.stdout)
    assert resultado["debajo"] == {"block": "start", "behavior": "smooth"}
    assert resultado["debajoReducido"] == {"block": "start", "behavior": "auto"}
    assert resultado["visible"] is None
    assert resultado["asoma"] == {"block": "start", "behavior": "smooth"}
    assert resultado["tapado"] == {"block": "start", "behavior": "smooth"}
    assert resultado["encima"] == {"block": "start", "behavior": "smooth"}
    assert resultado["sinCaja"] is None
    assert resultado["sinVentana"] is None
    assert resultado["notas"] == [
        "",
        "Este incidente ya no admite decisión (estado: APPROVED_SIMULATED)",
        "Este incidente ya no admite decisión (estado: REJECTED)",
        "Este incidente no admite decisión (estado: NEW)",
        "Este incidente no admite decisión (estado: FAILED)",
        "Este incidente no admite decisión (estado: desconocido)",
    ]


def test_scroll_al_detalle_accesible_y_solo_desde_el_listado():
    app = (WEB_DIR / "app.js").read_text(encoding="utf-8")
    css = _css()
    assert "prefers-reduced-motion: reduce" in app
    assert "panel.scrollIntoView(plan)" in app
    assert "focus({ preventScroll: true })" in app
    assert "tituloDetalle.tabIndex = -1" in app
    # Solo se desplaza al pinchar en el listado: una decision no vuelve a
    # desplazar la vista.
    assert app.count("llevarAlDetalle();") == 1
    decidir = app[app.index("async function decidir"):app.index("// --- Modo admin")]
    assert "llevarAlDetalle" not in decidir and "scrollIntoView" not in decidir
    # Nota con region viva y solo texto.
    assert 'nota.setAttribute("aria-live", "polite")' in app
    assert "nota.textContent = texto" in app
    assert re.search(r"\.detalle\s*\{[^}]*scroll-margin-top:", css)
    assert ".detalle-titulo:focus" in css
