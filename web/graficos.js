"use strict";

/*
 * SecOps Copilot: graficos de presentacion (pixel art). Solo presentacion:
 * no hace peticiones ni cambia datos.
 *
 * - Sprites pixel propios en SVG, construidos con createElementNS (nunca
 *   innerHTML). Son decorativos: aria-hidden="true"; el texto (severidad,
 *   estado, origen) sigue siempre presente al lado.
 * - Los colores van como atributo de presentacion `fill` (no es un estilo en
 *   linea: la CSP style-src 'self' lo permite) para que el sprite se vea
 *   aunque falle style.css. Si no se puede crear el SVG, se usa el emoji.
 * - contarSeveridades y bloquesVida son funciones puras (tests con Node).
 */

(function (raiz) {
  const SEVERIDADES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  const BLOQUES_VIDA = 10;

  // Paleta de los sprites (letra -> color). Disenos propios, 8x8.
  const COLORES = {
    r: "#ff4d6d", // rojo (sirena; alterna con azul por CSS)
    R: "#e8ecff", // brillo de la sirena
    g: "#4a5aa8", // borde
    G: "#a9b4e0", // gris claro
    y: "#ffd23f", // amarillo
    k: "#0b1026", // noche
    b: "#3d7bff", // azul
    w: "#e8ecff", // blanco
    v: "#3ee08f", // verde
    V: "#0b1026", // contorno oscuro (noche)
    c: "#5ec8ff", // cian
  };

  // Cada fila tiene 8 pixeles; "." es transparente. Las letras en
  // ALTERNA se pintan con la clase px-alterna (parpadeo rojo/azul).
  const SPRITES = {
    sirena: {
      emoji: "🚨",
      alterna: "r",
      filas: [
        "...rr...",
        "..rRrr..",
        ".rRrrrr.",
        ".rrrrrr.",
        ".rrrrrr.",
        "gggggggg",
        "gGGGGGGg",
        "gggggggg",
      ],
    },
    aviso: {
      emoji: "⚠️",
      filas: [
        "...yy...",
        "...yy...",
        "..ykky..",
        "..ykky..",
        ".yykkyy.",
        ".yyyyyy.",
        "yyykkyyy",
        "yyyyyyyy",
      ],
    },
    info: {
      emoji: "ℹ️",
      filas: [
        "bbbbbbbb",
        "bbbwwbbb",
        "bbbbbbbb",
        "bbwwwbbb",
        "bbbwwbbb",
        "bbbwwbbb",
        "bbwwwwbb",
        "bbbbbbbb",
      ],
    },
    escudo: {
      emoji: "🛡️",
      filas: [
        "VVVVVVVV",
        "VvvvvvwV",
        "VvvvvwvV",
        "VwvvwvvV",
        "VvwwvvvV",
        ".VvvvvV.",
        "..VvvV..",
        "...VV...",
      ],
    },
    candado: {
      emoji: "🔒",
      filas: [
        "..GGGG..",
        ".G....G.",
        ".G....G.",
        "yyyyyyyy",
        "yyykkyyy",
        "yyykkyyy",
        "yyyyyyyy",
        "yyyyyyyy",
      ],
    },
    nube: {
      emoji: "☁️",
      filas: [
        "........",
        "...ww...",
        ".wwGww..",
        "wwwwwwww",
        "wwwwwwww",
        "GGGGGGGG",
        "........",
        "........",
      ],
    },
    robot: {
      emoji: "🤖",
      filas: [
        "...cc...",
        "...cc...",
        "cccccccc",
        "ckkcckkc",
        "cccccccc",
        "cckkkkcc",
        "cccccccc",
        ".c....c.",
      ],
    },
  };

  const SVG_NS = "http://www.w3.org/2000/svg";

  // --- Funciones puras (testeables con Node) --------------------------------

  // Recuento por severidad del listado ya cargado (sin nuevas peticiones).
  // Lo que no tiene severidad (pendiente o fallido) va a PENDIENTE.
  function contarSeveridades(incidentes) {
    const recuento = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, PENDIENTE: 0 };
    if (!Array.isArray(incidentes)) {
      return recuento;
    }
    for (const incidente of incidentes) {
      const reporte = incidente && incidente.report;
      const severidad =
        reporte && typeof reporte.severity === "string"
          ? reporte.severity.toUpperCase()
          : "";
      if (SEVERIDADES.indexOf(severidad) >= 0) {
        recuento[severidad] += 1;
      } else {
        recuento.PENDIENTE += 1;
      }
    }
    return recuento;
  }

  // Bloques llenos (0-10) de la barra de vida para un score de 0 a 100.
  function bloquesVida(score) {
    const valor = Number(score);
    if (!Number.isFinite(valor)) {
      return 0;
    }
    const acotado = Math.min(100, Math.max(0, valor));
    return Math.round(acotado / (100 / BLOQUES_VIDA));
  }

  // Alerta llamativa solo para CRITICAL/HIGH.
  function esAlertaAlta(severidad) {
    const valor = String(severidad || "").toUpperCase();
    return valor === "CRITICAL" || valor === "HIGH";
  }

  // Resuelto o rechazado: ya no es una alerta abierta.
  function estaCerrado(estado) {
    const valor = String(estado || "");
    return valor.indexOf("APPROVED_") === 0 || valor === "REJECTED";
  }

  // Alerta llamativa (parpadeo y pulso) solo para CRITICAL/HIGH abiertos.
  function esAlertaActiva(severidad, estado) {
    return esAlertaAlta(severidad) && !estaCerrado(estado);
  }

  // Alertas abiertas por severidad, para resaltar su contador.
  function contarAlertasActivas(incidentes) {
    const recuento = { CRITICAL: 0, HIGH: 0 };
    if (!Array.isArray(incidentes)) {
      return recuento;
    }
    for (const incidente of incidentes) {
      const reporte = incidente && incidente.report;
      const severidad =
        reporte && typeof reporte.severity === "string"
          ? reporte.severity.toUpperCase()
          : "";
      if (
        Object.prototype.hasOwnProperty.call(recuento, severidad) &&
        !estaCerrado(incidente.status)
      ) {
        recuento[severidad] += 1;
      }
    }
    return recuento;
  }

  function spriteDeSeveridad(severidad) {
    const valor = String(severidad || "").toUpperCase();
    if (valor === "CRITICAL" || valor === "HIGH") {
      return "sirena";
    }
    if (valor === "MEDIUM") {
      return "aviso";
    }
    if (valor === "LOW") {
      return "info";
    }
    return null;
  }

  // Escudo para resueltos (APPROVED_*), candado para rechazados o denegados.
  function spriteDeEstado(estado) {
    const valor = String(estado || "");
    if (valor.indexOf("APPROVED_") === 0) {
      return "escudo";
    }
    if (valor === "REJECTED" || valor === "DENIED") {
      return "candado";
    }
    return null;
  }

  // --- Constructores de DOM (solo en el navegador) ---------------------------

  function emoji(nombre) {
    const respaldo = document.createElement("span");
    respaldo.className = "icono icono-emoji";
    respaldo.setAttribute("aria-hidden", "true");
    respaldo.textContent = SPRITES[nombre] ? SPRITES[nombre].emoji : "";
    return respaldo;
  }

  // Sprite decorativo; si el SVG no se puede crear, el emoji equivalente.
  function sprite(nombre) {
    const definicion = SPRITES[nombre];
    if (!definicion) {
      return null;
    }
    try {
      const contenedor = document.createElement("span");
      contenedor.className = "icono icono-" + nombre;
      contenedor.setAttribute("aria-hidden", "true");
      const svg = document.createElementNS(SVG_NS, "svg");
      if (typeof svg.setAttribute !== "function") {
        throw new Error("SVG no disponible");
      }
      svg.setAttribute("viewBox", "0 0 8 8");
      svg.setAttribute("width", "16");
      svg.setAttribute("height", "16");
      svg.setAttribute("shape-rendering", "crispEdges");
      svg.setAttribute("focusable", "false");
      definicion.filas.forEach(function (fila, y) {
        for (let x = 0; x < fila.length; x += 1) {
          const letra = fila[x];
          if (letra === "." || !COLORES[letra]) {
            continue;
          }
          const pixel = document.createElementNS(SVG_NS, "rect");
          pixel.setAttribute("x", String(x));
          pixel.setAttribute("y", String(y));
          pixel.setAttribute("width", "1");
          pixel.setAttribute("height", "1");
          pixel.setAttribute("fill", COLORES[letra]);
          if (definicion.alterna === letra) {
            pixel.setAttribute("class", "px-alterna");
          }
          svg.appendChild(pixel);
        }
      });
      contenedor.appendChild(svg);
      return contenedor;
    } catch (error) {
      return emoji(nombre);
    }
  }

  // Contadores pixel por severidad. El numero y el nombre van como texto.
  function pintarContadores(lista, incidentes) {
    if (!lista) {
      return;
    }
    const recuento = contarSeveridades(incidentes);
    const abiertas = contarAlertasActivas(incidentes);
    lista.textContent = "";
    for (const severidad of SEVERIDADES) {
      const item = document.createElement("li");
      item.className = "contador contador-" + severidad.toLowerCase();
      if (abiertas[severidad] > 0) {
        item.classList.add("contador-activo");
      }
      const icono = sprite(spriteDeSeveridad(severidad));
      if (icono) {
        item.appendChild(icono);
      }
      const nombre = document.createElement("span");
      nombre.className = "contador-nombre";
      nombre.textContent = severidad;
      item.appendChild(nombre);
      const numero = document.createElement("span");
      numero.className = "contador-numero";
      numero.textContent = String(recuento[severidad]);
      item.appendChild(numero);
      lista.appendChild(item);
    }
  }

  // Barra de vida segmentada (10 bloques). Decorativa: la puntuacion sigue
  // escrita en su campo de texto.
  function barraVida(score, severidad) {
    const llenos = bloquesVida(score);
    const barra = document.createElement("div");
    // La clase sale de la lista fija, nunca del valor de la API tal cual.
    const valor = String(severidad || "").toUpperCase();
    const nivel = SEVERIDADES.indexOf(valor) >= 0 ? valor.toLowerCase() : "";
    barra.className = "vida" + (nivel ? " vida-" + nivel : "");
    barra.setAttribute("aria-hidden", "true");
    for (let indice = 0; indice < BLOQUES_VIDA; indice += 1) {
      const bloque = document.createElement("span");
      bloque.className = indice < llenos ? "vida-bloque lleno" : "vida-bloque";
      barra.appendChild(bloque);
    }
    return barra;
  }

  // --- Desplazamiento al detalle y nota de decision (funciones puras) -------

  // Decide si hay que desplazar la vista hasta el detalle. "caja" es el
  // rectangulo del titulo del detalle; si ya se ve en la mitad superior de la
  // ventana (respetando el margen de una cabecera fija) no se mueve nada, para
  // no dar saltos. Si asoma solo por abajo, si se desplaza: el contenido del
  // detalle quedaria fuera de la vista.
  const ZONA_VISIBLE = 0.5;

  function planDesplazamiento(caja, alturaVentana, margen, reducirMovimiento) {
    if (!caja || !(Number(alturaVentana) > 0)) {
      return null;
    }
    const arriba = Number(caja.top);
    const abajo = Number(caja.bottom);
    if (!isFinite(arriba) || !isFinite(abajo)) {
      return null;
    }
    const margenArriba = Math.max(0, Number(margen) || 0);
    if (arriba >= margenArriba && abajo <= Number(alturaVentana) * ZONA_VISIBLE) {
      return null;
    }
    return { block: "start", behavior: reducirMovimiento ? "auto" : "smooth" };
  }

  // Texto junto a los botones de decision cuando estan deshabilitados.
  // Vacio si el incidente admite decision (ANALYZED).
  function notaSinDecision(estado) {
    const valor = String(estado || "");
    if (valor === "ANALYZED") {
      return "";
    }
    const mostrado = valor || "desconocido";
    if (estaCerrado(valor)) {
      return "Este incidente ya no admite decisión (estado: " + mostrado + ")";
    }
    return "Este incidente no admite decisión (estado: " + mostrado + ")";
  }

  const api = {
    SEVERIDADES: SEVERIDADES,
    BLOQUES_VIDA: BLOQUES_VIDA,
    SPRITES: SPRITES,
    contarSeveridades: contarSeveridades,
    bloquesVida: bloquesVida,
    esAlertaAlta: esAlertaAlta,
    esAlertaActiva: esAlertaActiva,
    contarAlertasActivas: contarAlertasActivas,
    spriteDeSeveridad: spriteDeSeveridad,
    spriteDeEstado: spriteDeEstado,
    sprite: sprite,
    pintarContadores: pintarContadores,
    barraVida: barraVida,
    planDesplazamiento: planDesplazamiento,
    notaSinDecision: notaSinDecision,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    raiz.Graficos = api;
  }
})(typeof window !== "undefined" ? window : globalThis);
