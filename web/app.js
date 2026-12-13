"use strict";

/*
 * SecOps Copilot: pagina unica sin framework ni build.
 *
 * Reglas de seguridad (los datos de la API no son de confianza):
 * - Todo el texto que viene de la API se inserta con textContent (nunca
 *   innerHTML): ningun dato del evento se interpreta como HTML.
 * - La URL de la API no esta en este fichero: se lee de config.json, que
 *   genera el stack junto a la web.
 * - El token de administrador solo vive en memoria (adminToken): nunca en
 *   localStorage, sessionStorage ni en la URL.
 */

// URL de la API (config.json, generado por el stack).
let apiBase = "";
// Token de administrador: SOLO en memoria. Se limpia al desactivar.
let adminToken = "";
// Incidente mostrado en el detalle.
let incidenteActual = null;

// Parametro real de cada escenario que acepta el recurso concreto.
const PARAMETRO_RECURSO = {
  "sg-ssh-abierto": "group_id",
  "bucket-publico": "bucket",
};

// Etiqueta del origen del incidente. El texto y la clase CSS salen de este
// mapa fijo, nunca del valor que manda la API (que no es de confianza).
const ORIGENES = {
  cloudtrail: { texto: "CloudTrail", clase: "origen origen-cloudtrail" },
  demo: { texto: "Demo", clase: "origen origen-demo" },
};
const ORIGEN_DESCONOCIDO = { texto: "Desconocido", clase: "origen origen-otro" };

function origenDe(source) {
  return Object.prototype.hasOwnProperty.call(ORIGENES, source)
    ? ORIGENES[source]
    : ORIGEN_DESCONOCIDO;
}

function etiquetaOrigen(source) {
  const origen = origenDe(source);
  const etiqueta = nodo("span", origen.clase, origen.texto);
  etiqueta.title = "Origen: " + origen.texto;
  if (origen === ORIGENES.cloudtrail) {
    anteponerIcono(etiqueta, "nube");
  }
  return etiqueta;
}

// --- Presentacion pixel art (graficos.js) -------------------------------------
// Solo decoracion: si graficos.js no carga, la pagina funciona igual y sin
// iconos. Los iconos son aria-hidden; el texto sigue siempre al lado.

function hayGraficos() {
  return typeof Graficos !== "undefined";
}

function icono(nombre) {
  return hayGraficos() && nombre ? Graficos.sprite(nombre) : null;
}

function agregarIcono(contenedor, nombre) {
  const elemento = icono(nombre);
  if (elemento) {
    contenedor.appendChild(elemento);
  }
}

function anteponerIcono(contenedor, nombre) {
  const elemento = icono(nombre);
  if (elemento) {
    contenedor.insertBefore(elemento, contenedor.firstChild);
  }
}

function iconoDeSeveridad(severidad) {
  return hayGraficos() ? Graficos.spriteDeSeveridad(severidad) : null;
}

function iconoDeEstado(estado) {
  return hayGraficos() ? Graficos.spriteDeEstado(estado) : null;
}

function esAlertaActiva(severidad, estado) {
  return hayGraficos() && Graficos.esAlertaActiva(severidad, estado);
}

function $(id) {
  return document.getElementById(id);
}

// Nodo de texto seguro: nunca se asigna HTML.
function nodo(tag, clase, texto) {
  const elemento = document.createElement(tag);
  if (clase) {
    elemento.className = clase;
  }
  if (texto !== undefined && texto !== null) {
    elemento.textContent = String(texto);
  }
  return elemento;
}

function mensaje(texto, esError) {
  const zona = $("mensaje");
  zona.textContent = texto || "";
  zona.className = esError ? "mensaje error" : "mensaje";
}

async function cargarConfig() {
  const respuesta = await fetch("config.json", { cache: "no-store" });
  if (!respuesta.ok) {
    throw new Error("config.json no disponible");
  }
  const config = await respuesta.json();
  apiBase = String(config.api_base_url || "");
  if (!apiBase) {
    throw new Error("config.json sin api_base_url");
  }
}

// Llamada a la API. El token solo se envia en peticiones que lo necesitan
// (POST): nunca viaja en la URL.
async function api(ruta, opciones) {
  const opcionesApi = opciones || {};
  const metodo = opcionesApi.metodo || "GET";
  const cabeceras = { Accept: "application/json" };
  if (opcionesApi.cuerpo !== undefined) {
    cabeceras["Content-Type"] = "application/json";
  }
  if (adminToken && metodo !== "GET") {
    cabeceras["x-admin-token"] = adminToken;
  }
  const respuesta = await fetch(apiBase + ruta, {
    method: metodo,
    headers: cabeceras,
    body:
      opcionesApi.cuerpo === undefined
        ? undefined
        : JSON.stringify(opcionesApi.cuerpo),
  });
  let datos = {};
  try {
    datos = await respuesta.json();
  } catch (error) {
    datos = {};
  }
  if (!respuesta.ok) {
    throw new Error(String(datos.error || "Error de la API"));
  }
  return datos;
}

// --- Crear incidente ---------------------------------------------------------

async function crearIncidente(scenarioId) {
  const cuerpo = {};
  const recurso = $("recurso").value.trim();
  if (recurso) {
    if (!adminToken) {
      mensaje("El recurso concreto requiere el modo admin activo", true);
      return;
    }
    const parametro = PARAMETRO_RECURSO[scenarioId];
    if (!parametro) {
      mensaje("Este escenario no admite un recurso concreto", true);
      return;
    }
    cuerpo.params = {};
    cuerpo.params[parametro] = recurso;
  }
  mensaje("Creando incidente...");
  try {
    const incidente = await api("/api/demo/" + encodeURIComponent(scenarioId), {
      metodo: "POST",
      cuerpo: cuerpo,
    });
    mensaje("Incidente " + String(incidente.id) + " creado");
    await cargarLista();
    await abrirDetalle(incidente.id);
  } catch (error) {
    mensaje(error.message, true);
  }
}

// --- Lista de incidentes -----------------------------------------------------

async function cargarLista() {
  const datos = await api("/api/incidents");
  const lista = $("lista");
  lista.textContent = "";
  const incidentes = Array.isArray(datos.incidents) ? datos.incidents : [];
  if (hayGraficos()) {
    Graficos.pintarContadores($("contadores"), incidentes);
  }
  if (!incidentes.length) {
    lista.appendChild(nodo("li", "vacio", "Sin incidentes todavia"));
    return;
  }
  for (const incidente of incidentes) {
    const item = nodo("li");
    const boton = nodo("button", "incidente");
    boton.type = "button";
    boton.appendChild(nodo("span", "clave", String(incidente.id)));
    boton.appendChild(nodo("span", "estado", String(incidente.status)));
    boton.appendChild(etiquetaOrigen(incidente.source));
    anteponerIcono(boton.querySelector(".estado"), iconoDeEstado(incidente.status));
    boton.appendChild(nodo("span", "escenario", String(incidente.scenario)));
    const reporte = incidente.report || {};
    if (reporte.severity) {
      if (esAlertaActiva(reporte.severity, incidente.status)) {
        boton.classList.add("alerta-alta");
      }
      const grupo = nodo("span", "grupo-icono");
      agregarIcono(grupo, iconoDeSeveridad(reporte.severity));
      boton.appendChild(grupo);
      grupo.appendChild(
        nodo("span", "severidad severidad-" + String(reporte.severity).toLowerCase(), String(reporte.severity))
      );
    }
    boton.addEventListener("click", function () {
      abrirDetalle(incidente.id).then(function (abierto) {
        if (abierto) {
          llevarAlDetalle();
        }
      });
    });
    item.appendChild(boton);
    lista.appendChild(item);
  }
}

// --- Detalle -----------------------------------------------------------------

function agregarCampo(contenedor, etiqueta, valor) {
  const fila = nodo("div", "campo");
  fila.appendChild(nodo("span", "etiqueta", etiqueta));
  fila.appendChild(nodo("span", "valor", valor));
  contenedor.appendChild(fila);
  return fila;
}

// Enlace a la tecnica MITRE: solo https y nunca interpretando el valor como
// HTML (textContent + comprobacion del esquema).
function agregarMitre(contenedor, mitre) {
  if (!mitre || !mitre.id) {
    return;
  }
  const texto = String(mitre.id) + (mitre.name ? " · " + String(mitre.name) : "");
  const fila = nodo("div", "campo");
  fila.appendChild(nodo("span", "etiqueta", "Tecnica MITRE"));
  if (typeof mitre.url === "string" && mitre.url.indexOf("https://") === 0) {
    const enlace = nodo("a", "enlace", texto);
    enlace.href = mitre.url;
    enlace.target = "_blank";
    enlace.rel = "noopener noreferrer";
    fila.appendChild(enlace);
  } else {
    fila.appendChild(nodo("span", "valor", texto));
  }
  contenedor.appendChild(fila);
}

function agregarAuditoria(contenedor, auditoria) {
  contenedor.appendChild(nodo("h3", null, "Auditoria"));
  const lista = nodo("ul", "auditoria");
  if (!auditoria.length) {
    lista.appendChild(nodo("li", "vacio", "Sin entradas"));
  }
  for (const entrada of auditoria) {
    // Todo el texto de la entrada es dato: se compone y se asigna como texto.
    let texto = [
      entrada.at,
      entrada.action,
      entrada.result,
      entrada.by,
      entrada.mode,
    ]
      .filter(function (parte) {
        return parte;
      })
      .join(" · ");
    if (entrada.reason) {
      texto += " · " + String(entrada.reason);
    }
    if (entrada.note) {
      texto += " · " + String(entrada.note);
    }
    const linea = nodo("li", null, texto);
    anteponerIcono(linea, iconoDeEstado(entrada.result));
    lista.appendChild(linea);
  }
  contenedor.appendChild(lista);
}

function agregarAcciones(contenedor, incidente) {
  const acciones = nodo("div", "acciones");
  const analizado = incidente.status === "ANALYZED";

  const aprobar = nodo("button", "accion", "Aprobar (simulado)");
  aprobar.type = "button";
  aprobar.disabled = !analizado;
  aprobar.addEventListener("click", function () {
    decidir("approve", { mode: "simulated" });
  });
  acciones.appendChild(aprobar);

  const rechazar = nodo("button", "accion", "Rechazar");
  rechazar.type = "button";
  rechazar.disabled = !analizado;
  rechazar.addEventListener("click", function () {
    decidir("reject", {});
  });
  acciones.appendChild(rechazar);

  // Aprobar en real: solo con token en memoria (modo admin).
  if (analizado && adminToken) {
    const real = nodo("button", "accion real", "Aprobar en real");
    real.type = "button";
    real.addEventListener("click", function () {
      decidir("approve", { mode: "real" });
    });
    acciones.appendChild(real);
  }

  // Presentacion: si no se puede decidir, se explica junto a los botones.
  // La region se inserta vacia y se rellena en el siguiente fotograma para
  // que los lectores de pantalla la anuncien.
  if (!analizado && hayGraficos()) {
    const nota = nodo("p", "nota-decision");
    nota.setAttribute("aria-live", "polite");
    acciones.appendChild(nota);
    const texto = Graficos.notaSinDecision(incidente.status);
    window.requestAnimationFrame(function () {
      nota.textContent = texto;
    });
  }

  contenedor.appendChild(acciones);
}

function renderDetalle(incidente) {
  const contenedor = $("detalle");
  contenedor.textContent = "";
  const tituloDetalle = nodo("h3", "detalle-titulo", "Incidente " + String(incidente.id));
  tituloDetalle.tabIndex = -1;
  contenedor.appendChild(tituloDetalle);
  const filaEstado = agregarCampo(contenedor, "Estado", String(incidente.status));
  anteponerIcono(filaEstado.lastChild, iconoDeEstado(incidente.status));
  agregarCampo(contenedor, "Escenario", String(incidente.scenario));
  const filaOrigen = nodo("div", "campo");
  filaOrigen.appendChild(nodo("span", "etiqueta", "Origen"));
  filaOrigen.appendChild(etiquetaOrigen(incidente.source));
  contenedor.appendChild(filaOrigen);
  agregarCampo(contenedor, "Creado", String(incidente.created_at));

  const evento = incidente.event || {};
  agregarCampo(contenedor, "Evento", String(evento.name || ""));
  agregarCampo(contenedor, "Hora del evento", String(evento.time || "Desconocida"));
  agregarCampo(contenedor, "Actor", String(evento.actor_name || ""));
  agregarCampo(contenedor, "IP (enmascarada)", String(evento.source_ip_masked || ""));

  // Recurso concreto del incidente, en solo lectura.
  const params = evento.params || {};
  const recurso = params.group_id || params.bucket || params.user_name;
  if (recurso) {
    agregarCampo(contenedor, "Recurso", String(recurso));
  }

  const reporte = incidente.report;
  contenedor.classList.toggle(
    "alerta-alta",
    Boolean(reporte && esAlertaActiva(reporte.severity, incidente.status))
  );
  if (reporte && reporte.severity) {
    const titulo = nodo("h3", null, "Informe");
    anteponerIcono(titulo, "robot");
    titulo.appendChild(nodo("span", "nota-bedrock", "analisis con Bedrock"));
    contenedor.appendChild(titulo);
    const filaSeveridad = agregarCampo(contenedor, "Severidad", String(reporte.severity));
    anteponerIcono(filaSeveridad.lastChild, iconoDeSeveridad(reporte.severity));
    agregarCampo(contenedor, "Resumen", String(reporte.summary || ""));
    const filaPuntuacion = agregarCampo(contenedor, "Puntuacion", String(reporte.score));
    if (hayGraficos()) {
      filaPuntuacion.appendChild(Graficos.barraVida(reporte.score, reporte.severity));
    }
    agregarMitre(contenedor, reporte.mitre);
    const remediacion = reporte.remediation || {};
    if (remediacion.command) {
      agregarCampo(contenedor, "Remediacion propuesta", String(remediacion.command));
      agregarCampo(
        contenedor,
        "Modos de remediacion",
        (remediacion.modes || []).join(", ")
      );
    }
  } else if (reporte && reporte.error) {
    agregarCampo(contenedor, "Analisis", String(reporte.error));
  } else {
    agregarCampo(contenedor, "Analisis", "Pendiente");
  }

  const decision = incidente.decision;
  if (decision) {
    agregarCampo(
      contenedor,
      "Decision",
      [decision.by, decision.mode, decision.at, decision.note]
        .filter(function (parte) {
          return parte;
        })
        .join(" · ")
    );
  }

  agregarAcciones(contenedor, incidente);
  agregarAuditoria(contenedor, Array.isArray(incidente.audit) ? incidente.audit : []);
}

async function abrirDetalle(id) {
  try {
    const incidente = await api("/api/incidents/" + encodeURIComponent(id));
    incidenteActual = incidente;
    renderDetalle(incidente);
    return true;
  } catch (error) {
    mensaje(error.message, true);
    return false;
  }
}

// --- Desplazamiento al detalle (solo presentacion) ----------------------------

function enfocarTituloDetalle() {
  const titulo = $("detalle").querySelector(".detalle-titulo");
  if (titulo) {
    titulo.focus({ preventScroll: true });
  }
}

// Lleva la vista al detalle recien abierto (en movil esta debajo del listado)
// y mueve el foco a su titulo. Si el titulo ya se ve, no desplaza.
function llevarAlDetalle() {
  const panel = $("detalle");
  const titulo = panel.querySelector(".detalle-titulo");
  if (!titulo) {
    return;
  }
  const reducir = Boolean(
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
  const margen = parseFloat(window.getComputedStyle(panel).scrollMarginTop) || 0;
  const plan = hayGraficos()
    ? Graficos.planDesplazamiento(titulo.getBoundingClientRect(), window.innerHeight, margen, reducir)
    : { block: "start", behavior: reducir ? "auto" : "smooth" };
  if (plan) {
    panel.scrollIntoView(plan);
  }
  enfocarTituloDetalle();
}

// --- Decisiones --------------------------------------------------------------

async function decidir(accion, cuerpo) {
  if (!incidenteActual) {
    return;
  }
  if (cuerpo.mode === "real" && !adminToken) {
    mensaje("Activa el modo admin para aprobar en real", true);
    return;
  }
  mensaje("Enviando decision...");
  // Presentacion: si el foco estaba en el detalle (el boton pulsado), vuelve a
  // su titulo tras repintarlo, sin desplazar la vista.
  const focoEnDetalle = $("detalle").contains(document.activeElement);
  try {
    await api(
      "/api/incidents/" + encodeURIComponent(incidenteActual.id) + "/" + accion,
      { metodo: "POST", cuerpo: cuerpo }
    );
    mensaje("Decision registrada");
    await abrirDetalle(incidenteActual.id);
    if (focoEnDetalle) {
      enfocarTituloDetalle();
    }
    await cargarLista();
  } catch (error) {
    mensaje(error.message, true);
  }
}

// --- Modo admin ---------------------------------------------------------------
// El token solo se guarda en esta variable (memoria del proceso): el campo se
// vacia en cuanto se activa y jamas se escribe en almacenamiento ni en la URL.

function activarAdmin() {
  const valor = $("token").value;
  if (!valor) {
    mensaje("Pega el token para activar el modo admin", true);
    return;
  }
  adminToken = valor;
  $("token").value = "";
  $("recurso").disabled = false;
  $("token-estado").textContent = "Modo admin activo (solo en memoria)";
  $("token-activar").textContent = "Desactivar modo admin";
  mensaje("Modo admin activo");
}

function desactivarAdmin() {
  adminToken = "";
  $("recurso").disabled = true;
  $("recurso").value = "";
  $("token").value = "";
  $("token-estado").textContent = "";
  $("token-activar").textContent = "Activar modo admin";
  mensaje("Modo admin desactivado");
}

// --- Arranque -----------------------------------------------------------------

document.addEventListener("DOMContentLoaded", function () {
  const botones = document.querySelectorAll(".escenario");
  for (const boton of botones) {
    boton.addEventListener("click", function () {
      crearIncidente(boton.dataset.scenario);
    });
  }
  $("token-activar").addEventListener("click", function () {
    if (adminToken) {
      desactivarAdmin();
    } else {
      activarAdmin();
    }
  });
  $("refrescar").addEventListener("click", function () {
    cargarLista().catch(function (error) {
      mensaje(error.message, true);
    });
  });

  cargarConfig()
    .then(function () {
      return cargarLista();
    })
    .catch(function (error) {
      mensaje("No se pudo cargar la pagina: " + error.message, true);
    });
});
