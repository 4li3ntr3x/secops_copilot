# Contrato de la API

Una unica Lambda `api` con Function URL (CORS abierto en el MVP). Todas las respuestas son JSON. Errores: `{"error": "mensaje fijo"}` con 400, 403, 404, 405 o 502.

| Metodo y ruta | Acceso | Descripcion |
|---|---|---|
| GET /api/health | publico | `{"ok": true}` |
| GET /api/incidents | publico | Lista (max. 50), mas nuevos primero |
| GET /api/incidents/{id} | publico | Detalle con informe, decision y auditoria |
| POST /api/demo/{scenario_id} | publico | Crea un incidente desde un escenario sintetico y lanza el analisis (cacheado por escenario) |
| POST /api/incidents/{id}/approve | publico (simulada) / token (real) | Cuerpo `{"mode": "simulated" o "real", "note": "..."}` |
| POST /api/incidents/{id}/reject | publico | Cuerpo `{"note": "..."}` |

`mode: real` exige la cabecera `x-admin-token` y recursos con `secops-lab=true`; si no, 403.

## Objeto incidente

```json
{
  "id": "string",
  "status": "ANALYZED",
  "scenario": "sg-ssh-abierto",
  "source": "cloudtrail o demo",
  "created_at": "2026-12-12T00:00:00Z",
  "event": {"name": "", "time": "", "region": "", "actor_type": "", "actor_name": "",
            "source_ip_masked": "", "client": "", "params": {}},
  "report": {"severity": "HIGH", "summary": "", "score": 0,
             "mitre": {"id": "T1133", "name": "", "url": ""},
             "remediation": {"command": "", "modes": ["simulated", "real"]},
             "model_id": "", "usage": {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0}},
  "decision": null,
  "audit": []
}
```

`decision`, una vez decidida: `{"by": "demo o admin", "at": "", "mode": "", "note": ""}`.

El `event.time` de un incidente creado por la API es la hora actual (UTC), no
la fecha fija del fichero de escenarios.

Si el analisis falla, `status` es `FAILED` y el informe es
`{"error": "No se pudo completar el analisis"}`: un mensaje generico, el detalle
solo va a los logs. En un analisis cacheado por escenario, `usage` es cero
(hubo una unica llamada al modelo).
