# NETCONFIG AUDITOR — Fase 8: Consolidación, Exportación, Seguridad y Rendimiento

## 1. Alcance y estado general

- **Versión de esquema IR:** `1.0.0`
- **Arquitectura:** 100 % cliente en navegador (`HTML5`, `CSS3`, `JavaScript ES Modules`, `JSON` estático). Sin backend, bases de datos, frameworks, CDN, dependencias externas, Python ni Node.js.
- **Estado de capacidades de producción:** `22` capacidades documentadas (`12` en Cisco IOS 15.x, `10` en MikroTik RouterOS 7.x) y **`0` capacidades en estado `verified`**. Por diseño estricto, `GenerationGate` mantiene bloqueada la generación CLI automática y el sistema nunca promueve capacidades `provisional`/`unknown` ni habilita ejecución remota en equipos.

---

## 2. Exportaciones consolidadas y formatos

Todas las exportaciones se centralizan en `src/infrastructure/export/file-exporter.js`:

1. **Documentos IR (`JSON`):**
   - Función: `exportIrDocumentControlled(irDocument, options)`.
   - Validación previa con `validateIrDocument`, redacción profunda con `inspectAndRedactJson`, nombre determinista `netconfig-ir-<vendor>-<irId>.json`.
   - Conserva `irSchemaVersion`, `sourceMetadata` (`targetProfile`, `createdAt`, `completeness`, `inputOrigin`, `secretsRedactedCount`), `sections` (incluyendo `knowledgeState: present|null|unknown`, `redaction`, `provenance`) y `unrecognizedLines`, permitiendo reimportación directa mediante `importJsonIrText()`.
2. **Informes de Auditoría (`JSON` y `TXT`):**
   - Funciones: `prepareAuditJsonExport(auditReport)` y `formatAuditReportAsText(auditReport)`.
   - Nombres de archivo: `netconfig-audit-<vendor>-<irId>.json` / `.txt`.
   - Incluyen `exportSchemaVersion`, `exportedAt`, fabricante/SO/versión, completitud (`partial`/`truncated`), conteos de verificación (`verifiedCapabilitiesCount: 0` frente a provisionales/desconocidas), `integrityWarnings`, y por hallazgo: `ruleId`, `severity`, `status`, `observedState`, `diagnosticKind`, `capabilityStatus`, `capabilityVerified`, evidencia sanitizada, procedencia (`sourceType:sourceRef`), referencias documentales, justificación y recomendación.
3. **Informes de Comparación IR (`JSON` y `TXT`):**
   - Funciones: `prepareComparisonJsonExport(comparisonReport)` y `formatComparisonReportAsText(comparisonReport)`.
   - Nombres de archivo: `netconfig-compare-<vendor>-<baseId>-vs-<targetId>.json` / `.txt`.
   - Incluyen `exportedAt`, metadatos Base/Destino, `auditComparison` (`failDelta`), `unrecognizedLinesComparison`, `integrityWarnings` y detalle completo de cambios `added`, `removed`, `modified`, `unchanged` y `not-comparable` (con `certainty`, `equalityConfirmed`, `secretEqualityVerified`, `securityImpact`, `securityDirection` y procedencia).
4. **Manejo de errores y liberación de recursos:**
   - Cadenas JSON de exportación parseadas con `parseSafeJson` (protección contra JSON malformado, profundidad `> 32` y prototype pollution).
   - Validación de tamaño máximo (`OPERATIONAL_LIMITS.JSON_IR_MAX_BYTES = 2.097.152` bytes) y nombres seguros.
   - Seguimiento de `ObjectURL` activas (`pendingObjectUrls`) con revocación diferida (`OBJECT_URL_REVOKE_DELAY_MS = 30.000` ms) y liberación explícita inmediata mediante `revokeAllPendingExportUrls()`.

---

## 3. Política de redacción y seguridad extremo a extremo

- **Defensa en profundidad:** `SecretRedactor` (`inspectAndRedactText`, `inspectAndRedactJson`) actúa en importación CLI/JSON, adaptadores (`ParserEngine`), normalización (`Normalizer`), auditoría (`AuditEngine`), comparación (`IRComparator`), visualización DOM y exportación (`FileExporter`).
- **Aislamiento de secretos comparados y auditados:** la redacción reemplaza literales por `value: null`, `redaction.isRedacted: true` y marcador `[REDACTED]` en trazas/extractos. La comparación de nodos redactados nunca iguala secretos en claro (`secretEqualityVerified: false`), ni convierte redacción o `unknown`/`null` en confirmación de cumplimiento o igualdad.
- **Seguridad DOM y almacenamiento:**
  - `src/` no utiliza `innerHTML`, `outerHTML`, `eval`, `new Function` ni `document.write`; toda construcción visual emplea `document.createElement` y `textContent`.
  - No se utiliza `sessionStorage`, no existen `console.log`/`error` exponiendo entradas ni rutas en URL.
  - `localStorage` permanece desactivado por defecto y bajo consentimiento explícito almacena únicamente preferencia de tema (`dark` | `light`), esquema y bandera de consentimiento (`<= 4.096` bytes).
  - Los enlaces externos documentales (`docReferences`) se filtran estrictamente a esquema `https://` con `rel="noopener noreferrer"`.

---

## 4. Límites operativos y mediciones reales de rendimiento

Se mantienen los límites seguros establecidos en `src/core/common/limits.js` (sin incrementos arbitrarios):

| Parámetro | Límite configurado | Comportamiento observado ante exceso |
| --- | --- | --- |
| Tamaño CLI (`CLI_MAX_BYTES`) | `1.048.576` bytes (`1 MiB`) | Rechazo inmediato `NCA_SIZE_LIMIT_EXCEEDED` |
| Líneas CLI (`CLI_MAX_LINES`) | `20.000` líneas | Rechazo inmediato `NCA_LINE_COUNT_EXCEEDED` |
| Longitud de línea (`CLI_MAX_LINE_LENGTH`) | `4.096` caracteres | Rechazo por línea `NCA_LINE_LENGTH_EXCEEDED` |
| Tamaño JSON (`JSON_IR_MAX_BYTES`) | `2.097.152` bytes (`2 MiB`) | Rechazo previo o incremental `NCA_SIZE_LIMIT_EXCEEDED` |
| Profundidad JSON (`JSON_MAX_DEPTH`) | `32` niveles | Rechazo controlado `NCA_JSON_DEPTH_EXCEEDED` |
| Timeout fetch estático (`JSON_FETCH_TIMEOUT_MS`) | `5.000` ms | Cancelación con `AbortController` (`NCA_JSON_FETCH_TIMEOUT`) |
| Retardo revocación `ObjectURL` | `30.000` ms (`revokeAllPendingExportUrls` disponible) | Revocación diferida y limpieza explícita al desmontar |

### Mediciones reales registradas en navegador (`tests/integration/phase8-consolidation.test.js`)

| Escenario medido (`performance.now()`) | Volumen | Google Chrome (headless) | Mozilla Firefox (headless) |
| --- | --- | --- | --- |
| Importación + Auditoría CLI pequeña | `19` líneas | `11.9 ms` | `6 ms` |
| Importación + Auditoría CLI mediana | `2.509` líneas | `79.4 ms` | `58 ms` |
| Importación + Auditoría CLI cercana al límite | `18.009` líneas (`1.033.069` bytes) | `471.9 ms` | `409 ms` |
| Comparación + Auditoría (mediana vs cercana al límite) | `2.509` vs `18.009` líneas | `248.3 ms` | `293 ms` |
| 20 ciclos completos (Importar + Auditar + Exportar + Revocar URLs) | `20` ciclos | `156.5 ms` | `177 ms` |

---

## 5. Compatibilidad comprobada

- **Google Chrome (headless CDP):** `123 / 123` pruebas unitarias, integrales y UI aprobadas (`0` fallidas, `0` pendientes). Interfaz real (`index.html`) validada en escritorio (`1440x900`) y móvil (`390x844`) con cambio de tema claro/oscuro y carga de `22` capacidades.
- **Mozilla Firefox (headless WebDriver BiDi):** `123 / 123` pruebas aprobadas (`0` fallidas, `0` pendientes). Interfaz real (`index.html`) validada en escritorio (`1440x900`) y móvil (`390x844`) con menú móvil, tema y carga de `22` capacidades.
- **Microsoft Edge:** no instalado en el entorno de ejecución (`Edge=NOT_FOUND`), por lo que no se declara compatibilidad verificada en Edge sin prueba directa.

---

## 6. Ejecución local y preparación para hosting estático (GitHub Pages)

- **Ejecución local recomendada:** abrir la carpeta raíz mediante un servidor HTTP estático permitido por `AGENTS.md` (por ejemplo, Visual Studio Code + Live Server) y acceder a `index.html` o `tests/runner.html`.
- **Hosting estático y subdirectorio (GitHub Pages):**
  - Todas las referencias en `index.html`, `src/` y `tests/` utilizan rutas relativas (`./src/...`, `./data/capabilities/...`, `../data/capabilities/...`) y ES Modules estándar sin dependencias de rutas locales de Windows ni servicios backend.
  - Verificado mediante servidor HTTP estático sirviendo bajo el subdirectorio simulado `/NETCONFIG-AUDITOR/index.html` en Chrome (`22` capacidades cargadas, `0` verificadas, `hasErr: false`).

---

## 7. Limitaciones conocidas y deuda técnica

- **Capacidades sin verificar (`0/22`):** la generación CLI automática permanece estrictamente bloqueada en `GenerationGate` y ningún hallazgo de auditoría marca cumplimiento positivo verificado hasta contar con pruebas reproducibles contra hardware/imágenes reales.
- **Redacción basada en patrones:** el alcance best-effort de `SecretRedactor` depende de patrones sintácticos conocidos; credenciales atípicas en comentarios no estándar pueden requerir revisión manual adicional.
- **Compatibilidad Microsoft Edge:** pendiente de validación directa en un entorno con Edge disponible.
- **Límites operativos:** aunque las mediciones reales en Chrome y Firefox confirman tiempos holgados bajo `1 MiB` / `20.000` líneas, `PROVISIONAL_LIMITS_META` mantiene sus indicadores originales para preservar compatibilidad con el contrato de pruebas de Fase 2.
