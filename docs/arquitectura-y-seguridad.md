# Arquitectura Técnica, Seguridad y Registro de Cambios

## 1. Arquitectura de módulos (`src/` — 44 módulos ES)

- **Núcleo común y validación:**
  - `src/core/common/limits.js`, `errors.js`, `result.js`
  - `src/core/validators/input-validators.js`
- **Seguridad y JSON seguro:**
  - `src/infrastructure/json/safe-json.js` (único módulo que invoca `fetch` para JSON estático local, con `AbortController`, control de `Content-Length` y lectura por chunks).
  - `src/core/security/secret-redactor.js`
- **Modelo Intermedio (IR v1.0.0):**
  - `src/core/ir/ir-schema.js`, `ir-value.js`, `ir-validator.js`, `ir-migrator.js`
- **Normalizador y Análisis controlado:**
  - `src/core/normalizer/ir-normalizer.js`
  - `src/core/parser/parser-engine.js`
  - `src/core/parser/adapters/cisco-ios-adapter.js`
  - `src/core/parser/adapters/mikrotik-ros-adapter.js`
  - `src/core/importer/config-importer.js`
- **Capacidades y Generación controlada:**
  - `src/core/capabilities/capability-loader.js`, `capability-registry.js`
  - `src/core/generation/generation-gate.js`
  - `src/core/generators/generator-common.js`, `generator-engine.js`, `cisco-ios-generator.js`, `mikrotik-ros-generator.js`
  - `src/core/builder/config-builder.js`
- **Auditoría determinista:**
  - `src/core/audit/rule-registry.js`, `rule-engine.js`, `audit-engine.js`
  - `src/core/audit/rules/cisco-ios-rules.js`, `mikrotik-ros-rules.js`
- **Comparador IR:**
  - `src/core/comparator/difference-engine.js`, `change-classifier.js`, `comparison-report-builder.js`, `ir-comparator.js`
- **Infraestructura e Interfaz Gráfica:**
  - `src/infrastructure/storage/local-persistence.js`
  - `src/infrastructure/export/file-exporter.js`
  - `src/ui/state/session-store.js`, `utils/dom-helpers.js`, `app-controller.js`, `main.js`
  - `src/ui/views/*` (`dashboard-view.js`, `builder-view.js`, `importer-view.js`, `audit-view.js`, `comparator-view.js`, `settings-help-view.js`)

La auditoría de grafo confirma **`0` dependencias circulares** y **`0` imports rotos**.

---

## 2. Política de seguridad y alcance de `SecretRedactor`

- **Patrones cubiertos:**
  - Directivas Cisco IOS: `enable secret/password`, `enable algorithm-type {md5|scrypt|sha256} secret`, `username ... secret/password`, `snmp-server community`, `snmp-server user ... auth/priv`, `radius-server`/`tacacs-server` `host ... key`, `ntp authentication-key`, `key-string`.
  - Parámetros RouterOS y clave/valor: `password=`, `secret=`, `passphrase=`, `api-key=`, `auth-token=`, `psk=`, valores entrecomillados con espacios.
  - Tokens y bloques estructurados: `Bearer <token>`, `ghp_/gho_/github_pat_`, `AKIA...`, `sk_live_/sk_test_`, `xox...`, `AIza...`, credenciales embebidas en URL (`scheme://user:pass@host`) y bloques completos PEM (`-----BEGIN ... PRIVATE KEY-----` hasta `END`).
- **Límites explícitos de detección:** `SecretRedactor` es determinista basado en patrones conocidos; no puede garantizar la detección de secretos sin etiquetas estándar dentro de banners libres o formatos propietarios inéditos. Por ello se adjunta siempre `SECRET_DETECTION_DISCLAIMER` en importaciones y exportaciones.
- **Protección de memoria, DOM y almacenamiento:** uso exclusivo de `createElement`/`textContent`, rechazo estricto de `__proto__`/`constructor`/`prototype`, ausencia de `sessionStorage`, `localStorage` restringido al tema visual bajo consentimiento, y limpieza explícita de `ObjectURL` tras descargas.

---

## 3. Registro de cambios por fases

- **Fase 1:** Diseño técnico, arquitectura de contratos, IR v1.0.0, límites provisionales y plan de pruebas.
- **Fase 2:** Implementación y estabilización de núcleo (`SafeJSON`, `IR`, `IRValidator`, `IRMigrator`, `SecretRedactor`, `IRNormalizer`, `ConfigBuilder`, `ParserEngine`) con 68 pruebas aprobadas.
- **Fase 3:** Investigación oficial y matrices (`cisco-ios-15.json`, `mikrotik-ros-7.json`), `CapabilityLoader`, `CapabilityRegistry`, `GenerationGate` y generadores tipados Cisco/MikroTik validados exhaustivamente con fixtures sintéticos (conservando bloqueo real en producción).
- **Fase 4:** Motor de auditoría (`RuleRegistry`, `RuleEngine`, `AuditEngine`) y reglas iniciales Cisco IOS 15.x / MikroTik RouterOS 7.x (`97/97` pruebas).
- **Fase 5:** Adaptadores separados Cisco IOS y RouterOS (`/export`, `\`), importador local (`ConfigImporter`, `Blob`/`File`, JSON IR) e integración con auditoría (`110/110` pruebas).
- **Fase 6:** Comparador IR (`DifferenceEngine`, `ChangeClassifier`, `ComparisonReportBuilder`, `IRComparator`) con detección de cambios de seguridad y preservación de incertidumbre (`117/117` pruebas).
- **Fase 7:** Interfaz gráfica completa en 6 módulos, modo oscuro/claro, diseño responsive y accesibilidad (`121/121` pruebas).
- **Fase 8:** Consolidación de exportaciones JSON/TXT reimportables, revisión E2E de seguridad, medición empírica de rendimiento en Chrome y Firefox, y validación en subdirectorio estático (`123/123` pruebas).
- **Fase 9:** Auditoría integral de arquitectura (0 ciclos, 0 imports rotos), pruebas E2E de los 18 flujos de aceptación (`124/124` pruebas en Chrome, Firefox y subdirectorio GitHub Pages) y documentación final de versión 1.0.
