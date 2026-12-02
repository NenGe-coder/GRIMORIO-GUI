# GRIMORIO GUI — NENGEBIT:TELECOM

> **Identidad oficial:** GRIMORIO GUI es el nombre definitivo del producto desarrollado por **NENGEBIT:TELECOM**.

Aplicación web cliente determinista en estética **Liquid Glass** para construir, importar, generar (bajo verificación estricta), comparar y auditar configuraciones de red **Cisco IOS 15.x** y **MikroTik RouterOS 7.x**, priorizando exactitud técnica, trazabilidad, seguridad y transparencia sobre limitaciones.

---

## Características principales y matriz de funcionalidades

| Módulo / Capacidad | Estado actual | Detalles clave |
| --- | --- | --- |
| **Modelo Intermedio IR (`1.0.0`)** | Implementado | Separa `present`, `null` (negación explícita) y `unknown`; preserva procedencia y migración controlada (`0.1.0` -> `0.2.0` -> `1.0.0`). |
| **SecretRedactor** | Implementado | Redacción determinista basada en patrones en CLI, JSON, metadatos, trazas, auditorías, comparaciones, UI y exportaciones. |
| **Constructor Guiado IR** | Implementado | Formularios dinámicos Cisco IOS 15.x y MikroTik RouterOS 7.x sin asumir valores por defecto cuando un campo es `unknown`. |
| **Matriz de Capacidades y GenerationGate** | Implementado | `22` capacidades cargadas desde JSON estático (`12` Cisco, `10` MikroTik); **`0` verificadas**. Bloqueo estricto de generación CLI real en producción. |
| **Generadores Cisco IOS / RouterOS** | Implementado (bloqueado sin evidencia) | Funciones tipadas y validadas probadas con fixtures sintéticos en pruebas; bloqueadas contra las matrices actuales (`0` verificadas). |
| **Importador Local y Adaptadores** | Implementado | Lectura local `File`/`Blob`, CLI y JSON IR con límites operativos; adaptadores separados Cisco IOS 15.x y RouterOS 7.x preservando `unrecognizedLines`. |
| **Motor de Auditoría Estática** | Implementado | Reglas deterministas con estados `fail`, `not-evaluable` (`unknown`/`not-verifiable`), `not-applicable` y `pass` (requiere capacidad verificada). |
| **Comparador IR** | Implementado | Detección de `added`, `removed`, `modified`, `unchanged` y `not-comparable`; clasificación de riesgo/dirección y correlación con `AuditEngine`. |
| **Interfaz Web Cliente** | Implementado | Dashboard, Constructor, Importador, Auditoría, Comparador, Configuración y Ayuda; responsive (escritorio/móvil), tema oscuro/claro y accesible por teclado. |
| **Exportaciones JSON y TXT** | Implementado | IR JSON reimportable, Auditoría JSON/TXT y Comparación JSON/TXT con redacción previa y liberación automática de `ObjectURL`. |

---

## Stack tecnológico y restricciones

- **Tecnologías usadas:** HTML5, CSS3, JavaScript puro (ES Modules nativos), JSON estático y Web APIs nativas (`Fetch API`, `Blob`, `URL.createObjectURL`, `localStorage` opcional bajo consentimiento).
- **Tecnologías prohibidas (ausentes):** sin Node.js, npm, npx, Python, backend, bases de datos, frameworks, librerías externas ni CDN.
- **Alcance de red:** no se conecta a equipos de red, no ejecuta comandos remotamente ni transmite configuraciones a servicios externos.

---

## Ejecución local

La aplicación requiere servirse mediante un servidor HTTP estático (no usar `file://` debido a las políticas CORS de ES Modules y `fetch`):

1. Abrir la carpeta raíz del proyecto en **Visual Studio Code**.
2. Iniciar la extensión **Live Server** (u otro servidor HTTP estático permitido por `AGENTS.md`).
3. Abrir en navegador compatible:
   - Aplicación principal: `http://127.0.0.1:<puerto>/index.html`
   - Suite completa de pruebas en navegador: `http://127.0.0.1:<puerto>/tests/runner.html`

---

## Publicación en GitHub Pages

1. Subir el contenido de la raíz del proyecto (`index.html`, `src/`, `data/`, `docs/`, `tests/`) a la rama configurada para GitHub Pages (por ejemplo `main`, raíz `/`).
2. En **Settings -> Pages** del repositorio, seleccionar **Deploy from a branch** -> rama `main` -> `/ (root)`.
3. Todas las rutas están configuradas de forma relativa (`./src/...`, `./data/capabilities/...`), las rutas relativas permiten servir el proyecto desde la raíz o desde un subdirectorio.

---

## Política de seguridad y secretos

- Toda entrada pasa por límites operativos (`1 MiB` / `20.000` líneas / `4.096` caracteres por línea en CLI; `2 MiB` / `32` niveles en JSON) y rechazo de prototype pollution (`__proto__`, `constructor`, `prototype`).
- `SecretRedactor` redacta contraseñas, hashes en comandos `enable`/`username`, comunidades SNMP, claves compartidas RADIUS/TACACS+, tokens (`Bearer`, `ghp_`, `AKIA`, etc.) y bloques PEM antes de almacenar o renderizar en IR/UI/exportaciones.
- **Limitación declarada:** la detección basada en patrones es de mejor esfuerzo (`best-effort`); no garantiza detectar secretos con formatos propietarios o atípicos fuera de patrón. Los nodos redactados nunca se comparan en texto claro (`secretEqualityVerified: false`).
- `localStorage` está desactivado por defecto; con consentimiento explícito almacena únicamente preferencia de tema (`dark` o `light`).

---

## Limitaciones conocidas

- Las matrices oficiales ([cisco-ios-15.json](data/capabilities/cisco-ios-15.json) y [mikrotik-ros-7.json](data/capabilities/mikrotik-ros-7.json)) mantienen `22` capacidades documentadas y **`0` verificadas**. Por ello, `GenerationGate` bloquea la generación automática CLI real y todo control conforme bajo capacidades provisionales se clasifica como `not-evaluable` (`not-verifiable`).
- Compatibilidad comprobada en **Google Chrome** y **Mozilla Firefox** (`124/124` pruebas aprobadas en ambos); **Microsoft Edge** no estuvo disponible en el entorno de validación.

---

## Documentación técnica adicional

- [Manual de Usuario e Instalación](docs/manual-de-usuario.md)
- [Arquitectura Técnica, Seguridad y Registro de Cambios](docs/arquitectura-y-seguridad.md)
- [Consolidación, Exportaciones y Rendimiento (Fase 8)](docs/fase-8-consolidacion-rendimiento-y-seguridad.md)
- [Informe Final de Auditoría v1.0 (Fase 9)](docs/informe-auditoria-final-v1.md)
- [Investigación y Matriz de Capacidades (Fase 3)](docs/fase-3-etapa-1-investigacion-y-matriz.md)
