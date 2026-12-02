# Manual de Usuario y Guía de Despliegue — NETCONFIG AUDITOR

## 1. Requisitos de ejecución local

- Navegador web moderno con soporte nativo de ES Modules y Web APIs estándar (**Google Chrome** o **Mozilla Firefox** verificados).
- Un servidor HTTP estático local compatible con las reglas del proyecto (sin Python ni Node.js), por ejemplo **Visual Studio Code** con la extensión **Live Server**.

### Pasos de arranque local
1. Abrir la carpeta raíz `NETCONFIG-AUDITOR` en Visual Studio Code.
2. Hacer clic derecho sobre `index.html` -> **Open with Live Server**.
3. Se abrirá la aplicación en `http://127.0.0.1:5500/index.html` (el puerto puede variar según Live Server).
4. Para ejecutar todas las pruebas unitarias, integrales y de interfaz en el navegador, abrir `http://127.0.0.1:5500/tests/runner.html`.

---

## 2. Guía de publicación en GitHub Pages

1. Confirmar que no existen rutas absolutas locales ni dependencias externas en el repositorio.
2. Crear o actualizar la rama destino en GitHub (sin incluir credenciales ni configuraciones reales de producción).
3. En el repositorio de GitHub ir a **Settings -> Pages**:
   - **Source:** `Deploy from a branch`.
   - **Branch:** `main` (o la rama elegida) y carpeta `/ (root)`.
4. Esperar al despliegue de GitHub Actions/Pages y abrir `https://<usuario>.github.io/<nombre-repo>/`.
5. Verificar en el **Dashboard** que el contador superior muestre las `22` capacidades documentadas cargadas desde `./data/capabilities/`.

---

## 3. Operación de los módulos

### A. Dashboard
- Presenta un resumen en vivo de capacidades cargadas (`22` documentadas, `0` verificadas), IR almacenadas en la sesión actual en memoria, cantidad de auditorías/comparaciones realizadas y accesos rápidos.
- Informa de manera explícita que la generación CLI real está bloqueada mientras existan `0` capacidades verificadas.

### B. Constructor IR
1. Seleccionar **Cisco IOS (15.x)** o **MikroTik RouterOS (7.x)** y especificar versión exacta (ej. `15.5(1)S`, `15.3(3)M`, `7.16`) más hardware/licencia si aplica.
2. Configurar cada control de dominio eligiendo explícitamente valores válidos, negación (`null`) o `unknown` (sin evidencia).
3. Pulsar **Construir IR y evaluar GenerationGate**:
   - Valida el borrador y genera una IR `1.0.0` disponible inmediatamente en sesión para auditar o comparar.
   - Muestra las razones exactas por las que `GenerationGate` bloquea la generación automática CLI cuando faltan capacidades verificadas.
   - Permite descargar la IR generada con **Exportar IR JSON**.

### C. Importador
1. Elegir **Formato de origen**: texto/archivo **CLI** o **Documento JSON IR** (`0.1.0`, `0.2.0` o `1.0.0`).
2. Seleccionar un archivo local (`.txt`, `.cfg`, `.conf`, `.rsc`, `.json`) o pegar la configuración en el área de texto.
3. Indicar fabricante, versión objetivo y alcance (`full` o `fragment`).
4. Pulsar **Analizar e importar a IR**:
   - Redacta secretos antes de construir el IR y muestra el total de redacciones aplicadas.
   - Lista todas las **líneas no reconocidas** sin descartarlas y advierte si la captura es `partial` o `truncated`.
   - Permite pasar directamente a **Auditar configuración importada**, **Ir al Comparador** o **Exportar IR JSON**.

### D. Auditoría
1. Seleccionar cualquier IR cargada o construida en la sesión y pulsar **Ejecutar Auditoría Estática**.
2. Revisar las advertencias de integridad (completitud `partial`/`truncated`, capacidades `provisional`/`unknown`, necesidad de validar en laboratorio).
3. Usar los filtros por **Severidad**, **Estado**, **Fabricante** o texto libre para localizar hallazgos.
4. Hacer clic o presionar `Enter` sobre cualquier fila para abrir el **Panel de detalle** con justificación, recomendación, evidencia/procedencia sanitizada y enlaces oficiales `https://`.
5. Exportar mediante **Exportar JSON** o **Exportar TXT**.

### E. Comparador
1. Seleccionar **Configuración Base (A)** y **Configuración Nueva / Destino (B)** del mismo fabricante y familia de sistema operativo.
2. Pulsar **Ejecutar Comparación IR**.
3. Filtrar por tipo (`modified`, `added`, `removed`, `not-comparable`, `unchanged`) o activar **Solo cambios relevantes para seguridad**.
4. Revisar certeza (`confirmed` vs `uncertain`), dirección de seguridad (`hardening`, `weakening`, `neutral`, `indeterminate`), correlación de auditoría (`failDelta`) y líneas no reconocidas conservadas.
5. Exportar mediante **Exportar JSON** o **Exportar TXT**.

### F. Configuración y Ayuda
- Alternar tema visual **Oscuro** / **Claro**.
- Gestionar consentimiento opcional de `localStorage` (desactivado por defecto; guarda únicamente tema visual y nunca credenciales).
- Borrar preferencias guardadas o limpiar las configuraciones en memoria de sesión.
- Consultar la tabla completa de capacidades reales y el glosario de estados de auditoría.
