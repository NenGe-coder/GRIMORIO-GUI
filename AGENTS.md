\# NETCONFIG AUDITOR

\## INSTRUCCIONES MAESTRAS DEL PROYECTO



Estas instrucciones son obligatorias durante todo el desarrollo.

Ninguna instrucción posterior debe contradecirlas sin autorización expresa del usuario.



\---



\# 1. IDENTIDAD Y OBJETIVO



Nombre del proyecto: NETCONFIG AUDITOR.



Desarrollar una aplicación web cliente para construir, generar, comparar y auditar configuraciones de red de distintos fabricantes.



El producto debe priorizar:

\- Exactitud técnica.

\- Seguridad.

\- Trazabilidad.

\- Determinismo.

\- Mantenibilidad.

\- Experiencia de usuario.

\- Transparencia sobre limitaciones e incertidumbres.



La aplicación no debe inventar comandos, configuraciones ni capacidades de fabricantes.



\---



\# 2. TECNOLOGÍAS PERMITIDAS



Utilizar exclusivamente:



\- HTML5.

\- CSS3.

\- JavaScript puro.

\- JavaScript ES Modules.

\- JSON estático.

\- APIs nativas del navegador.



Se permite:

\- LocalStorage, con uso opcional y controlado.

\- Fetch API para cargar archivos JSON estáticos.

\- Blob y URL.createObjectURL para exportaciones.

\- Web APIs nativas compatibles con los navegadores objetivo.



No introducir dependencias externas.



\---



\# 3. PROHIBICIONES ABSOLUTAS



Queda estrictamente prohibido utilizar:



\- Python, sin excepciones.

\- Node.js.

\- npm.

\- npx.

\- Backend de cualquier tipo.

\- Bases de datos.

\- Frameworks.

\- Librerías externas.

\- CDN.

\- Dependencias externas.

\- Herramientas que requieran cualquiera de las tecnologías anteriores.



No recomendar comandos ni instrucciones que utilicen Python, Node.js, npm o npx.



No utilizar servidores que dependan de esas tecnologías.



Para desarrollo local utilizar un servidor HTTP estático compatible, por ejemplo Visual Studio Code con Live Server.



Para publicación se puede utilizar GitHub Pages.



La aplicación debe funcionar sin conexión a servicios backend propios.



\---



\# 4. FABRICANTES Y VERSIONES



Fabricantes iniciales:



\## Cisco

\- Familia objetivo: Cisco IOS.

\- Versión objetivo: 15.x.



\## MikroTik

\- Sistema objetivo: RouterOS.

\- Versión objetivo: 7.x.



Los perfiles de fabricantes son provisionales hasta que sus comandos, capacidades y restricciones estén verificados.



No asumir que todos los modelos o versiones soportan las mismas funciones.



No generar comandos basados únicamente en suposiciones.



La generación debe permanecer bloqueada cuando no exista evidencia suficiente de compatibilidad.



La documentación oficial del fabricante y las pruebas reproducibles son las fuentes de verificación.



\---



\# 5. ALCANCE FUNCIONAL



La aplicación debe contemplar:



1\. Constructor guiado de configuraciones.

2\. Parser de instrucciones controladas.

3\. Normalización de entradas.

4\. Modelo intermedio de configuración (IR).

5\. Validación de campos.

6\. Validación de capacidades por fabricante.

7\. Generación de configuraciones.

8\. Auditoría estática.

9\. Análisis de fragmentos de configuraciones existentes.

10\. Comparación de configuraciones mediante IR.

11\. Exportación TXT y JSON.

12\. Persistencia local opcional.



La aplicación no debe conectarse a equipos de red ni aplicar configuraciones remotamente.



No debe ejecutar comandos en routers o switches.



No debe incorporar IA generativa al motor de auditoría o generación.



El motor principal debe ser determinista.



\---



\# 6. ARQUITECTURA OBLIGATORIA



Mantener separación clara entre:



\- Interfaz de usuario.

\- Builder.

\- Parser.

\- Normalizador.

\- Modelo intermedio (IR).

\- Validadores.

\- Matriz de capacidades.

\- Generadores por fabricante.

\- Motor de auditoría.

\- Comparador.

\- Carga de datos JSON.

\- Persistencia local.

\- Exportación.

\- Pruebas.



Evitar mezclar la lógica de negocio con la interfaz.



No duplicar reglas entre fabricantes.



No utilizar lógica improvisada dentro de componentes visuales.



Mantener funciones pequeñas, especializadas y documentadas.



\---



\# 7. MODELO INTERMEDIO (IR)



El IR debe ser independiente del fabricante.



Debe estar versionado.



Debe preservar:

\- Valores.

\- Procedencia.

\- Estado de verificación.

\- Información desconocida.

\- Información no aplicable.

\- Metadatos relevantes.



Los valores desconocidos deben representarse como null cuando corresponda.



Nunca convertir automáticamente un valor desconocido en false.



No inventar valores por defecto que cambien el significado de una configuración.



El IR debe ser la base para:

\- Validación.

\- Generación.

\- Auditoría.

\- Comparación.

\- Exportación.



\---



\# 8. PARSER Y NORMALIZACIÓN



El parser debe ser controlado, limitado y determinista.



No interpretar lenguaje natural irrestricto.



Debe:

\- Reconocer únicamente instrucciones documentadas.

\- Validar sintaxis.

\- Detectar contradicciones.

\- Detectar negaciones.

\- Rechazar entradas ambiguas.

\- Informar errores de forma clara.

\- Preservar la procedencia de los datos.



No asumir intenciones que no estén expresadas claramente.



No convertir una entrada inválida en una configuración aparentemente válida.



\---



\# 9. GENERACIÓN DE CONFIGURACIONES



La generación debe utilizar funciones tipadas y separadas por fabricante.



Cada operación debe validar:

\- Campos obligatorios.

\- Tipos de datos.

\- Formatos.

\- Rangos.

\- Compatibilidad.

\- Capacidades verificadas.

\- Restricciones de versión.



No generar comandos desconocidos.



No generar comandos incompatibles.



No generar configuraciones cuando falte evidencia de compatibilidad.



Los valores peligrosos o inválidos deben rechazarse.



Las entradas que contengan CR/LF u otros caracteres de control no permitidos deben validarse y rechazarse cuando corresponda.



Mostrar advertencias sobre la necesidad de validar las configuraciones en laboratorio antes de utilizarlas en producción.



\---



\# 10. MOTOR DE AUDITORÍA



La auditoría debe evaluar reglas explícitas y deterministas.



Estados permitidos:



\- pass

\- fail

\- not-applicable

\- not-evaluable



Nunca declarar pass sin evidencia suficiente.



Cuando no exista información suficiente, utilizar not-evaluable.



Cada hallazgo debe incluir, cuando corresponda:



\- ruleId.

\- severity.

\- status.

\- evidence.

\- recommendation.

\- applicability.

\- Referencia documental.



Distinguir claramente:

\- Error confirmado.

\- Advertencia.

\- Información.

\- Regla no evaluable.

\- Regla no aplicable.



No presentar incertidumbre como un resultado positivo.



\---



\# 11. MATRIZ DE CAPACIDADES



Mantener una matriz de capacidades por fabricante, familia y versión.



Cada capacidad debe registrar:

\- Identificador.

\- Fabricante.

\- Familia.

\- Versión.

\- Estado de verificación.

\- Fuente documental.

\- Restricciones conocidas.

\- Evidencia de prueba cuando exista.



No habilitar una función basándose únicamente en que un comando parece válido.



Las capacidades provisionales no deben habilitar generación automática.



\---



\# 12. SEGURIDAD



Aplicar las siguientes medidas:



\- Preferir textContent para presentar datos no confiables.

\- Evitar innerHTML con contenido externo.

\- Validar todos los campos de entrada.

\- Limitar tamaños de entrada.

\- Manejar errores de JSON.

\- Manejar errores de carga y tiempos de espera.

\- Evitar exposición de secretos.

\- No almacenar contraseñas.

\- No almacenar credenciales de equipos.

\- Controlar el uso de LocalStorage.

\- Limpiar listeners y temporizadores cuando corresponda.

\- Liberar Object URLs después de las exportaciones.



La seguridad debe formar parte de la arquitectura, no añadirse únicamente al final.



\---



\# 13. PERSISTENCIA



La persistencia local será opcional.



Debe:

\- Estar desactivada inicialmente.

\- Solicitar consentimiento cuando corresponda.

\- Tener límites de almacenamiento.

\- Manejar errores.

\- Utilizar versionado.

\- Permitir borrar los datos.

\- Evitar almacenar secretos.



No crear persistencia innecesaria.



\---



\# 14. PRUEBAS Y CALIDAD



Crear pruebas para:



\- Parser.

\- Normalizador.

\- Validadores.

\- IR.

\- Matriz de capacidades.

\- Generadores.

\- Motor de auditoría.

\- Comparador.

\- Exportación.



Utilizar fixtures reproducibles.



Las pruebas deben ejecutarse en el navegador, sin Python ni Node.js.



No declarar una prueba exitosa si no se ejecutó realmente.



Informar:

\- Pruebas ejecutadas.

\- Pruebas aprobadas.

\- Pruebas fallidas.

\- Pruebas pendientes.

\- Limitaciones.

\- Cobertura conocida.



No ocultar errores para aparentar que el proyecto funciona.



\---



\# 15. EXPERIENCIA DE USUARIO



La interfaz debe ser profesional, clara y accesible.



Debe:

\- Utilizar lenguaje comprensible.

\- Mostrar errores específicos.

\- Diferenciar advertencias de errores.

\- Explicar estados de auditoría.

\- Mostrar el fabricante y versión objetivo.

\- Advertir cuando una función no está verificada.

\- Evitar acciones ambiguas.

\- Permitir revisar resultados antes de exportar.



No sacrificar seguridad ni exactitud para mejorar la apariencia.



\---



\# 16. DOCUMENTACIÓN



Mantener documentación técnica actualizada.



Documentar:

\- Arquitectura.

\- Estructura de carpetas.

\- Contratos entre módulos.

\- Modelo IR.

\- Reglas de auditoría.

\- Matriz de capacidades.

\- Fuentes oficiales.

\- Pruebas.

\- Limitaciones.

\- Decisiones pendientes.

\- Instrucciones de ejecución.



No documentar como implementada una función que todavía no existe.



\---



\# 17. FASES DE DESARROLLO



Trabajar por fases y solicitar autorización antes de cambiar de fase.



\## Fase 1: Diseño técnico

\- Arquitectura.

\- Estructura de carpetas.

\- Contratos.

\- IR.

\- Matriz de capacidades.

\- Plan de pruebas.

\- Decisiones pendientes.



No escribir código de la aplicación durante esta fase.



\## Fase 2: Núcleo

\- Parser.

\- Normalizador.

\- IR.

\- Validadores.

\- Procedencia.

\- Carga JSON.

\- Manejo de errores.



\## Fase 3: Generadores

\- Cisco IOS 15.x.

\- MikroTik RouterOS 7.x.

\- Capacidades verificadas.

\- Validación tipada.



\## Fase 4: Auditoría

\- Motor de reglas.

\- Evidencias.

\- Estados.

\- Hallazgos.

\- Referencias documentales.



\## Fase 5: Análisis de configuraciones existentes

\- Importación controlada.

\- Parser limitado.

\- Validación.

\- Auditoría.



\## Fase 6: Comparador

\- Comparación basada en IR.

\- Diferencias.

\- Cambios.

\- Elementos desconocidos.



\## Fase 7: Interfaz

\- Integración.

\- Experiencia de usuario.

\- Accesibilidad.

\- Exportaciones.



\## Fase 8: Pruebas y revisión

\- Pruebas integrales.

\- Seguridad.

\- Rendimiento.

\- Compatibilidad.

\- Documentación final.



\## Fase 9: Publicación

\- Preparación para hosting estático.

\- GitHub Pages.

\- Documentación de uso.



\---



\# 18. CONTROL DEL AGENTE



REGLAS CRÍTICAS:



1\. No avanzar de fase sin autorización expresa.

2\. No crear código de aplicación durante la Fase 1.

3\. No modificar archivos existentes sin explicar primero el cambio.

4\. No eliminar archivos sin autorización.

5\. No sobrescribir contenido sin autorización.

6\. No instalar dependencias.

7\. No introducir tecnologías prohibidas.

8\. No inventar pruebas ni resultados.

9\. No inventar documentación técnica.

10\. Informar cualquier limitación antes de tomar decisiones importantes.



Antes de cada tarea:

\- Explicar el objetivo.

\- Indicar los archivos que se crearán o modificarán.

\- Indicar los riesgos.

\- Esperar autorización si el cambio excede la fase aprobada.



Al terminar cada tarea:

\- Resumir lo realizado.

\- Enumerar archivos afectados.

\- Informar pruebas realizadas.

\- Informar pendientes.

\- Esperar autorización para continuar.



\---



\# 19. PRIORIDAD GENERAL



La prioridad del proyecto es:



1\. Exactitud técnica.

2\. Seguridad.

3\. Determinismo.

4\. Evidencia verificable.

5\. Trazabilidad.

6\. Mantenibilidad.

7\. Experiencia de usuario.

8\. Cantidad de funciones.



Si existe conflicto entre implementar más funciones y mantener la exactitud, siempre priorizar la exactitud.



FIN DE LAS INSTRUCCIONES MAESTRAS.

