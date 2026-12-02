/**
 * Límites operativos iniciales aprobados en Fase 1 como valores PROVISIONALES.
 *
 * AVISO: Estos valores NO han sido validados todavía mediante pruebas de
 * rendimiento ni compatibilidad en navegadores objetivo (pendiente Fase 8).
 */

/**
 * Límites provisionales congelados para la entrada, carga JSON y ciclo de recursos.
 */
export const OPERATIONAL_LIMITS = Object.freeze({
    /** Límite máximo de texto CLI crudo en bytes (1 MiB). */
    CLI_MAX_BYTES: 1048576,
    /** Cantidad máxima de líneas permitidas en una entrada CLI. */
    CLI_MAX_LINES: 20000,
    /** Longitud máxima en caracteres por línea individual. */
    CLI_MAX_LINE_LENGTH: 4096,
    /** Límite máximo de archivo JSON IR importado en bytes (2 MiB). */
    JSON_IR_MAX_BYTES: 2097152,
    /** Profundidad máxima de anidación permitida en estructuras JSON. */
    JSON_MAX_DEPTH: 32,
    /** Tiempo máximo de espera en milisegundos para carga de JSON estático vía fetch. */
    JSON_FETCH_TIMEOUT_MS: 5000,
    /** Retardo diferido en milisegundos por ObjectURL antes de su revocación (provisional). */
    OBJECT_URL_REVOKE_DELAY_MS: 30000
});

/**
 * Metadatos explícitos sobre el estado provisional de los límites operativos.
 */
export const PROVISIONAL_LIMITS_META = Object.freeze({
    status: 'provisional',
    validatedByTests: false,
    approvedAsInitialBaselineInPhase: '1',
    requiresEmpiricalCalibrationInPhase: '8'
});
