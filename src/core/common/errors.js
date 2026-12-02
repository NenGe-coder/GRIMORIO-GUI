/**
 * Gestión centralizada de errores tipados de dominio para NETCONFIG AUDITOR.
 * Todos los errores son inmutables y excluyen secretos literales o trazas crudas.
 */

/**
 * Categorías oficiales de error del núcleo.
 */
export const ERROR_CATEGORIES = Object.freeze({
    INPUT_LIMIT: 'INPUT_LIMIT',
    INPUT_FORMAT: 'INPUT_FORMAT',
    JSON_SECURITY: 'JSON_SECURITY',
    JSON_LOAD: 'JSON_LOAD',
    IR_VERSION: 'IR_VERSION',
    IR_STRUCTURE: 'IR_STRUCTURE',
    IR_PROVENANCE: 'IR_PROVENANCE',
    IR_REDACTION: 'IR_REDACTION',
    SECURITY_SECRET: 'SECURITY_SECRET',
    CAPABILITY: 'CAPABILITY',
    GENERATION_GATE: 'GENERATION_GATE',
    AUDIT: 'AUDIT',
    IMPORT: 'IMPORT',
    COMPARISON: 'COMPARISON',
    INTERNAL: 'INTERNAL'
});

/**
 * Códigos de error deterministas utilizados por validadores, carga JSON e IR.
 */
export const ERROR_CODES = Object.freeze({
    INVALID_TYPE: 'NCA_INVALID_TYPE',
    SIZE_LIMIT_EXCEEDED: 'NCA_SIZE_LIMIT_EXCEEDED',
    LINE_COUNT_EXCEEDED: 'NCA_LINE_COUNT_EXCEEDED',
    LINE_LENGTH_EXCEEDED: 'NCA_LINE_LENGTH_EXCEEDED',
    FORBIDDEN_CONTROL_CHAR: 'NCA_FORBIDDEN_CONTROL_CHAR',
    FORBIDDEN_CRLF_IN_SCALAR: 'NCA_FORBIDDEN_CRLF_IN_SCALAR',
    EMPTY_REQUIRED_VALUE: 'NCA_EMPTY_REQUIRED_VALUE',
    JSON_MALFORMED: 'NCA_JSON_MALFORMED',
    JSON_DEPTH_EXCEEDED: 'NCA_JSON_DEPTH_EXCEEDED',
    JSON_PROTOTYPE_POLLUTION: 'NCA_JSON_PROTOTYPE_POLLUTION',
    JSON_FETCH_HTTP_ERROR: 'NCA_JSON_FETCH_HTTP_ERROR',
    JSON_FETCH_TIMEOUT: 'NCA_JSON_FETCH_TIMEOUT',
    JSON_FETCH_NETWORK_ERROR: 'NCA_JSON_FETCH_NETWORK_ERROR',
    IR_UNSUPPORTED_VERSION: 'NCA_IR_UNSUPPORTED_VERSION',
    IR_INVALID_SCHEMA: 'NCA_IR_INVALID_SCHEMA',
    IR_INVALID_KNOWLEDGE_STATE: 'NCA_IR_INVALID_KNOWLEDGE_STATE',
    IR_INVALID_STATE_VALUE_COMBINATION: 'NCA_IR_INVALID_STATE_VALUE_COMBINATION',
    IR_MISSING_PROVENANCE: 'NCA_IR_MISSING_PROVENANCE',
    IR_INVALID_PROVENANCE: 'NCA_IR_INVALID_PROVENANCE',
    IR_REDACTION_INCONSISTENT: 'NCA_IR_REDACTION_INCONSISTENT',
    IR_REDACTED_MARKER_AS_VALUE: 'NCA_IR_REDACTED_MARKER_AS_VALUE',
    IR_UNTRACKED_LEAF_VALUE: 'NCA_IR_UNTRACKED_LEAF_VALUE',
    IR_FORBIDDEN_CREDENTIAL_KEY: 'NCA_IR_FORBIDDEN_CREDENTIAL_KEY',
    IR_INVALID_APPLICABILITY: 'NCA_IR_INVALID_APPLICABILITY'
});

const SENSITIVE_DETAIL_KEYS = new Set([
    'password',
    'secret',
    'passphrase',
    'privatekey',
    'token',
    'credential',
    'psk',
    'community'
]);

/**
 * Sanitiza detalles de error para garantizar que no transporten secretos ni objetos mutables.
 * @param {Record<string, unknown> | null | undefined} details
 * @returns {Record<string, unknown> | null}
 */
function sanitizeErrorDetails(details) {
    if (!details || typeof details !== 'object' || Array.isArray(details)) {
        return null;
    }

    const safe = {};
    for (const [key, val] of Object.entries(details)) {
        if (SENSITIVE_DETAIL_KEYS.has(key.toLowerCase())) {
            safe[key] = '[REDACTED]';
            continue;
        }
        if (
            val === null ||
            typeof val === 'string' ||
            typeof val === 'number' ||
            typeof val === 'boolean'
        ) {
            safe[key] = val;
        }
    }
    return Object.freeze(safe);
}

/**
 * Crea un error tipado e inmutable de dominio.
 * @param {object} params
 * @param {string} params.code
 * @param {string} params.category
 * @param {string} params.message
 * @param {string | null} [params.path]
 * @param {Record<string, unknown> | null} [params.details]
 * @returns {Readonly<{ kind: 'DomainError', code: string, category: string, message: string, path: string | null, details: Record<string, unknown> | null }>}
 */
export function createDomainError({ code, category, message, path = null, details = null }) {
    if (typeof code !== 'string' || code.length === 0) {
        throw new Error('createDomainError requiere un code válido.');
    }
    if (typeof category !== 'string' || !Object.values(ERROR_CATEGORIES).includes(category)) {
        throw new Error(`Categoría de error no reconocida: ${String(category)}`);
    }
    if (typeof message !== 'string' || message.length === 0) {
        throw new Error('createDomainError requiere un message válido.');
    }

    return Object.freeze({
        kind: 'DomainError',
        code,
        category,
        message,
        path: typeof path === 'string' && path.length > 0 ? path : null,
        details: sanitizeErrorDetails(details)
    });
}

/**
 * Verifica si un valor corresponde a un DomainError creado por este módulo.
 * @param {unknown} value
 * @returns {boolean}
 */
export function isDomainError(value) {
    return Boolean(
        value &&
        typeof value === 'object' &&
        value.kind === 'DomainError' &&
        typeof value.code === 'string' &&
        typeof value.category === 'string' &&
        typeof value.message === 'string'
    );
}

/**
 * Formatea una lista de errores como texto plano seguro (sin HTML).
 * @param {readonly object[]} errors
 * @returns {string}
 */
export function formatErrorsPlainText(errors) {
    if (!Array.isArray(errors) || errors.length === 0) {
        return 'Sin errores registrados.';
    }
    return errors
        .map((item) => {
            const loc = item.path ? ` [${item.path}]` : '';
            return `${item.code}${loc}: ${item.message}`;
        })
        .join('\n');
}
