/**
 * Definición canónica y constantes versionadas del Modelo Intermedio (IR)
 * de NETCONFIG AUDITOR. Independiente del fabricante.
 */

export const IR_SCHEMA_VERSION = '1.0.0';
export const IR_SUPPORTED_MAJOR = 1;
export const TRACKED_VALUE_KIND = 'tracked-value';
export const REDACTED_MARKER = '[REDACTED]';

/**
 * Estados de conocimiento permitidos para todo campo TrackedValue.
 * Prohibida cualquier conversión automática entre ellos.
 */
export const KNOWLEDGE_STATES = Object.freeze({
    PRESENT: 'present',
    NULL: 'null',
    UNKNOWN: 'unknown'
});

/**
 * Estados de aplicabilidad contextual (concepto separado de knowledgeState).
 */
export const APPLICABILITY_STATES = Object.freeze({
    APPLICABLE: 'applicable',
    NOT_APPLICABLE: 'not-applicable',
    UNDETERMINED: 'undetermined'
});

/**
 * Nivel de completitud de la configuración analizada.
 */
export const COMPLETENESS_STATES = Object.freeze({
    COMPLETE: 'complete',
    PARTIAL: 'partial',
    TRUNCATED: 'truncated'
});

/**
 * Orígenes válidos de entrada hacia el IR.
 */
export const INPUT_ORIGINS = Object.freeze({
    PARSER: 'parser',
    BUILDER: 'builder',
    JSON_IMPORT: 'json-import'
});

/**
 * Tipos de fuente permitidos en metadatos de procedencia.
 */
export const PROVENANCE_SOURCE_TYPES = Object.freeze({
    CLI_LINE: 'cli-line',
    BUILDER_FIELD: 'builder-field',
    JSON_IMPORT: 'json-import'
});

/**
 * Motivos permitidos para redacción explícita de campos sensibles.
 */
export const REDACTION_REASONS = Object.freeze({
    SECRET_DETECTED: 'secret-detected'
});

/**
 * Fabricantes objetivo reconocidos por el núcleo.
 */
export const SUPPORTED_VENDORS = Object.freeze({
    CISCO: 'cisco',
    MIKROTIK: 'mikrotik',
    GENERIC: 'generic'
});

/**
 * Dominios funcionales canónicos priorizados desde Fase 1.
 */
export const IR_DOMAINS = Object.freeze([
    'managementAccess',
    'localAuthAndAaa',
    'loggingAndNtp',
    'snmp',
    'interfacesAndSegmentation',
    'l3Filtering'
]);

/**
 * Nombres de clave prohibidos dentro de nonSensitiveMetadata para impedir fugas de secretos.
 */
export const FORBIDDEN_METADATA_SECRET_KEYS = Object.freeze([
    'password',
    'secret',
    'passphrase',
    'privatekey',
    'token',
    'credential',
    'psk',
    'community',
    'apikey',
    'authkey',
    'privkey'
]);
