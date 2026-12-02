import {
    IR_SCHEMA_VERSION,
    TRACKED_VALUE_KIND,
    KNOWLEDGE_STATES,
    COMPLETENESS_STATES,
    INPUT_ORIGINS,
    PROVENANCE_SOURCE_TYPES,
    REDACTION_REASONS,
    REDACTED_MARKER
} from './ir-schema.js';

/**
 * Congela recursivamente de forma iterativa objetos planos y arreglos sin riesgo de desbordar pila.
 * @template T
 * @param {T} root
 * @returns {T}
 */
export function deepFreeze(root) {
    const stack = [root];
    const visited = new Set();

    while (stack.length > 0) {
        const current = stack.pop();
        if (current === null || typeof current !== 'object' || visited.has(current)) {
            continue;
        }
        visited.add(current);

        const keys = Object.getOwnPropertyNames(current);
        for (let i = 0; i < keys.length; i += 1) {
            const child = current[keys[i]];
            if (child !== null && typeof child === 'object' && !Object.isFrozen(child)) {
                stack.push(child);
            }
        }
        Object.freeze(current);
    }

    return root;
}

/**
 * Construye metadatos inmutables de procedencia para un nodo del IR.
 * @param {object} params
 * @param {string} params.sourceType
 * @param {string} params.sourceRef
 * @param {string | null} [params.redactedSnippet]
 * @param {string | null} [params.parserRuleId]
 * @param {boolean} [params.negationObserved]
 * @returns {Readonly<object>}
 */
export function createProvenance({
    sourceType,
    sourceRef,
    redactedSnippet = null,
    parserRuleId = null,
    negationObserved = false
}) {
    if (!Object.values(PROVENANCE_SOURCE_TYPES).includes(sourceType)) {
        throw new TypeError(`sourceType de procedencia inválido: ${String(sourceType)}`);
    }
    if (typeof sourceRef !== 'string' || sourceRef.trim().length === 0) {
        throw new TypeError('sourceRef de procedencia es obligatorio.');
    }

    return Object.freeze({
        sourceType,
        sourceRef,
        redactedSnippet,
        parserRuleId,
        negationObserved: Boolean(negationObserved)
    });
}

/**
 * Crea un valor con conocimiento `present` respaldado por evidencia y no redactado.
 * @param {unknown} value
 * @param {object} provenance
 * @param {Record<string, unknown> | null} [nonSensitiveMetadata]
 * @returns {Readonly<object>}
 */
export function createPresentValue(value, provenance, nonSensitiveMetadata = null) {
    if (value === null || value === undefined) {
        throw new TypeError('createPresentValue no admite null ni undefined; utilice createNullValue o createUnknownValue.');
    }
    if (value === REDACTED_MARKER) {
        throw new TypeError('No utilice [REDACTED] como valor funcional; utilice createRedactedValue.');
    }
    if (!provenance || typeof provenance !== 'object') {
        throw new TypeError('createPresentValue requiere metadatos de procedencia.');
    }

    return deepFreeze({
        kind: TRACKED_VALUE_KIND,
        knowledgeState: KNOWLEDGE_STATES.PRESENT,
        value,
        redaction: {
            isRedacted: false,
            reason: null
        },
        nonSensitiveMetadata,
        provenance
    });
}

/**
 * Crea un valor con conocimiento `null` (evidencia explícita de ausencia o deshabilitación).
 * @param {object} provenance
 * @returns {Readonly<object>}
 */
export function createNullValue(provenance) {
    if (!provenance || typeof provenance !== 'object') {
        throw new TypeError('createNullValue requiere metadatos de procedencia explícita.');
    }

    return deepFreeze({
        kind: TRACKED_VALUE_KIND,
        knowledgeState: KNOWLEDGE_STATES.NULL,
        value: null,
        redaction: {
            isRedacted: false,
            reason: null
        },
        nonSensitiveMetadata: null,
        provenance
    });
}

/**
 * Crea un valor con conocimiento `unknown` (sin evidencia suficiente).
 * En JSON conserva `value: null` pero `knowledgeState: 'unknown'` impide convertirlo en `false`.
 * @param {object | null} [provenance]
 * @returns {Readonly<object>}
 */
export function createUnknownValue(provenance = null) {
    return deepFreeze({
        kind: TRACKED_VALUE_KIND,
        knowledgeState: KNOWLEDGE_STATES.UNKNOWN,
        value: null,
        redaction: {
            isRedacted: false,
            reason: null
        },
        nonSensitiveMetadata: null,
        provenance
    });
}

/**
 * Crea un valor cuya presencia está confirmada pero cuyo contenido secreto fue redactado.
 * Mantiene `knowledgeState: 'present'`, `value: null` y `redaction.isRedacted: true`.
 * @param {object} provenance
 * @param {Record<string, unknown> | null} [nonSensitiveMetadata]
 * @param {string} [reason]
 * @returns {Readonly<object>}
 */
export function createRedactedValue(
    provenance,
    nonSensitiveMetadata = null,
    reason = REDACTION_REASONS.SECRET_DETECTED
) {
    if (!provenance || typeof provenance !== 'object') {
        throw new TypeError('createRedactedValue requiere metadatos de procedencia segura.');
    }
    if (!Object.values(REDACTION_REASONS).includes(reason)) {
        throw new TypeError(`Motivo de redacción inválido: ${String(reason)}`);
    }

    return deepFreeze({
        kind: TRACKED_VALUE_KIND,
        knowledgeState: KNOWLEDGE_STATES.PRESENT,
        value: null,
        redaction: {
            isRedacted: true,
            reason
        },
        nonSensitiveMetadata,
        provenance
    });
}

/**
 * Crea el documento completo versionado del Modelo Intermedio (IR).
 * @param {object} params
 * @param {string} params.irId
 * @param {string} params.createdAt
 * @param {string} params.inputOrigin
 * @param {string} params.completeness
 * @param {object} params.targetProfile
 * @param {Record<string, unknown>} [params.sections]
 * @param {Record<string, string>} [params.applicabilityByDomain]
 * @param {Record<string, string>} [params.domainCompleteness]
 * @param {Array<{ lineNumber: number, redactedText: string }>} [params.unrecognizedLines]
 * @param {number} [params.secretsRedactedCount]
 * @returns {Readonly<object>}
 */
export function createIrDocument({
    irId,
    createdAt,
    inputOrigin = INPUT_ORIGINS.PARSER,
    completeness = COMPLETENESS_STATES.PARTIAL,
    targetProfile,
    sections = {},
    applicabilityByDomain = {},
    domainCompleteness = {},
    unrecognizedLines = [],
    secretsRedactedCount = 0
}) {
    return deepFreeze({
        irSchemaVersion: IR_SCHEMA_VERSION,
        sourceMetadata: {
            irId,
            createdAt,
            inputOrigin,
            completeness,
            secretsRedactedCount,
            targetProfile
        },
        applicabilityByDomain,
        domainCompleteness,
        sections,
        unrecognizedLines
    });
}

/**
 * Comprueba si un nodo declara estructura de TrackedValue.
 * @param {unknown} node
 * @returns {boolean}
 */
export function isTrackedValueCandidate(node) {
    if (!node || typeof node !== 'object' || Array.isArray(node)) {
        return false;
    }
    return (
        node.kind === TRACKED_VALUE_KIND ||
        Object.prototype.hasOwnProperty.call(node, 'knowledgeState') ||
        Object.prototype.hasOwnProperty.call(node, 'redaction') ||
        Object.prototype.hasOwnProperty.call(node, 'provenance')
    );
}

/**
 * Indica si el campo representa evidencia de presencia (incluyendo valores redactados).
 * @param {unknown} tv
 * @returns {boolean}
 */
export function isPresentKnowledge(tv) {
    return Boolean(tv && typeof tv === 'object' && tv.knowledgeState === KNOWLEDGE_STATES.PRESENT);
}

/**
 * Indica si el campo representa ausencia o deshabilitación explícita confirmada.
 * @param {unknown} tv
 * @returns {boolean}
 */
export function isExplicitNullKnowledge(tv) {
    return Boolean(tv && typeof tv === 'object' && tv.knowledgeState === KNOWLEDGE_STATES.NULL);
}

/**
 * Indica si el campo carece de evidencia suficiente.
 * @param {unknown} tv
 * @returns {boolean}
 */
export function isUnknownKnowledge(tv) {
    return Boolean(tv && typeof tv === 'object' && tv.knowledgeState === KNOWLEDGE_STATES.UNKNOWN);
}

/**
 * Indica si el campo está marcado explícitamente como secreto redactado.
 * @param {unknown} tv
 * @returns {boolean}
 */
export function isRedactedTrackedValue(tv) {
    return Boolean(
        tv &&
        typeof tv === 'object' &&
        tv.redaction &&
        tv.redaction.isRedacted === true
    );
}

/**
 * Determina si un TrackedValue posee un valor literal utilizable en generación o evaluación de contenido.
 * Devuelve false para unknown, null explícito y cualquier valor redactado.
 * @param {unknown} tv
 * @returns {boolean}
 */
export function hasUsableLiteralValue(tv) {
    if (!isPresentKnowledge(tv) || isRedactedTrackedValue(tv)) {
        return false;
    }
    return tv.value !== null && tv.value !== undefined && tv.value !== REDACTED_MARKER;
}
