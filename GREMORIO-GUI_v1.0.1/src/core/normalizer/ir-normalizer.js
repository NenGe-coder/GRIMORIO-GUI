import { ERROR_CATEGORIES, ERROR_CODES, createDomainError } from '../common/errors.js';
import { ok, err, isErr } from '../common/result.js';
import { validateScalarString } from '../validators/input-validators.js';
import { inspectAndRedactJson, isSensitiveFieldName } from '../security/secret-redactor.js';
import {
    KNOWLEDGE_STATES,
    APPLICABILITY_STATES,
    COMPLETENESS_STATES,
    INPUT_ORIGINS,
    REDACTED_MARKER
} from '../ir/ir-schema.js';
import {
    deepFreeze,
    createProvenance,
    createPresentValue,
    createNullValue,
    createUnknownValue,
    createRedactedValue,
    createIrDocument
} from '../ir/ir-value.js';
import { validateIrDocument } from '../ir/ir-validator.js';

export const NORMALIZER_ERROR_CODES = Object.freeze({
    CONTRADICTION_DETECTED: 'NCA_NORMALIZER_CONTRADICTION',
    AMBIGUOUS_VALUE: 'NCA_NORMALIZER_AMBIGUOUS_VALUE',
    INVALID_ENTRY: 'NCA_NORMALIZER_INVALID_ENTRY'
});

const STRICT_BOOLEAN_TRUE = new Set(['true', '1', 'yes', 'on', 'enabled']);
const STRICT_BOOLEAN_FALSE = new Set(['false', '0', 'no', 'off', 'disabled']);
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Copia de forma segura un mapa plano rechazando claves de prototype pollution.
 * @param {unknown} rawMap
 * @param {string} basePath
 * @param {object[]} errors
 * @returns {Record<string, string>}
 */
function copySafeDomainMap(rawMap, basePath, errors) {
    const out = {};
    if (!rawMap || typeof rawMap !== 'object' || Array.isArray(rawMap)) {
        return out;
    }
    for (const key of Object.getOwnPropertyNames(rawMap)) {
        if (FORBIDDEN_KEYS.has(key)) {
            errors.push(
                createDomainError({
                    code: ERROR_CODES.JSON_PROTOTYPE_POLLUTION,
                    category: ERROR_CATEGORIES.JSON_SECURITY,
                    message: `Clave de dominio prohibida por seguridad: "${key}".`,
                    path: `${basePath}.${key}`
                })
            );
            continue;
        }
        out[key] = rawMap[key];
    }
    return out;
}

/**
 * Compara deterministamente dos valores primitivos o arreglos/objetos simples.
 * @param {unknown} a
 * @param {unknown} b
 * @returns {boolean}
 */
function deterministicEqual(a, b) {
    if (Object.is(a, b)) {
        return true;
    }
    if (a === null || b === null || typeof a !== typeof b || typeof a !== 'object') {
        return false;
    }
    if (Array.isArray(a) !== Array.isArray(b)) {
        return false;
    }
    if (Array.isArray(a)) {
        if (a.length !== b.length) {
            return false;
        }
        return a.every((item, idx) => deterministicEqual(item, b[idx]));
    }
    const keysA = Object.keys(a).sort();
    const keysB = Object.keys(b).sort();
    if (!deterministicEqual(keysA, keysB)) {
        return false;
    }
    return keysA.every((k) => deterministicEqual(a[k], b[k]));
}

/**
 * Normaliza de forma controlada un valor según el hint de tipo sin adivinar intenciones ambiguas.
 * @param {unknown} rawValue
 * @param {string} valueType
 * @param {boolean} preserveOriginal
 * @param {string} path
 * @returns {{ ok: true, value: { normalized: unknown, originalPreserved: unknown | null, changed: boolean } } | { ok: false, errors: readonly object[] }}
 */
function normalizeControlledValue(rawValue, valueType, preserveOriginal, path) {
    if (valueType === 'boolean') {
        if (typeof rawValue === 'boolean') {
            return ok({ normalized: rawValue, originalPreserved: null, changed: false });
        }
        if (typeof rawValue === 'string') {
            const lower = rawValue.trim().toLowerCase();
            if (STRICT_BOOLEAN_TRUE.has(lower)) {
                return ok({
                    normalized: true,
                    originalPreserved: preserveOriginal ? rawValue : null,
                    changed: true
                });
            }
            if (STRICT_BOOLEAN_FALSE.has(lower)) {
                return ok({
                    normalized: false,
                    originalPreserved: preserveOriginal ? rawValue : null,
                    changed: true
                });
            }
        }
        return err(
            createDomainError({
                code: NORMALIZER_ERROR_CODES.AMBIGUOUS_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'Valor booleano ambiguo o no soportado por la normalización controlada.',
                path
            })
        );
    }

    if (valueType === 'integer') {
        if (typeof rawValue === 'number' && Number.isInteger(rawValue)) {
            return ok({ normalized: rawValue, originalPreserved: null, changed: false });
        }
        if (typeof rawValue === 'string' && /^-?\d+$/.test(rawValue.trim())) {
            const parsed = Number.parseInt(rawValue.trim(), 10);
            if (Number.isSafeInteger(parsed)) {
                return ok({
                    normalized: parsed,
                    originalPreserved: preserveOriginal ? rawValue : null,
                    changed: true
                });
            }
        }
        return err(
            createDomainError({
                code: NORMALIZER_ERROR_CODES.AMBIGUOUS_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'Valor entero inválido o ambiguo.',
                path
            })
        );
    }

    if (valueType === 'string') {
        const strCheck = validateScalarString(rawValue, { path, allowEmpty: false });
        if (isErr(strCheck)) {
            return strCheck;
        }
        const trimmed = rawValue.trim();
        const changed = trimmed !== rawValue;
        return ok({
            normalized: trimmed,
            originalPreserved: preserveOriginal && changed ? rawValue : null,
            changed
        });
    }

    if (valueType === 'string-list') {
        if (!Array.isArray(rawValue)) {
            return err(
                createDomainError({
                    code: ERROR_CODES.INVALID_TYPE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: 'Se esperaba un arreglo de cadenas.',
                    path
                })
            );
        }
        const out = [];
        let anyChanged = false;
        for (let i = 0; i < rawValue.length; i += 1) {
            const itemCheck = validateScalarString(rawValue[i], { path: `${path}[${i}]`, allowEmpty: false });
            if (isErr(itemCheck)) {
                return itemCheck;
            }
            const trimmed = rawValue[i].trim();
            if (trimmed !== rawValue[i]) {
                anyChanged = true;
            }
            out.push(trimmed);
        }
        return ok({
            normalized: out,
            originalPreserved: preserveOriginal && anyChanged ? [...rawValue] : null,
            changed: anyChanged
        });
    }

    if (rawValue === null || rawValue === undefined || rawValue === REDACTED_MARKER) {
        return err(
            createDomainError({
                code: NORMALIZER_ERROR_CODES.INVALID_ENTRY,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: 'Valor raw inválido para entrada normalizable.',
                path
            })
        );
    }

    return ok({ normalized: rawValue, originalPreserved: null, changed: false });
}

/**
 * Normaliza un conjunto controlado de entradas/declaraciones hacia un documento IR v1.0.0 válido.
 * Detecta negaciones, contradicciones y conserva procedencia, valores originales y estados unknown.
 * @param {object} input
 * @param {string} input.irId
 * @param {string} input.createdAt
 * @param {string} [input.inputOrigin]
 * @param {string} [input.completeness]
 * @param {object} input.targetProfile
 * @param {Array<object>} input.entries
 * @param {Record<string, string>} [input.applicabilityByDomain]
 * @param {Record<string, string>} [input.domainCompleteness]
 * @param {Array<{ lineNumber: number, redactedText: string }>} [input.unrecognizedLines]
 * @param {number} [input.secretsRedactedCount]
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function normalizeToIr(input) {
    if (!input || typeof input !== 'object' || Array.isArray(input)) {
        return err(
            createDomainError({
                code: NORMALIZER_ERROR_CODES.INVALID_ENTRY,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'La entrada del normalizador debe ser un objeto válido.',
                path: 'normalizerInput'
            })
        );
    }

    if (!Array.isArray(input.entries)) {
        return err(
            createDomainError({
                code: NORMALIZER_ERROR_CODES.INVALID_ENTRY,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'normalizerInput.entries debe ser un arreglo de declaraciones.',
                path: 'normalizerInput.entries'
            })
        );
    }

    const unrecRedactRes = inspectAndRedactJson(
        input.unrecognizedLines || [],
        { basePath: 'normalizerInput.unrecognizedLines', collapseTrackedValues: false }
    );
    if (isErr(unrecRedactRes)) {
        return unrecRedactRes;
    }

    const sanitizedUnrecognized = unrecRedactRes.value.sanitizedValue;
    const errors = [];
    const trace = [];
    const seenByPath = new Map();
    const sections = {};
    const explicitApplicability = copySafeDomainMap(
        input.applicabilityByDomain,
        'applicabilityByDomain',
        errors
    );
    const inferredApplicability = { ...explicitApplicability };
    const inferredCompleteness = copySafeDomainMap(
        input.domainCompleteness,
        'domainCompleteness',
        errors
    );
    let redactedNodesCount = Number.isInteger(input.secretsRedactedCount) ? input.secretsRedactedCount : 0;
    redactedNodesCount += unrecRedactRes.value.secretsRedactedCount;

    for (let i = 0; i < input.entries.length; i += 1) {
        const rawEntry = input.entries[i];
        const entryPath = `entries[${i}]`;

        if (!rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) {
            errors.push(
                createDomainError({
                    code: NORMALIZER_ERROR_CODES.INVALID_ENTRY,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: 'Cada entrada debe ser un objeto.',
                    path: entryPath
                })
            );
            continue;
        }

        const forbiddenEntryKey = Object.getOwnPropertyNames(rawEntry).find((k) => FORBIDDEN_KEYS.has(k));
        if (forbiddenEntryKey) {
            errors.push(
                createDomainError({
                    code: ERROR_CODES.JSON_PROTOTYPE_POLLUTION,
                    category: ERROR_CATEGORIES.JSON_SECURITY,
                    message: `Clave de entrada prohibida por seguridad: "${forbiddenEntryKey}".`,
                    path: `${entryPath}.${forbiddenEntryKey}`
                })
            );
            continue;
        }

        let sanitizedEntryValue = rawEntry.value;
        let valueHadInlineSecret = false;
        if (rawEntry.value !== undefined && rawEntry.value !== null) {
            const valRedactRes = inspectAndRedactJson(
                { entryValue: rawEntry.value },
                { basePath: `${entryPath}.value`, collapseTrackedValues: false }
            );
            if (isErr(valRedactRes)) {
                return valRedactRes;
            }
            sanitizedEntryValue = valRedactRes.value.sanitizedValue.entryValue;
            valueHadInlineSecret =
                valRedactRes.value.secretsRedactedCount > 0 || sanitizedEntryValue === REDACTED_MARKER;
        }

        let sanitizedEntryMeta = null;
        let metaRedactCount = 0;
        if (rawEntry.nonSensitiveMetadata !== undefined && rawEntry.nonSensitiveMetadata !== null) {
            const metaRedactRes = inspectAndRedactJson(rawEntry.nonSensitiveMetadata, {
                basePath: `${entryPath}.nonSensitiveMetadata`,
                collapseTrackedValues: false
            });
            if (isErr(metaRedactRes)) {
                return metaRedactRes;
            }
            sanitizedEntryMeta = metaRedactRes.value.sanitizedValue;
            metaRedactCount = metaRedactRes.value.secretsRedactedCount;
        }

        let sanitizedEntryProvenance = rawEntry.provenance;
        let provRedactCount = 0;
        if (
            rawEntry.provenance !== undefined &&
            rawEntry.provenance !== null &&
            typeof rawEntry.provenance === 'object' &&
            !Array.isArray(rawEntry.provenance)
        ) {
            const cleanProvInput = {};
            let hasForbiddenProvKey = false;
            for (const pKey of Object.getOwnPropertyNames(rawEntry.provenance)) {
                if (FORBIDDEN_KEYS.has(pKey)) {
                    errors.push(
                        createDomainError({
                            code: ERROR_CODES.JSON_PROTOTYPE_POLLUTION,
                            category: ERROR_CATEGORIES.JSON_SECURITY,
                            message: `Clave de procedencia prohibida por seguridad: "${pKey}".`,
                            path: `${entryPath}.provenance.${pKey}`
                        })
                    );
                    hasForbiddenProvKey = true;
                } else if (rawEntry.provenance[pKey] !== undefined) {
                    cleanProvInput[pKey] = rawEntry.provenance[pKey];
                }
            }
            if (hasForbiddenProvKey) {
                continue;
            }
            const provRedactRes = inspectAndRedactJson(cleanProvInput, {
                basePath: `${entryPath}.provenance`,
                collapseTrackedValues: false
            });
            if (isErr(provRedactRes)) {
                return provRedactRes;
            }
            sanitizedEntryProvenance = provRedactRes.value.sanitizedValue;
            provRedactCount = provRedactRes.value.secretsRedactedCount;
        }

        const entry = {
            ...rawEntry,
            value: sanitizedEntryValue,
            nonSensitiveMetadata: sanitizedEntryMeta,
            provenance: sanitizedEntryProvenance
        };

        const domainCheck = validateScalarString(entry.domain, { path: `${entryPath}.domain` });
        const fieldCheck = validateScalarString(entry.field, { path: `${entryPath}.field` });
        if (isErr(domainCheck) || isErr(fieldCheck)) {
            if (isErr(domainCheck)) errors.push(...domainCheck.errors);
            if (isErr(fieldCheck)) errors.push(...fieldCheck.errors);
            continue;
        }

        const domain = entry.domain.trim();
        const field = entry.field.trim();
        if (FORBIDDEN_KEYS.has(domain) || FORBIDDEN_KEYS.has(field)) {
            errors.push(
                createDomainError({
                    code: ERROR_CODES.JSON_PROTOTYPE_POLLUTION,
                    category: ERROR_CATEGORIES.JSON_SECURITY,
                    message: `Nombre de dominio o campo prohibido por seguridad: "${domain}.${field}".`,
                    path: `${entryPath}`
                })
            );
            continue;
        }
        const fullKey = `${domain}.${field}`;

        const isUnknownEntry = entry.knowledgeState === KNOWLEDGE_STATES.UNKNOWN;
        const isNegated = Boolean(entry.negated) || entry.knowledgeState === KNOWLEDGE_STATES.NULL;
        const isRedacted = Boolean(entry.isRedacted || (entry.redaction && entry.redaction.isRedacted));
        const hasExplicitValue = rawEntry.value !== undefined && rawEntry.value !== null;

        if (!Object.prototype.hasOwnProperty.call(explicitApplicability, domain)) {
            if (!Object.prototype.hasOwnProperty.call(inferredApplicability, domain)) {
                inferredApplicability[domain] = entry.applicabilityHint
                    || (isUnknownEntry ? APPLICABILITY_STATES.UNDETERMINED : APPLICABILITY_STATES.APPLICABLE);
            } else if (
                inferredApplicability[domain] === APPLICABILITY_STATES.UNDETERMINED &&
                !isUnknownEntry
            ) {
                inferredApplicability[domain] = entry.applicabilityHint || APPLICABILITY_STATES.APPLICABLE;
            }
        }
        if (!Object.prototype.hasOwnProperty.call(inferredCompleteness, domain)) {
            inferredCompleteness[domain] = input.completeness || COMPLETENESS_STATES.PARTIAL;
        }

        if (isUnknownEntry && (isNegated || isRedacted || hasExplicitValue)) {
            errors.push(
                createDomainError({
                    code: NORMALIZER_ERROR_CODES.CONTRADICTION_DETECTED,
                    category: ERROR_CATEGORIES.IR_STRUCTURE,
                    message: `Entrada contradictoria en "${fullKey}": knowledgeState "unknown" no admite negación, redacción ni valor definido.`,
                    path: fullKey
                })
            );
            continue;
        }

        if (isNegated && (hasExplicitValue || isRedacted)) {
            errors.push(
                createDomainError({
                    code: NORMALIZER_ERROR_CODES.CONTRADICTION_DETECTED,
                    category: ERROR_CATEGORIES.IR_STRUCTURE,
                    message: `Entrada contradictoria en "${fullKey}": declara negación junto con valor o redacción.`,
                    path: fullKey
                })
            );
            continue;
        }

        let provenanceObj = null;
        if (entry.provenance !== undefined && entry.provenance !== null) {
            if (typeof entry.provenance !== 'object' || Array.isArray(entry.provenance)) {
                errors.push(
                    createDomainError({
                        code: ERROR_CODES.IR_INVALID_PROVENANCE,
                        category: ERROR_CATEGORIES.IR_PROVENANCE,
                        message: `Procedencia inválida en "${fullKey}".`,
                        path: `${entryPath}.provenance`
                    })
                );
                continue;
            }
            try {
                provenanceObj = createProvenance({
                    sourceType: entry.provenance.sourceType,
                    sourceRef: entry.provenance.sourceRef,
                    redactedSnippet: entry.provenance.redactedSnippet ?? null,
                    parserRuleId: entry.provenance.parserRuleId ?? null,
                    negationObserved: isNegated || Boolean(entry.provenance.negationObserved)
                });
            } catch {
                errors.push(
                    createDomainError({
                        code: ERROR_CODES.IR_INVALID_PROVENANCE,
                        category: ERROR_CATEGORIES.IR_PROVENANCE,
                        message: `Procedencia inválida en "${fullKey}".`,
                        path: `${entryPath}.provenance`
                    })
                );
                continue;
            }
        }

        let trackedNode;

        if (isUnknownEntry) {
            trackedNode = createUnknownValue(provenanceObj);
            trace.push({
                path: fullKey,
                action: 'preserved-unknown',
                knowledgeState: KNOWLEDGE_STATES.UNKNOWN,
                sourceRef: provenanceObj ? provenanceObj.sourceRef : null
            });
        } else if (isRedacted || valueHadInlineSecret || (isSensitiveFieldName(field) && hasExplicitValue)) {
            if (!provenanceObj) {
                errors.push(
                    createDomainError({
                        code: ERROR_CODES.IR_MISSING_PROVENANCE,
                        category: ERROR_CATEGORIES.IR_PROVENANCE,
                        message: `El campo redactado "${fullKey}" requiere procedencia segura.`,
                        path: `${entryPath}.provenance`
                    })
                );
                continue;
            }
            let safeProvenance = provenanceObj;
            if (
                typeof rawEntry.value === 'string' &&
                rawEntry.value.length > 0 &&
                provenanceObj.redactedSnippet &&
                provenanceObj.redactedSnippet.includes(rawEntry.value)
            ) {
                safeProvenance = createProvenance({
                    sourceType: provenanceObj.sourceType,
                    sourceRef: provenanceObj.sourceRef,
                    redactedSnippet: provenanceObj.redactedSnippet.split(rawEntry.value).join(REDACTED_MARKER),
                    parserRuleId: provenanceObj.parserRuleId,
                    negationObserved: provenanceObj.negationObserved
                });
            }
            const meta = entry.nonSensitiveMetadata && typeof entry.nonSensitiveMetadata === 'object'
                ? entry.nonSensitiveMetadata
                : null;
            trackedNode = createRedactedValue(safeProvenance, meta);
            if (!entry.alreadyCountedRedaction) {
                redactedNodesCount += 1;
            }
            redactedNodesCount += metaRedactCount;
            trace.push({
                path: fullKey,
                action: isRedacted ? 'preserved-redacted-present' : 'redacted-sensitive-field',
                knowledgeState: KNOWLEDGE_STATES.PRESENT,
                sourceRef: safeProvenance.sourceRef
            });
        } else if (isNegated) {
            if (!provenanceObj) {
                errors.push(
                    createDomainError({
                        code: ERROR_CODES.IR_MISSING_PROVENANCE,
                        category: ERROR_CATEGORIES.IR_PROVENANCE,
                        message: `La negación explícita de "${fullKey}" requiere procedencia.`,
                        path: `${entryPath}.provenance`
                    })
                );
                continue;
            }
            redactedNodesCount += metaRedactCount;
            if (!entry.alreadyCountedRedaction) {
                redactedNodesCount += provRedactCount;
            }
            trackedNode = createNullValue(provenanceObj);
            trace.push({
                path: fullKey,
                action: 'recorded-explicit-negation',
                knowledgeState: KNOWLEDGE_STATES.NULL,
                sourceRef: provenanceObj.sourceRef
            });
        } else {
            if (!provenanceObj) {
                errors.push(
                    createDomainError({
                        code: ERROR_CODES.IR_MISSING_PROVENANCE,
                        category: ERROR_CATEGORIES.IR_PROVENANCE,
                        message: `El campo "${fullKey}" requiere procedencia.`,
                        path: `${entryPath}.provenance`
                    })
                );
                continue;
            }
            redactedNodesCount += metaRedactCount;
            if (!entry.alreadyCountedRedaction) {
                redactedNodesCount += provRedactCount;
            }
            const normRes = normalizeControlledValue(
                entry.value,
                entry.valueType || 'raw',
                Boolean(entry.preserveOriginal),
                fullKey
            );
            if (isErr(normRes)) {
                errors.push(...normRes.errors);
                continue;
            }
            const baseMeta = entry.nonSensitiveMetadata && typeof entry.nonSensitiveMetadata === 'object'
                ? { ...entry.nonSensitiveMetadata }
                : {};
            if (normRes.value.originalPreserved !== null) {
                baseMeta.originalValue = normRes.value.originalPreserved;
            }
            const finalMeta = Object.keys(baseMeta).length > 0 ? baseMeta : null;
            try {
                trackedNode = createPresentValue(normRes.value.normalized, provenanceObj, finalMeta);
            } catch {
                errors.push(
                    createDomainError({
                        code: NORMALIZER_ERROR_CODES.INVALID_ENTRY,
                        category: ERROR_CATEGORIES.IR_STRUCTURE,
                        message: `No se pudo construir TrackedValue válido para "${fullKey}".`,
                        path: fullKey
                    })
                );
                continue;
            }
            trace.push({
                path: fullKey,
                action: normRes.value.changed ? 'normalized-with-original' : 'accepted-as-is',
                knowledgeState: KNOWLEDGE_STATES.PRESENT,
                sourceRef: provenanceObj.sourceRef
            });
        }

        if (seenByPath.has(fullKey)) {
            const prev = seenByPath.get(fullKey);
            const sameState = prev.knowledgeState === trackedNode.knowledgeState;
            const sameRedaction = prev.redaction.isRedacted === trackedNode.redaction.isRedacted;
            const sameValue = deterministicEqual(prev.value, trackedNode.value);

            if (!sameState || !sameRedaction || !sameValue) {
                errors.push(
                    createDomainError({
                        code: NORMALIZER_ERROR_CODES.CONTRADICTION_DETECTED,
                        category: ERROR_CATEGORIES.IR_STRUCTURE,
                        message: `Contradicción detectada en "${fullKey}" entre ${prev.provenance ? prev.provenance.sourceRef : 'prev'} y ${trackedNode.provenance ? trackedNode.provenance.sourceRef : 'new'}.`,
                        path: fullKey
                    })
                );
                continue;
            }

            trace.push({
                path: fullKey,
                action: 'idempotent-duplicate-ignored',
                knowledgeState: trackedNode.knowledgeState,
                sourceRef: trackedNode.provenance ? trackedNode.provenance.sourceRef : null
            });
            continue;
        }

        seenByPath.set(fullKey, trackedNode);
        if (!sections[domain]) {
            sections[domain] = {};
        }
        sections[domain][field] = trackedNode;
    }

    if (errors.length > 0) {
        return err(errors);
    }

    const irDoc = createIrDocument({
        irId: input.irId,
        createdAt: input.createdAt,
        inputOrigin: input.inputOrigin || INPUT_ORIGINS.PARSER,
        completeness: input.completeness || COMPLETENESS_STATES.PARTIAL,
        targetProfile: input.targetProfile,
        sections,
        applicabilityByDomain: inferredApplicability,
        domainCompleteness: inferredCompleteness,
        unrecognizedLines: sanitizedUnrecognized,
        secretsRedactedCount: redactedNodesCount
    });

    const validationRes = validateIrDocument(irDoc);
    if (isErr(validationRes)) {
        return validationRes;
    }

    return ok(
        deepFreeze({
            document: validationRes.value,
            trace,
            stats: {
                normalizedFieldsCount: seenByPath.size,
                secretsRedactedCount: redactedNodesCount
            }
        })
    );
}
