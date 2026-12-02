import { OPERATIONAL_LIMITS } from '../common/limits.js';
import { ERROR_CATEGORIES, ERROR_CODES, createDomainError } from '../common/errors.js';
import { ok, err, isErr } from '../common/result.js';
import { validateScalarString } from '../validators/input-validators.js';
import {
    IR_SUPPORTED_MAJOR,
    TRACKED_VALUE_KIND,
    REDACTED_MARKER,
    KNOWLEDGE_STATES,
    APPLICABILITY_STATES,
    COMPLETENESS_STATES,
    INPUT_ORIGINS,
    PROVENANCE_SOURCE_TYPES,
    REDACTION_REASONS,
    SUPPORTED_VENDORS,
    FORBIDDEN_METADATA_SECRET_KEYS
} from './ir-schema.js';
import { isTrackedValueCandidate } from './ir-value.js';

const SEMVER_REGEX = /^(\d+)\.(\d+)\.(\d+)$/;
const ISO_8601_REGEX = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
const FORBIDDEN_METADATA_KEY_SET = new Set(FORBIDDEN_METADATA_SECRET_KEYS);
const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const KNOWLEDGE_SET = new Set(Object.values(KNOWLEDGE_STATES));
const APPLICABILITY_SET = new Set(Object.values(APPLICABILITY_STATES));
const COMPLETENESS_SET = new Set(Object.values(COMPLETENESS_STATES));
const ORIGIN_SET = new Set(Object.values(INPUT_ORIGINS));
const PROVENANCE_TYPE_SET = new Set(Object.values(PROVENANCE_SOURCE_TYPES));
const REDACTION_REASON_SET = new Set(Object.values(REDACTION_REASONS));
const VENDOR_SET = new Set(Object.values(SUPPORTED_VENDORS));

/**
 * Comprueba si un valor es un objeto plano no nulo ni arreglo con prototipo seguro.
 * @param {unknown} val
 * @returns {boolean}
 */
function isPlainObject(val) {
    if (val === null || typeof val !== 'object' || Array.isArray(val)) {
        return false;
    }
    const proto = Object.getPrototypeOf(val);
    return proto === Object.prototype || proto === null;
}

/**
 * Detecta claves propias asociadas a prototype pollution en un objeto.
 * @param {object} obj
 * @param {string} basePath
 * @param {object[]} errors
 * @returns {boolean}
 */
function collectForbiddenOwnKeys(obj, basePath, errors) {
    let found = false;
    for (const key of Object.getOwnPropertyNames(obj)) {
        if (FORBIDDEN_JSON_KEYS.has(key)) {
            errors.push(
                createDomainError({
                    code: ERROR_CODES.JSON_PROTOTYPE_POLLUTION,
                    category: ERROR_CATEGORIES.JSON_SECURITY,
                    message: `Clave JSON prohibida por seguridad en IR: "${key}".`,
                    path: `${basePath}.${key}`,
                    details: { forbiddenKey: key }
                })
            );
            found = true;
        }
    }
    return found;
}

/**
 * Valida cadenas escalares y prohíbe el marcador [REDACTED] dentro de valores funcionales.
 * @param {unknown} rootValue
 * @param {string} basePath
 * @param {object[]} errors
 * @param {object} [options]
 * @param {boolean} [options.forbidRedactedMarker]
 * @param {boolean} [options.forbidSecretKeys]
 */
function validateValueTree(
    rootValue,
    basePath,
    errors,
    { forbidRedactedMarker = true, forbidSecretKeys = false } = {}
) {
    const stack = [{ node: rootValue, path: basePath, depth: 1 }];

    while (stack.length > 0) {
        const { node, path, depth } = stack.pop();

        if (depth > OPERATIONAL_LIMITS.JSON_MAX_DEPTH) {
            errors.push(
                createDomainError({
                    code: ERROR_CODES.JSON_DEPTH_EXCEEDED,
                    category: ERROR_CATEGORIES.IR_STRUCTURE,
                    message: `La estructura interna excede la profundidad máxima de ${OPERATIONAL_LIMITS.JSON_MAX_DEPTH}.`,
                    path
                })
            );
            continue;
        }

        if (typeof node === 'string') {
            if (forbidRedactedMarker && node.trim() === REDACTED_MARKER) {
                errors.push(
                    createDomainError({
                        code: ERROR_CODES.IR_REDACTED_MARKER_AS_VALUE,
                        category: ERROR_CATEGORIES.IR_REDACTION,
                        message: 'El marcador [REDACTED] no puede almacenarse como valor funcional del campo.',
                        path
                    })
                );
                continue;
            }
            const scalarCheck = validateScalarString(node, { path, allowEmpty: true });
            if (isErr(scalarCheck)) {
                errors.push(...scalarCheck.errors);
            }
            continue;
        }

        if (typeof node === 'number') {
            if (!Number.isFinite(node)) {
                errors.push(
                    createDomainError({
                        code: ERROR_CODES.INVALID_TYPE,
                        category: ERROR_CATEGORIES.IR_STRUCTURE,
                        message: 'Los valores numéricos del IR deben ser finitos.',
                        path
                    })
                );
            }
            continue;
        }

        if (typeof node === 'boolean' || node === null) {
            continue;
        }

        if (node === undefined) {
            errors.push(
                createDomainError({
                    code: ERROR_CODES.IR_INVALID_SCHEMA,
                    category: ERROR_CATEGORIES.IR_STRUCTURE,
                    message: 'No se permiten valores undefined dentro del IR.',
                    path
                })
            );
            continue;
        }

        if (Array.isArray(node)) {
            for (let i = node.length - 1; i >= 0; i -= 1) {
                stack.push({ node: node[i], path: `${path}[${i}]`, depth: depth + 1 });
            }
            continue;
        }

        if (typeof node === 'object') {
            if (!isPlainObject(node)) {
                errors.push(
                    createDomainError({
                        code: ERROR_CODES.IR_INVALID_SCHEMA,
                        category: ERROR_CATEGORIES.IR_STRUCTURE,
                        message: 'El valor en el IR debe ser un objeto plano.',
                        path
                    })
                );
                continue;
            }
            const keys = Object.getOwnPropertyNames(node);
            for (let i = keys.length - 1; i >= 0; i -= 1) {
                const key = keys[i];
                if (FORBIDDEN_JSON_KEYS.has(key)) {
                    errors.push(
                        createDomainError({
                            code: ERROR_CODES.JSON_PROTOTYPE_POLLUTION,
                            category: ERROR_CATEGORIES.JSON_SECURITY,
                            message: `Clave JSON prohibida por seguridad en IR: "${key}".`,
                            path: `${path}.${key}`,
                            details: { forbiddenKey: key }
                        })
                    );
                    continue;
                }
                if (forbidSecretKeys && FORBIDDEN_METADATA_KEY_SET.has(key.toLowerCase())) {
                    errors.push(
                        createDomainError({
                            code: ERROR_CODES.IR_FORBIDDEN_CREDENTIAL_KEY,
                            category: ERROR_CATEGORIES.SECURITY_SECRET,
                            message: `Clave sensible "${key}" prohibida en metadatos no secretos del IR.`,
                            path: `${path}.${key}`
                        })
                    );
                    continue;
                }
                stack.push({ node: node[key], path: `${path}.${key}`, depth: depth + 1 });
            }
        }
    }
}

/**
 * Valida un objeto de procedencia (Provenance).
 * @param {unknown} provenance
 * @param {string} path
 * @param {object[]} errors
 */
function validateProvenance(provenance, path, errors) {
    if (!isPlainObject(provenance)) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_PROVENANCE,
                category: ERROR_CATEGORIES.IR_PROVENANCE,
                message: 'Los metadatos de procedencia deben ser un objeto válido.',
                path
            })
        );
        return;
    }

    collectForbiddenOwnKeys(provenance, path, errors);

    if (!PROVENANCE_TYPE_SET.has(provenance.sourceType)) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_PROVENANCE,
                category: ERROR_CATEGORIES.IR_PROVENANCE,
                message: `sourceType de procedencia inválido: ${String(provenance.sourceType)}.`,
                path: `${path}.sourceType`
            })
        );
    }

    const refCheck = validateScalarString(provenance.sourceRef, {
        path: `${path}.sourceRef`,
        allowEmpty: false
    });
    if (isErr(refCheck)) {
        errors.push(...refCheck.errors);
    }

    if (provenance.redactedSnippet !== null && provenance.redactedSnippet !== undefined) {
        const snippetCheck = validateScalarString(provenance.redactedSnippet, {
            path: `${path}.redactedSnippet`,
            allowEmpty: true
        });
        if (isErr(snippetCheck)) {
            errors.push(...snippetCheck.errors);
        }
    }

    if (provenance.parserRuleId !== null && provenance.parserRuleId !== undefined) {
        const ruleCheck = validateScalarString(provenance.parserRuleId, {
            path: `${path}.parserRuleId`,
            allowEmpty: false
        });
        if (isErr(ruleCheck)) {
            errors.push(...ruleCheck.errors);
        }
    }

    if (
        provenance.negationObserved !== undefined &&
        typeof provenance.negationObserved !== 'boolean'
    ) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_PROVENANCE,
                category: ERROR_CATEGORIES.IR_PROVENANCE,
                message: 'negationObserved debe ser booleano.',
                path: `${path}.negationObserved`
            })
        );
    }
}

/**
 * Valida un nodo TrackedValue completo, incluyendo consistencia de redacción y procedencia.
 * @param {object} node
 * @param {string} path
 * @param {object[]} errors
 */
function validateTrackedValue(node, path, errors) {
    if (!isPlainObject(node)) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_SCHEMA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: 'Todo TrackedValue debe ser un objeto plano.',
                path
            })
        );
        return;
    }

    collectForbiddenOwnKeys(node, path, errors);

    if (node.kind !== TRACKED_VALUE_KIND) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_SCHEMA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: `kind inválido en TrackedValue; se esperaba "${TRACKED_VALUE_KIND}".`,
                path: `${path}.kind`
            })
        );
    }

    if (!KNOWLEDGE_SET.has(node.knowledgeState)) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_KNOWLEDGE_STATE,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: `knowledgeState inválido: "${String(node.knowledgeState)}". Solo se permite present, null o unknown.`,
                path: `${path}.knowledgeState`
            })
        );
        return;
    }

    if (!isPlainObject(node.redaction) || typeof node.redaction.isRedacted !== 'boolean') {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_REDACTION_INCONSISTENT,
                category: ERROR_CATEGORIES.IR_REDACTION,
                message: 'Todo TrackedValue debe incluir un objeto redaction válido con isRedacted booleano.',
                path: `${path}.redaction`
            })
        );
        return;
    }

    collectForbiddenOwnKeys(node.redaction, `${path}.redaction`, errors);

    const { isRedacted, reason } = node.redaction;

    if (isRedacted) {
        if (node.knowledgeState !== KNOWLEDGE_STATES.PRESENT) {
            errors.push(
                createDomainError({
                    code: ERROR_CODES.IR_REDACTION_INCONSISTENT,
                    category: ERROR_CATEGORIES.IR_REDACTION,
                    message: 'Un valor redactado debe mantener knowledgeState en "present".',
                    path: `${path}.knowledgeState`
                })
            );
        }
        if (node.value !== null) {
            errors.push(
                createDomainError({
                    code: ERROR_CODES.IR_REDACTION_INCONSISTENT,
                    category: ERROR_CATEGORIES.IR_REDACTION,
                    message: 'Un valor redactado debe tener value estrictamente igual a null (nunca texto literal ni [REDACTED]).',
                    path: `${path}.value`
                })
            );
        }
        if (!REDACTION_REASON_SET.has(reason)) {
            errors.push(
                createDomainError({
                    code: ERROR_CODES.IR_REDACTION_INCONSISTENT,
                    category: ERROR_CATEGORIES.IR_REDACTION,
                    message: 'Un valor redactado debe declarar redaction.reason válido ("secret-detected").',
                    path: `${path}.redaction.reason`
                })
            );
        }
        if (node.provenance === null || node.provenance === undefined) {
            errors.push(
                createDomainError({
                    code: ERROR_CODES.IR_MISSING_PROVENANCE,
                    category: ERROR_CATEGORIES.IR_PROVENANCE,
                    message: 'Un valor redactado debe conservar procedencia segura.',
                    path: `${path}.provenance`
                })
            );
        } else {
            validateProvenance(node.provenance, `${path}.provenance`, errors);
        }
    } else {
        if (reason !== null) {
            errors.push(
                createDomainError({
                    code: ERROR_CODES.IR_REDACTION_INCONSISTENT,
                    category: ERROR_CATEGORIES.IR_REDACTION,
                    message: 'Si isRedacted es false, redaction.reason debe ser null.',
                    path: `${path}.redaction.reason`
                })
            );
        }

        if (node.knowledgeState === KNOWLEDGE_STATES.PRESENT) {
            if (node.value === null || node.value === undefined) {
                errors.push(
                    createDomainError({
                        code: ERROR_CODES.IR_INVALID_STATE_VALUE_COMBINATION,
                        category: ERROR_CATEGORIES.IR_STRUCTURE,
                        message: 'Un campo "present" no redactado no puede tener value null ni undefined.',
                        path: `${path}.value`
                    })
                );
            } else {
                validateValueTree(node.value, `${path}.value`, errors, {
                    forbidRedactedMarker: true,
                    forbidSecretKeys: false
                });
            }

            if (node.provenance === null || node.provenance === undefined) {
                errors.push(
                    createDomainError({
                        code: ERROR_CODES.IR_MISSING_PROVENANCE,
                        category: ERROR_CATEGORIES.IR_PROVENANCE,
                        message: 'Todo campo "present" requiere metadatos de procedencia.',
                        path: `${path}.provenance`
                    })
                );
            } else {
                validateProvenance(node.provenance, `${path}.provenance`, errors);
            }
        } else if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
            if (node.value !== null) {
                errors.push(
                    createDomainError({
                        code: ERROR_CODES.IR_INVALID_STATE_VALUE_COMBINATION,
                        category: ERROR_CATEGORIES.IR_STRUCTURE,
                        message: 'Un campo con knowledgeState "null" debe tener value estrictamente null.',
                        path: `${path}.value`
                    })
                );
            }
            if (node.provenance === null || node.provenance === undefined) {
                errors.push(
                    createDomainError({
                        code: ERROR_CODES.IR_MISSING_PROVENANCE,
                        category: ERROR_CATEGORIES.IR_PROVENANCE,
                        message: 'La ausencia explícita ("null") requiere procedencia que la respalde.',
                        path: `${path}.provenance`
                    })
                );
            } else {
                validateProvenance(node.provenance, `${path}.provenance`, errors);
            }
        } else if (node.knowledgeState === KNOWLEDGE_STATES.UNKNOWN) {
            if (node.value !== null) {
                errors.push(
                    createDomainError({
                        code: ERROR_CODES.IR_INVALID_STATE_VALUE_COMBINATION,
                        category: ERROR_CATEGORIES.IR_STRUCTURE,
                        message: 'Un campo "unknown" debe representar su valor serializado como null.',
                        path: `${path}.value`
                    })
                );
            }
            if (node.provenance !== null && node.provenance !== undefined) {
                validateProvenance(node.provenance, `${path}.provenance`, errors);
            }
        }
    }

    if (node.nonSensitiveMetadata !== null && node.nonSensitiveMetadata !== undefined) {
        if (!isPlainObject(node.nonSensitiveMetadata)) {
            errors.push(
                createDomainError({
                    code: ERROR_CODES.IR_INVALID_SCHEMA,
                    category: ERROR_CATEGORIES.IR_STRUCTURE,
                    message: 'nonSensitiveMetadata debe ser null o un objeto plano.',
                    path: `${path}.nonSensitiveMetadata`
                })
            );
        } else {
            validateValueTree(node.nonSensitiveMetadata, `${path}.nonSensitiveMetadata`, errors, {
                forbidRedactedMarker: false,
                forbidSecretKeys: true
            });
        }
    }
}

/**
 * Valida la versión SemVer y compatibilidad MAJOR del documento IR.
 * @param {unknown} version
 * @param {object[]} errors
 */
function validateIrVersion(version, errors) {
    if (typeof version !== 'string' || version.trim().length === 0) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_SCHEMA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: 'irSchemaVersion es obligatorio y debe ser una cadena SemVer.',
                path: 'irSchemaVersion'
            })
        );
        return;
    }

    const match = SEMVER_REGEX.exec(version);
    if (!match) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_UNSUPPORTED_VERSION,
                category: ERROR_CATEGORIES.IR_VERSION,
                message: `Formato de versión IR inválido: "${version}". Se esperaba SemVer (X.Y.Z).`,
                path: 'irSchemaVersion'
            })
        );
        return;
    }

    const major = Number.parseInt(match[1], 10);
    if (major !== IR_SUPPORTED_MAJOR) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_UNSUPPORTED_VERSION,
                category: ERROR_CATEGORIES.IR_VERSION,
                message: `Versión MAJOR de IR no soportada: ${major}. Versión soportada: ${IR_SUPPORTED_MAJOR}.x.x.`,
                path: 'irSchemaVersion',
                details: { major, supportedMajor: IR_SUPPORTED_MAJOR }
            })
        );
    }
}

/**
 * Valida sourceMetadata y targetProfile del IR.
 * @param {unknown} metadata
 * @param {object[]} errors
 */
function validateSourceMetadata(metadata, errors) {
    const basePath = 'sourceMetadata';
    if (!isPlainObject(metadata)) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_SCHEMA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: 'sourceMetadata es obligatorio y debe ser un objeto.',
                path: basePath
            })
        );
        return;
    }

    collectForbiddenOwnKeys(metadata, basePath, errors);

    const idCheck = validateScalarString(metadata.irId, { path: `${basePath}.irId`, allowEmpty: false });
    if (isErr(idCheck)) {
        errors.push(...idCheck.errors);
    }

    const createdAtCheck = validateScalarString(metadata.createdAt, {
        path: `${basePath}.createdAt`,
        allowEmpty: false
    });
    if (isErr(createdAtCheck)) {
        errors.push(...createdAtCheck.errors);
    } else if (!ISO_8601_REGEX.test(metadata.createdAt) || Number.isNaN(Date.parse(metadata.createdAt))) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_SCHEMA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: 'createdAt debe ser una fecha ISO-8601 válida.',
                path: `${basePath}.createdAt`
            })
        );
    }

    if (!ORIGIN_SET.has(metadata.inputOrigin)) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_SCHEMA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: `inputOrigin inválido: ${String(metadata.inputOrigin)}.`,
                path: `${basePath}.inputOrigin`
            })
        );
    }

    if (!COMPLETENESS_SET.has(metadata.completeness)) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_SCHEMA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: `completeness inválido: ${String(metadata.completeness)}.`,
                path: `${basePath}.completeness`
            })
        );
    }

    if (!Number.isInteger(metadata.secretsRedactedCount) || metadata.secretsRedactedCount < 0) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_SCHEMA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: 'secretsRedactedCount debe ser un entero >= 0.',
                path: `${basePath}.secretsRedactedCount`
            })
        );
    }

    const profilePath = `${basePath}.targetProfile`;
    const profile = metadata.targetProfile;
    if (!isPlainObject(profile)) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_SCHEMA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: 'targetProfile es obligatorio y debe ser un objeto.',
                path: profilePath
            })
        );
        return;
    }

    collectForbiddenOwnKeys(profile, profilePath, errors);

    if (!VENDOR_SET.has(profile.vendor)) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_SCHEMA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: `Fabricante no reconocido en targetProfile.vendor: ${String(profile.vendor)}.`,
                path: `${profilePath}.vendor`
            })
        );
    }

    for (const reqField of ['osFamily', 'osVersion']) {
        const fieldCheck = validateScalarString(profile[reqField], {
            path: `${profilePath}.${reqField}`,
            allowEmpty: false
        });
        if (isErr(fieldCheck)) {
            errors.push(...fieldCheck.errors);
        }
    }

    for (const optField of ['hardwareFamily', 'licenseTier']) {
        if (profile[optField] !== undefined && profile[optField] !== null) {
            const optCheck = validateScalarString(profile[optField], {
                path: `${profilePath}.${optField}`,
                allowEmpty: false
            });
            if (isErr(optCheck)) {
                errors.push(...optCheck.errors);
            }
        }
    }
}

/**
 * Valida mapas por dominio (applicabilityByDomain y domainCompleteness).
 * @param {unknown} mapObj
 * @param {Set<string>} allowedValues
 * @param {string} basePath
 * @param {string} code
 * @param {string} category
 * @param {object[]} errors
 */
function validateDomainEnumMap(mapObj, allowedValues, basePath, code, category, errors) {
    if (!isPlainObject(mapObj)) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_SCHEMA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: `${basePath} debe ser un objeto mapa por dominio.`,
                path: basePath
            })
        );
        return;
    }

    collectForbiddenOwnKeys(mapObj, basePath, errors);

    for (const [domainKey, statusValue] of Object.entries(mapObj)) {
        if (FORBIDDEN_JSON_KEYS.has(domainKey)) {
            continue;
        }
        const keyCheck = validateScalarString(domainKey, {
            path: `${basePath}.${domainKey}`,
            allowEmpty: false
        });
        if (isErr(keyCheck)) {
            errors.push(...keyCheck.errors);
            continue;
        }
        if (!allowedValues.has(statusValue)) {
            errors.push(
                createDomainError({
                    code,
                    category,
                    message: `Estado inválido "${String(statusValue)}" en ${basePath}.${domainKey}.`,
                    path: `${basePath}.${domainKey}`
                })
            );
        }
    }
}

/**
 * Valida todas las secciones del IR asegurando que toda hoja sea un TrackedValue válido.
 * @param {unknown} sections
 * @param {object[]} errors
 */
function validateSections(sections, errors) {
    if (!isPlainObject(sections)) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_SCHEMA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: 'sections es obligatorio y debe ser un objeto.',
                path: 'sections'
            })
        );
        return;
    }

    const stack = [{ node: sections, path: 'sections', depth: 1 }];

    while (stack.length > 0) {
        const { node, path, depth } = stack.pop();

        if (depth > OPERATIONAL_LIMITS.JSON_MAX_DEPTH) {
            errors.push(
                createDomainError({
                    code: ERROR_CODES.JSON_DEPTH_EXCEEDED,
                    category: ERROR_CATEGORIES.IR_STRUCTURE,
                    message: `sections excede la profundidad máxima de ${OPERATIONAL_LIMITS.JSON_MAX_DEPTH}.`,
                    path
                })
            );
            continue;
        }

        if (isTrackedValueCandidate(node)) {
            validateTrackedValue(node, path, errors);
            continue;
        }

        if (Array.isArray(node)) {
            for (let i = node.length - 1; i >= 0; i -= 1) {
                stack.push({ node: node[i], path: `${path}[${i}]`, depth: depth + 1 });
            }
            continue;
        }

        if (isPlainObject(node)) {
            const keys = Object.getOwnPropertyNames(node);
            for (let i = keys.length - 1; i >= 0; i -= 1) {
                const key = keys[i];
                if (FORBIDDEN_JSON_KEYS.has(key)) {
                    errors.push(
                        createDomainError({
                            code: ERROR_CODES.JSON_PROTOTYPE_POLLUTION,
                            category: ERROR_CATEGORIES.JSON_SECURITY,
                            message: `Clave JSON prohibida por seguridad en IR: "${key}".`,
                            path: `${path}.${key}`,
                            details: { forbiddenKey: key }
                        })
                    );
                    continue;
                }
                const keyCheck = validateScalarString(key, {
                    path: `${path}.${key}`,
                    allowEmpty: false
                });
                if (isErr(keyCheck)) {
                    errors.push(...keyCheck.errors);
                    continue;
                }
                stack.push({ node: node[key], path: `${path}.${key}`, depth: depth + 1 });
            }
            continue;
        }

        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_UNTRACKED_LEAF_VALUE,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: 'Todo valor hoja en sections debe envolverse en un TrackedValue con estado y procedencia.',
                path
            })
        );
    }
}

/**
 * Valida la lista de líneas no reconocidas (ya redactadas y acotadas).
 * @param {unknown} lines
 * @param {object[]} errors
 */
function validateUnrecognizedLines(lines, errors) {
    if (!Array.isArray(lines)) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_SCHEMA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: 'unrecognizedLines debe ser un arreglo.',
                path: 'unrecognizedLines'
            })
        );
        return;
    }

    if (lines.length > OPERATIONAL_LIMITS.CLI_MAX_LINES) {
        errors.push(
            createDomainError({
                code: ERROR_CODES.LINE_COUNT_EXCEEDED,
                category: ERROR_CATEGORIES.INPUT_LIMIT,
                message: `unrecognizedLines excede el máximo provisional de ${OPERATIONAL_LIMITS.CLI_MAX_LINES} entradas.`,
                path: 'unrecognizedLines'
            })
        );
        return;
    }

    for (let i = 0; i < lines.length; i += 1) {
        const entry = lines[i];
        const entryPath = `unrecognizedLines[${i}]`;
        if (!isPlainObject(entry)) {
            errors.push(
                createDomainError({
                    code: ERROR_CODES.IR_INVALID_SCHEMA,
                    category: ERROR_CATEGORIES.IR_STRUCTURE,
                    message: 'Cada elemento de unrecognizedLines debe ser un objeto.',
                    path: entryPath
                })
            );
            continue;
        }

        collectForbiddenOwnKeys(entry, entryPath, errors);

        if (
            !Number.isInteger(entry.lineNumber) ||
            entry.lineNumber < 1 ||
            entry.lineNumber > OPERATIONAL_LIMITS.CLI_MAX_LINES
        ) {
            errors.push(
                createDomainError({
                    code: ERROR_CODES.IR_INVALID_SCHEMA,
                    category: ERROR_CATEGORIES.IR_STRUCTURE,
                    message: 'lineNumber en unrecognizedLines debe ser un entero positivo dentro del límite.',
                    path: `${entryPath}.lineNumber`
                })
            );
        }

        const textCheck = validateScalarString(entry.redactedText, {
            path: `${entryPath}.redactedText`,
            allowEmpty: true,
            maxLength: OPERATIONAL_LIMITS.CLI_MAX_LINE_LENGTH
        });
        if (isErr(textCheck)) {
            errors.push(...textCheck.errors);
        }
    }
}

/**
 * Valida estructuralmente un documento IR completo.
 * No realiza conversiones automáticas ni corrige estados inconsistentes.
 * @param {unknown} irDocument
 * @returns {{ ok: true, value: object } | { ok: false, errors: readonly object[] }}
 */
export function validateIrDocument(irDocument) {
    if (irDocument !== null && typeof irDocument === 'object' && !Array.isArray(irDocument) && !isPlainObject(irDocument)) {
        return err(
            createDomainError({
                code: ERROR_CODES.JSON_PROTOTYPE_POLLUTION,
                category: ERROR_CATEGORIES.JSON_SECURITY,
                message: 'El documento IR presenta un prototipo alterado no permitido.',
                path: 'ir'
            })
        );
    }

    if (!isPlainObject(irDocument)) {
        return err(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_SCHEMA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: 'El documento IR debe ser un objeto JSON plano.',
                path: 'ir'
            })
        );
    }

    const errors = [];

    collectForbiddenOwnKeys(irDocument, 'ir', errors);
    validateIrVersion(irDocument.irSchemaVersion, errors);
    validateSourceMetadata(irDocument.sourceMetadata, errors);
    validateDomainEnumMap(
        irDocument.applicabilityByDomain,
        APPLICABILITY_SET,
        'applicabilityByDomain',
        ERROR_CODES.IR_INVALID_APPLICABILITY,
        ERROR_CATEGORIES.IR_STRUCTURE,
        errors
    );
    validateDomainEnumMap(
        irDocument.domainCompleteness,
        COMPLETENESS_SET,
        'domainCompleteness',
        ERROR_CODES.IR_INVALID_SCHEMA,
        ERROR_CATEGORIES.IR_STRUCTURE,
        errors
    );
    validateSections(irDocument.sections, errors);
    validateUnrecognizedLines(irDocument.unrecognizedLines, errors);

    if (errors.length > 0) {
        return err(errors);
    }

    return ok(irDocument);
}
