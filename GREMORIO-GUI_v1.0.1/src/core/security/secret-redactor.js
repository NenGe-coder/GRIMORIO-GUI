import { OPERATIONAL_LIMITS } from '../common/limits.js';
import { ERROR_CATEGORIES, ERROR_CODES, createDomainError } from '../common/errors.js';
import { ok, err, isErr } from '../common/result.js';
import { validateCliTextInput } from '../validators/input-validators.js';
import {
    TRACKED_VALUE_KIND,
    KNOWLEDGE_STATES,
    REDACTION_REASONS,
    REDACTED_MARKER
} from '../ir/ir-schema.js';
import { deepFreeze, isTrackedValueCandidate } from '../ir/ir-value.js';

/**
 * Aviso explícito sobre el alcance de mejor esfuerzo de la detección basada en patrones.
 */
export const SECRET_DETECTION_DISCLAIMER =
    'La detección basada en patrones es de mejor esfuerzo y no garantiza identificar todos los secretos posibles.';

export const REDACTOR_ERROR_CODES = Object.freeze({
    INVALID_JSON_INPUT: 'NCA_REDACTOR_INVALID_JSON_INPUT'
});

const SENSITIVE_KEY_NORMALIZED = new Set([
    'password',
    'passwd',
    'secret',
    'enablesecret',
    'enablepassword',
    'passphrase',
    'privatekey',
    'privkey',
    'apikey',
    'token',
    'authtoken',
    'accesstoken',
    'refreshtoken',
    'clientsecret',
    'psk',
    'presharedkey',
    'snmpcommunity',
    'community',
    'keystring',
    'authkey',
    'credential',
    'bearertoken'
]);

const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const PEM_BEGIN_REGEX = /-----BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE\s+KEY-----/i;
const PEM_END_REGEX = /-----END\s+(?:[A-Z0-9]+\s+)*PRIVATE\s+KEY-----/i;

/**
 * Reglas deterministas de detección en texto plano.
 * Cada regla preserva el prefijo/contexto y redacta únicamente el secreto.
 */
const LINE_SECRET_RULES = Object.freeze([
    {
        id: 'SEC-CLI-ENABLE',
        category: 'device-credential',
        regex: /^(\s*enable(?:\s+algorithm-type\s+\S+)?\s+(?:secret|password)(?:\s+level\s+\d+)?(?:\s+\d+)?\s+)(.+)$/i
    },
    {
        id: 'SEC-CLI-USERNAME',
        category: 'device-credential',
        regex: /^(\s*username\s+\S+(?:\s+privilege\s+\d+)?(?:\s+algorithm-type\s+\S+)?\s+(?:secret|password)(?:\s+\d+)?\s+)(.+)$/i
    },
    {
        id: 'SEC-CLI-SNMP-COMMUNITY',
        category: 'snmp-credential',
        regex: /^(\s*snmp-server\s+community\s+)("[^"]*"|'[^']*'|\S+)(.*)$/i,
        keepSuffix: true
    },
    {
        id: 'SEC-CLI-SNMP-USER-AUTH',
        category: 'snmp-credential',
        regex: /(\bsnmp-server\s+user\b[^\n]*?\bauth\s+(?:md5|sha)\s+)("[^"]*"|'[^']*'|\S+)/gi
    },
    {
        id: 'SEC-CLI-SNMP-USER-PRIV',
        category: 'snmp-credential',
        regex: /(\bsnmp-server\s+user\b[^\n]*?\bpriv\s+(?:des|3des|aes\s+(?:128|192|256))\s+)("[^"]*"|'[^']*'|\S+)/gi
    },
    {
        id: 'SEC-CLI-HOST-SERVER-KEY',
        category: 'shared-key',
        regex: /^(\s*(?:radius-server|tacacs-server)\s+host\s+\S+.*?\skey(?:\s+\d+)?\s+)("[^"]*"|'[^']*'|\S+)(.*)$/i,
        keepSuffix: true
    },
    {
        id: 'SEC-CLI-SERVER-KEY',
        category: 'shared-key',
        regex: /^(\s*(?:(?:tacacs-server|radius-server)\s+key(?:\s+\d+)?\s+|(?:ntp\s+authentication-key\s+\d+\s+\S+|key-string(?:\s+\d+)?)\s+))("[^"]*"|'[^']*'|\S+)(.*)$/i,
        keepSuffix: true
    },
    {
        id: 'SEC-CLI-PASSWORD-DIRECTIVE',
        category: 'device-credential',
        regex: /^(\s*(?:set\s+)?password(?:\s+\d+)?\s+)(.+)$/i
    },
    {
        id: 'SEC-EMBEDDED-ENABLE',
        category: 'device-credential',
        regex: /(\benable(?:\s+algorithm-type\s+\S+)?\s+(?:secret|password)(?:\s+level\s+\d+)?(?:\s+\d+)?\s+)("[^"]*"|'[^']*'|\S+)/gi
    },
    {
        id: 'SEC-EMBEDDED-USERNAME',
        category: 'device-credential',
        regex: /(\busername\s+\S+(?:\s+privilege\s+\d+)?(?:\s+algorithm-type\s+\S+)?\s+(?:secret|password)(?:\s+\d+)?\s+)("[^"]*"|'[^']*'|\S+)/gi
    },
    {
        id: 'SEC-EMBEDDED-SNMP-COMMUNITY',
        category: 'snmp-credential',
        regex: /(\bsnmp-server\s+community\s+)("[^"]*"|'[^']*'|\S+)/gi
    },
    {
        id: 'SEC-EMBEDDED-HOST-SERVER-KEY',
        category: 'shared-key',
        regex: /(\b(?:radius-server|tacacs-server)\s+host\s+\S+[^\n]*?\skey(?:\s+\d+)?\s+)("[^"]*"|'[^']*'|\S+)/gi
    },
    {
        id: 'SEC-EMBEDDED-SERVER-KEY',
        category: 'shared-key',
        regex: /(\b(?:(?:tacacs-server|radius-server)\s+key(?:\s+\d+)?\s+|ntp\s+authentication-key\s+\d+\s+\S+\s+))("[^"]*"|'[^']*'|\S+)/gi
    },
    {
        id: 'SEC-KV-SECRET',
        category: 'key-value-secret',
        regex: /(\b(?:password|passwd|secret|passphrase|api[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|pre[_-]?shared[_-]?key|wpa[_-]?psk|psk|token)\b\s*(?:=|:)\s*)("[^"]*"|'[^']*'|\S+)/gi
    },
    {
        id: 'SEC-BEARER-TOKEN',
        category: 'api-token',
        regex: /(\bBearer\s+)([A-Za-z0-9._~+/=-]{4,})/gi
    },
    {
        id: 'SEC-KNOWN-TOKEN-PREFIX',
        category: 'api-token',
        regex: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|sk_(?:live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,})\b/g
    },
    {
        id: 'SEC-URL-CREDENTIALS',
        category: 'url-credential',
        regex: /(\b[a-z][a-z0-9+.-]*:\/\/[^:\s/@]+:)([^@\s]+)(@)/gi,
        keepSuffix: true
    }
]);

/**
 * Normaliza un nombre de clave para comparación segura sin falsos positivos por guiones/mayúsculas.
 * @param {string} key
 * @returns {string}
 */
function normalizeKeyName(key) {
    return key.toLowerCase().replace(/[_-]/g, '');
}

/**
 * Indica si un nombre de campo o clave corresponde a un campo de credencial/secreto conocido.
 * @param {unknown} key
 * @returns {boolean}
 */
export function isSensitiveFieldName(key) {
    return typeof key === 'string' && SENSITIVE_KEY_NORMALIZED.has(normalizeKeyName(key));
}

/**
 * Determina si un valor de línea ya está redactado explícitamente.
 * @param {string} val
 * @returns {boolean}
 */
function isAlreadyRedactedToken(val) {
    const trimmed = val.trim();
    return trimmed === REDACTED_MARKER || trimmed === `"${REDACTED_MARKER}"` || trimmed === `'${REDACTED_MARKER}'`;
}

/**
 * Redacta secretos en una sola línea de texto (fuera de bloques PEM multilínea).
 * @param {string} line
 * @param {number} lineNumber
 * @param {object[]} findings
 * @returns {string}
 */
function redactSingleLine(line, lineNumber, findings) {
    let updated = line;

    for (const rule of LINE_SECRET_RULES) {
        if (rule.regex.global) {
            rule.regex.lastIndex = 0;
            updated = updated.replace(rule.regex, (...args) => {
                if (rule.id === 'SEC-KNOWN-TOKEN-PREFIX') {
                    const token = args[1];
                    if (isAlreadyRedactedToken(token)) {
                        return token;
                    }
                    findings.push(
                        Object.freeze({
                            lineNumber,
                            ruleId: rule.id,
                            category: rule.category
                        })
                    );
                    return REDACTED_MARKER;
                }

                if (rule.id === 'SEC-URL-CREDENTIALS') {
                    const prefix = args[1];
                    const secretPart = args[2];
                    const suffix = args[3];
                    if (isAlreadyRedactedToken(secretPart)) {
                        return `${prefix}${secretPart}${suffix}`;
                    }
                    findings.push(
                        Object.freeze({
                            lineNumber,
                            ruleId: rule.id,
                            category: rule.category
                        })
                    );
                    return `${prefix}${REDACTED_MARKER}${suffix}`;
                }

                const prefix = args[1];
                const secretPart = args[2];
                if (isAlreadyRedactedToken(secretPart)) {
                    return `${prefix}${secretPart}`;
                }
                findings.push(
                    Object.freeze({
                        lineNumber,
                        ruleId: rule.id,
                        category: rule.category
                    })
                );
                return `${prefix}${REDACTED_MARKER}`;
            });
            continue;
        }

        const match = rule.regex.exec(updated);
        if (match) {
            const prefix = match[1];
            const secretPart = match[2];
            const suffix = rule.keepSuffix && typeof match[3] === 'string' ? match[3] : '';
            if (!isAlreadyRedactedToken(secretPart)) {
                findings.push(
                    Object.freeze({
                        lineNumber,
                        ruleId: rule.id,
                        category: rule.category
                    })
                );
                updated = `${prefix}${REDACTED_MARKER}${suffix}`;
            }
        }
    }

    return updated;
}

/**
 * Inspecciona y redacta secretos en texto plano multilínea (CLI o fragmentos).
 * Valida previamente límites operativos y caracteres de control.
 * @param {unknown} rawText
 * @param {object} [options]
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function inspectAndRedactText(rawText, options = {}) {
    const validated = validateCliTextInput(rawText, {
        ...options,
        path: options.path || 'secretRedactorInput'
    });
    if (isErr(validated)) {
        return validated;
    }

    const lines = validated.value.normalizedText.split('\n');
    const redactedLines = [];
    const findings = [];
    let insidePemBlock = false;

    for (let i = 0; i < lines.length; i += 1) {
        const lineNumber = i + 1;
        const line = lines[i];

        if (PEM_BEGIN_REGEX.test(line)) {
            insidePemBlock = true;
            findings.push(
                Object.freeze({
                    lineNumber,
                    ruleId: 'SEC-PEM-PRIVATE-KEY',
                    category: 'private-key'
                })
            );
            redactedLines.push(REDACTED_MARKER);
            if (PEM_END_REGEX.test(line)) {
                insidePemBlock = false;
            }
            continue;
        }

        if (insidePemBlock) {
            findings.push(
                Object.freeze({
                    lineNumber,
                    ruleId: 'SEC-PEM-PRIVATE-KEY-BODY',
                    category: 'private-key'
                })
            );
            redactedLines.push(REDACTED_MARKER);
            if (PEM_END_REGEX.test(line)) {
                insidePemBlock = false;
            }
            continue;
        }

        redactedLines.push(redactSingleLine(line, lineNumber, findings));
    }

    const uniqueLines = Array.from(new Set(findings.map((f) => f.lineNumber)));

    return ok(
        deepFreeze({
            hasSecrets: findings.length > 0,
            secretsRedactedCount: findings.length,
            redactedLineNumbers: uniqueLines,
            findingsSummary: findings,
            redactedText: redactedLines.join('\n'),
            bestEffortDisclaimer: SECRET_DETECTION_DISCLAIMER
        })
    );
}

/**
 * Inspecciona solo para detectar posibles secretos en texto sin devolver datos sensibles.
 * @param {unknown} rawText
 * @param {object} [options]
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function inspectTextSecrets(rawText, options = {}) {
    const res = inspectAndRedactText(rawText, options);
    if (isErr(res)) {
        return res;
    }
    return ok(
        deepFreeze({
            hasSecrets: res.value.hasSecrets,
            secretsRedactedCount: res.value.secretsRedactedCount,
            redactedLineNumbers: res.value.redactedLineNumbers,
            findingsSummary: res.value.findingsSummary,
            bestEffortDisclaimer: res.value.bestEffortDisclaimer
        })
    );
}

/**
 * Redacta una cadena individual dentro de una estructura JSON (ej. snippet o campo libre).
 * @param {string} str
 * @param {string} jsonPath
 * @param {object[]} findings
 * @returns {string}
 */
function redactStringInJson(str, jsonPath, findings) {
    if (PEM_BEGIN_REGEX.test(str)) {
        findings.push(
            Object.freeze({
                jsonPath,
                ruleId: 'SEC-JSON-PEM-PRIVATE-KEY',
                category: 'private-key'
            })
        );
        return REDACTED_MARKER;
    }

    const lineFindings = [];
    const lines = str.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
    const cleanedLines = lines.map((line, idx) => redactSingleLine(line, idx + 1, lineFindings));

    for (const lf of lineFindings) {
        findings.push(
            Object.freeze({
                jsonPath,
                ruleId: lf.ruleId,
                category: lf.category
            })
        );
    }

    return cleanedLines.join('\n');
}

/**
 * Inspecciona y redacta secretos dentro de una estructura JSON arbitraria (incluyendo IR importado).
 * Preserva el formato válido de TrackedValue cuando una propiedad sensible es un TrackedValue.
 * @param {unknown} inputValue
 * @param {object} [options]
 * @param {number} [options.maxDepth]
 * @param {string} [options.basePath]
 * @param {boolean} [options.collapseTrackedValues]
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function inspectAndRedactJson(
    inputValue,
    { maxDepth = OPERATIONAL_LIMITS.JSON_MAX_DEPTH, basePath = 'json', collapseTrackedValues = true } = {}
) {
    if (inputValue === undefined) {
        return err(
            createDomainError({
                code: REDACTOR_ERROR_CODES.INVALID_JSON_INPUT,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'La entrada JSON para inspección de secretos no puede ser undefined.',
                path: basePath
            })
        );
    }

    const findings = [];

    function sanitizeNode(node, path, depth, parentKey) {
        if (depth > maxDepth) {
            return {
                error: createDomainError({
                    code: ERROR_CODES.JSON_DEPTH_EXCEEDED,
                    category: ERROR_CATEGORIES.JSON_SECURITY,
                    message: `La estructura JSON excede la profundidad máxima provisional de ${maxDepth}.`,
                    path
                })
            };
        }

        if (node === null || typeof node === 'boolean' || typeof node === 'number') {
            return { value: node };
        }

        if (typeof node === 'string') {
            if (parentKey && SENSITIVE_KEY_NORMALIZED.has(normalizeKeyName(parentKey))) {
                if (node.trim().length > 0 && !isAlreadyRedactedToken(node)) {
                    findings.push(
                        Object.freeze({
                            jsonPath: path,
                            ruleId: 'SEC-JSON-SENSITIVE-KEY',
                            category: 'json-credential'
                        })
                    );
                    return { value: REDACTED_MARKER };
                }
                return { value: node };
            }
            return { value: redactStringInJson(node, path, findings) };
        }

        if (Array.isArray(node)) {
            const out = [];
            for (let i = 0; i < node.length; i += 1) {
                const childRes = sanitizeNode(node[i], `${path}[${i}]`, depth + 1, null);
                if (childRes.error) {
                    return childRes;
                }
                out.push(childRes.value);
            }
            return { value: out };
        }

        if (typeof node === 'object') {
            if (collapseTrackedValues && isTrackedValueCandidate(node)) {
                const findingsBeforeTracked = findings.length;
                let safeProvenance = node.provenance ?? null;
                if (safeProvenance && typeof safeProvenance === 'object') {
                    const provRes = sanitizeNode(safeProvenance, `${path}.provenance`, depth + 1, null);
                    if (provRes.error) {
                        return provRes;
                    }
                    safeProvenance = provRes.value;
                }
                const provenanceAlreadyCounted = findings.length > findingsBeforeTracked;

                let safeMeta = node.nonSensitiveMetadata ?? null;
                if (safeMeta !== null && safeMeta !== undefined) {
                    const metaRes = sanitizeNode(safeMeta, `${path}.nonSensitiveMetadata`, depth + 1, null);
                    if (metaRes.error) {
                        return metaRes;
                    }
                    safeMeta = metaRes.value;
                }

                const declaredRedacted = Boolean(node.redaction && node.redaction.isRedacted === true);
                const sensitiveParent = Boolean(parentKey && isSensitiveFieldName(parentKey));
                const findingsBeforeValue = findings.length;
                let sanitizedInnerValue = node.value;

                if (node.value !== null && node.value !== undefined) {
                    const valRes = sanitizeNode(node.value, `${path}.value`, depth + 1, null);
                    if (valRes.error) {
                        return valRes;
                    }
                    sanitizedInnerValue = valRes.value;
                }

                const valueHadInlineSecret = findings.length > findingsBeforeValue;
                const valueIsMarker = sanitizedInnerValue === REDACTED_MARKER;
                const hasNonNullValue = node.value !== null && node.value !== undefined;
                const mustEnforceRedactedShape =
                    (sensitiveParent && node.knowledgeState === KNOWLEDGE_STATES.PRESENT && hasNonNullValue) ||
                    (declaredRedacted && hasNonNullValue) ||
                    (node.knowledgeState === KNOWLEDGE_STATES.PRESENT && (valueHadInlineSecret || valueIsMarker));

                if (mustEnforceRedactedShape) {
                    if (!valueHadInlineSecret && !provenanceAlreadyCounted) {
                        findings.push(
                            Object.freeze({
                                jsonPath: path,
                                ruleId: 'SEC-JSON-TRACKED-SECRET',
                                category: 'ir-credential'
                            })
                        );
                    }
                    return {
                        value: {
                            kind: TRACKED_VALUE_KIND,
                            knowledgeState: KNOWLEDGE_STATES.PRESENT,
                            value: null,
                            redaction: {
                                isRedacted: true,
                                reason: REDACTION_REASONS.SECRET_DETECTED
                            },
                            nonSensitiveMetadata: safeMeta,
                            provenance: safeProvenance
                        }
                    };
                }

                const outTracked = {};
                const trackedKeys = Object.getOwnPropertyNames(node);
                for (let i = 0; i < trackedKeys.length; i += 1) {
                    const k = trackedKeys[i];
                    if (FORBIDDEN_JSON_KEYS.has(k)) {
                        return {
                            error: createDomainError({
                                code: ERROR_CODES.JSON_PROTOTYPE_POLLUTION,
                                category: ERROR_CATEGORIES.JSON_SECURITY,
                                message: `Clave JSON prohibida por seguridad: "${k}".`,
                                path: `${path}.${k}`
                            })
                        };
                    }
                    if (k === 'value') {
                        outTracked.value = sanitizedInnerValue;
                    } else if (k === 'provenance') {
                        outTracked.provenance = safeProvenance;
                    } else if (k === 'nonSensitiveMetadata') {
                        outTracked.nonSensitiveMetadata = safeMeta;
                    } else {
                        const extraRes = sanitizeNode(node[k], `${path}.${k}`, depth + 1, k);
                        if (extraRes.error) {
                            return extraRes;
                        }
                        outTracked[k] = extraRes.value;
                    }
                }
                return { value: outTracked };
            }

            const outObj = {};
            const keys = Object.getOwnPropertyNames(node);
            for (let i = 0; i < keys.length; i += 1) {
                const key = keys[i];
                if (FORBIDDEN_JSON_KEYS.has(key)) {
                    return {
                        error: createDomainError({
                            code: ERROR_CODES.JSON_PROTOTYPE_POLLUTION,
                            category: ERROR_CATEGORIES.JSON_SECURITY,
                            message: `Clave JSON prohibida por seguridad: "${key}".`,
                            path: `${path}.${key}`
                        })
                    };
                }
                const childRes = sanitizeNode(node[key], `${path}.${key}`, depth + 1, key);
                if (childRes.error) {
                    return childRes;
                }
                outObj[key] = childRes.value;
            }
            return { value: outObj };
        }

        return {
            error: createDomainError({
                code: REDACTOR_ERROR_CODES.INVALID_JSON_INPUT,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'Tipo no soportado dentro de la estructura JSON.',
                path
            })
        };
    }

    const sanitized = sanitizeNode(inputValue, basePath, 1, null);
    if (sanitized.error) {
        return err(sanitized.error);
    }

    return ok(
        deepFreeze({
            hasSecrets: findings.length > 0,
            secretsRedactedCount: findings.length,
            findingsSummary: findings,
            sanitizedValue: sanitized.value,
            bestEffortDisclaimer: SECRET_DETECTION_DISCLAIMER
        })
    );
}
