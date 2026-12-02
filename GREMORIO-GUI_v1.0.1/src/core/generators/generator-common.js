import { ERROR_CATEGORIES, createDomainError } from '../../core/common/errors.js';
import { ok, err, isErr } from '../../core/common/result.js';
import { validateScalarString } from '../../core/validators/input-validators.js';
import { inspectTextSecrets } from '../../core/security/secret-redactor.js';
import {
    COMPLETENESS_STATES,
    KNOWLEDGE_STATES
} from '../../core/ir/ir-schema.js';
import {
    deepFreeze,
    isTrackedValueCandidate,
    isUnknownKnowledge,
    isRedactedTrackedValue
} from '../../core/ir/ir-value.js';
import { validateIrDocument } from '../../core/ir/ir-validator.js';
import { authorizeGeneration } from '../generation/generation-gate.js';

export const GENERATOR_ERROR_CODES = Object.freeze({
    UNAUTHORIZED_GENERATION: 'NCA_GEN_UNAUTHORIZED',
    UNSUPPORTED_VENDOR: 'NCA_GEN_UNSUPPORTED_VENDOR',
    UNSUPPORTED_CAPABILITY: 'NCA_GEN_UNSUPPORTED_CAPABILITY',
    UNKNOWN_FIELD_REJECTED: 'NCA_GEN_UNKNOWN_FIELD_REJECTED',
    COMMAND_INJECTION_BLOCKED: 'NCA_GEN_COMMAND_INJECTION',
    INVALID_FIELD_VALUE: 'NCA_GEN_INVALID_FIELD_VALUE',
    REDACTED_SECRET_BLOCKED: 'NCA_GEN_REDACTED_SECRET',
    DUPLICATE_COMMAND: 'NCA_GEN_DUPLICATE_COMMAND',
    CONTRADICTION_DETECTED: 'NCA_GEN_CONTRADICTION'
});

export const MANDATORY_LAB_WARNING =
    'AVISO: Valide y pruebe esta configuración en un entorno de laboratorio aislado antes de aplicarla en producción.';

const SAFE_TOKEN_REGEX = /^[A-Za-z0-9._:/@-]{1,128}$/;
const SAFE_HOSTNAME_REGEX = /^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;
const SAFE_INTERFACE_REGEX = /^[A-Za-z][A-Za-z0-9./:_-]{0,63}$/;
const SAFE_DURATION_REGEX = /^\d+(?:[smhdw])?(?:\s+\d+[smhdw])*$/i;
const INJECTION_METACHARS_REGEX = /[;`$|&><\\\r\n\x00-\x1f\x7f]/;

/**
 * Recolecta nodos TrackedValue por ruta relativa de dominio y campo.
 * @param {Record<string, unknown>} sections
 * @returns {Map<string, { domain: string, field: string, path: string, node: object }>}
 */
function indexIrLeafMap(sections) {
    const map = new Map();
    for (const domainKey of Object.keys(sections)) {
        const stack = [{ node: sections[domainKey], relPath: '' }];
        while (stack.length > 0) {
            const { node, relPath } = stack.pop();
            if (isTrackedValueCandidate(node)) {
                const field = relPath || domainKey;
                const fullPath = relPath ? `${domainKey}.${relPath}` : domainKey;
                map.set(fullPath, { domain: domainKey, field, path: fullPath, node });
                continue;
            }
            if (Array.isArray(node)) {
                for (let i = node.length - 1; i >= 0; i -= 1) {
                    stack.push({ node: node[i], relPath: `${relPath}[${i}]` });
                }
                continue;
            }
            if (node && typeof node === 'object') {
                for (const key of Object.keys(node)) {
                    stack.push({ node: node[key], relPath: relPath ? `${relPath}.${key}` : key });
                }
            }
        }
    }
    return map;
}

/**
 * Valida estrictamente que exista un IR válido y un plan autorizado por GenerationGate,
 * rechazando campos unknown, secretos redactados, manipulación del plan y plataforma incorrecta.
 * @param {object} params
 * @returns {{ ok: true, value: object } | { ok: false, errors: readonly object[] }}
 */
export function validateAuthorizedGenerationContext({
    irDocument,
    authorizedGatePlan,
    capabilityRegistry = null,
    expectedVendor,
    expectedOsFamily,
    rejectUnknownFields = true
}) {
    const irRes = validateIrDocument(irDocument);
    if (isErr(irRes)) {
        return irRes;
    }

    const ir = irRes.value;
    const profile = ir.sourceMetadata.targetProfile;

    if (
        String(profile.vendor).trim().toLowerCase() !== expectedVendor ||
        String(profile.osFamily).trim().toLowerCase() !== expectedOsFamily
    ) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.UNSUPPORTED_VENDOR,
                category: ERROR_CATEGORIES.GENERATION_GATE,
                message: `El generador ${expectedVendor}/${expectedOsFamily} no acepta perfiles ${profile.vendor}/${profile.osFamily}.`,
                path: 'sourceMetadata.targetProfile'
            })
        );
    }

    if (ir.sourceMetadata.completeness === COMPLETENESS_STATES.TRUNCATED) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.UNAUTHORIZED_GENERATION,
                category: ERROR_CATEGORIES.GENERATION_GATE,
                message: 'Generación rechazada: el documento IR está truncado.',
                path: 'sourceMetadata.completeness'
            })
        );
    }

    if (capabilityRegistry) {
        const recheck = authorizeGeneration(ir, capabilityRegistry, {
            requireComplete: true,
            strictUnknown: rejectUnknownFields
        });
        if (isErr(recheck)) {
            return recheck;
        }
    }

    if (
        !authorizedGatePlan ||
        typeof authorizedGatePlan !== 'object' ||
        Array.isArray(authorizedGatePlan) ||
        authorizedGatePlan.authorized !== true ||
        authorizedGatePlan.generationAllowed !== true ||
        authorizedGatePlan.status !== 'authorized'
    ) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.UNAUTHORIZED_GENERATION,
                category: ERROR_CATEGORIES.GENERATION_GATE,
                message: 'Se requiere una autorización explícita y aprobada de GenerationGate para generar comandos.',
                path: 'authorizedGatePlan'
            })
        );
    }

    if (authorizedGatePlan.irId !== ir.sourceMetadata.irId) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.UNAUTHORIZED_GENERATION,
                category: ERROR_CATEGORIES.GENERATION_GATE,
                message: 'El plan autorizado no corresponde al irId del documento IR.',
                path: 'authorizedGatePlan.irId'
            })
        );
    }

    const gateProfile = authorizedGatePlan.targetProfile;
    if (
        !gateProfile ||
        gateProfile.vendor !== profile.vendor ||
        gateProfile.osFamily !== profile.osFamily ||
        gateProfile.osVersion !== profile.osVersion
    ) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.UNAUTHORIZED_GENERATION,
                category: ERROR_CATEGORIES.GENERATION_GATE,
                message: 'El targetProfile del plan autorizado no coincide con el del documento IR.',
                path: 'authorizedGatePlan.targetProfile'
            })
        );
    }

    if (
        !Array.isArray(authorizedGatePlan.authorizedFields) ||
        authorizedGatePlan.authorizedFields.length === 0 ||
        (Array.isArray(authorizedGatePlan.blockedFields) && authorizedGatePlan.blockedFields.length > 0) ||
        (Array.isArray(authorizedGatePlan.redactedFields) && authorizedGatePlan.redactedFields.length > 0)
    ) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.UNAUTHORIZED_GENERATION,
                category: ERROR_CATEGORIES.GENERATION_GATE,
                message: 'El plan autorizado contiene bloqueos, secretos redactados o carece de campos autorizados.',
                path: 'authorizedGatePlan.authorizedFields'
            })
        );
    }

    const leafMap = indexIrLeafMap(ir.sections);
    const authorizedPaths = new Set();
    const resolvedItems = [];

    for (const authField of authorizedGatePlan.authorizedFields) {
        if (
            !authField ||
            typeof authField.path !== 'string' ||
            typeof authField.capabilityId !== 'string' ||
            typeof authField.validatedVersion !== 'string' ||
            authField.validatedVersion.trim().length === 0 ||
            !Array.isArray(authField.evidenceFixtures) ||
            authField.evidenceFixtures.length === 0
        ) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.UNAUTHORIZED_GENERATION,
                    category: ERROR_CATEGORIES.GENERATION_GATE,
                    message: 'Cada campo autorizado debe respaldar validatedVersion y evidenceFixtures.',
                    path: 'authorizedGatePlan.authorizedFields'
                })
            );
        }

        const leaf = leafMap.get(authField.path);
        if (!leaf) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.UNAUTHORIZED_GENERATION,
                    category: ERROR_CATEGORIES.GENERATION_GATE,
                    message: `El campo autorizado "${authField.path}" no existe en el IR.`,
                    path: authField.path
                })
            );
        }

        if (isUnknownKnowledge(leaf.node)) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.UNKNOWN_FIELD_REJECTED,
                    category: ERROR_CATEGORIES.GENERATION_GATE,
                    message: `El campo "${authField.path}" tiene estado "unknown" y no puede generar comandos.`,
                    path: authField.path
                })
            );
        }

        if (isRedactedTrackedValue(leaf.node)) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.REDACTED_SECRET_BLOCKED,
                    category: ERROR_CATEGORIES.IR_REDACTION,
                    message: `El campo "${authField.path}" contiene un secreto redactado y bloquea la generación.`,
                    path: authField.path
                })
            );
        }

        authorizedPaths.add(authField.path);
        resolvedItems.push({
            path: authField.path,
            domain: leaf.domain,
            field: leaf.field,
            capabilityId: authField.capabilityId,
            action: authField.action,
            node: leaf.node
        });
    }

    for (const [leafPath, leaf] of leafMap.entries()) {
        if (isRedactedTrackedValue(leaf.node)) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.REDACTED_SECRET_BLOCKED,
                    category: ERROR_CATEGORIES.IR_REDACTION,
                    message: `El IR contiene un campo redactado sin resolver en "${leafPath}".`,
                    path: leafPath
                })
            );
        }
        if (rejectUnknownFields && isUnknownKnowledge(leaf.node)) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.UNKNOWN_FIELD_REJECTED,
                    category: ERROR_CATEGORIES.GENERATION_GATE,
                    message: `El campo "${leafPath}" está en estado "unknown"; rechazo estricto antes de generar.`,
                    path: leafPath
                })
            );
        }
        if (!authorizedPaths.has(leafPath)) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.UNKNOWN_FIELD_REJECTED,
                    category: ERROR_CATEGORIES.GENERATION_GATE,
                    message: `El campo "${leafPath}" del IR no cuenta con autorización verificada en GenerationGate.`,
                    path: leafPath
                })
            );
        }
    }

    resolvedItems.sort((a, b) => a.path.localeCompare(b.path));

    return ok({
        ir,
        profile,
        items: resolvedItems
    });
}

/**
 * Valida un token CLI seguro (sin CR/LF, control chars, espacios ni metacaracteres de inyección).
 * @param {unknown} value
 * @param {string} path
 * @returns {{ ok: true, value: string } | { ok: false, errors: readonly object[] }}
 */
export function validateSafeCliToken(value, path) {
    const strCheck = validateScalarString(value, { path, allowEmpty: false });
    if (isErr(strCheck)) {
        return strCheck;
    }
    const clean = value.trim();
    if (INJECTION_METACHARS_REGEX.test(clean) || !SAFE_TOKEN_REGEX.test(clean)) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.COMMAND_INJECTION_BLOCKED,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `Token rechazado por caracteres inválidos o riesgo de inyección en "${path}".`,
                path
            })
        );
    }
    const secretCheck = inspectTextSecrets(clean, { path });
    if (isErr(secretCheck) || secretCheck.value.hasSecrets) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.REDACTED_SECRET_BLOCKED,
                category: ERROR_CATEGORIES.SECURITY_SECRET,
                message: `Valor rechazado por contener patrón de secreto en "${path}".`,
                path
            })
        );
    }
    return ok(clean);
}

/**
 * Valida texto plano citado para propiedades como comment/contact sin permitir inyección ni secretos.
 * @param {unknown} value
 * @param {string} path
 * @returns {{ ok: true, value: string } | { ok: false, errors: readonly object[] }}
 */
export function validateSafeQuotedText(value, path) {
    const strCheck = validateScalarString(value, { path, allowEmpty: false, maxLength: 256 });
    if (isErr(strCheck)) {
        return strCheck;
    }
    const clean = value.trim();
    if (/[`$"\\\r\n\x00-\x1f\x7f]/.test(clean) || /[\[\];|&<>]/.test(clean)) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.COMMAND_INJECTION_BLOCKED,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `Texto rechazado por caracteres peligrosos o riesgo de inyección en "${path}".`,
                path
            })
        );
    }
    const secretCheck = inspectTextSecrets(clean, { path });
    if (isErr(secretCheck) || secretCheck.value.hasSecrets) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.REDACTED_SECRET_BLOCKED,
                category: ERROR_CATEGORIES.SECURITY_SECRET,
                message: `Texto rechazado por posible secreto embebido en "${path}".`,
                path
            })
        );
    }
    return ok(clean);
}

/**
 * Valida una dirección IPv4 estricta (a.b.c.d con octetos 0..255).
 * @param {unknown} value
 * @param {string} path
 * @returns {{ ok: true, value: string } | { ok: false, errors: readonly object[] }}
 */
export function validateStrictIpv4(value, path) {
    const tokenRes = validateSafeCliToken(value, path);
    if (isErr(tokenRes)) {
        return tokenRes;
    }
    const parts = tokenRes.value.split('.');
    if (parts.length !== 4 || parts.some((p) => !/^\d{1,3}$/.test(p) || Number.parseInt(p, 10) > 255)) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `Dirección IPv4 inválida en "${path}".`,
                path
            })
        );
    }
    return ok(tokenRes.value);
}

/**
 * Valida IPv4 o prefijo IPv4 CIDR (a.b.c.d/0..32) o IPv6 básica.
 * @param {unknown} value
 * @param {string} path
 * @param {boolean} [allowPrefix]
 * @returns {{ ok: true, value: string } | { ok: false, errors: readonly object[] }}
 */
export function validateIpOrPrefix(value, path, allowPrefix = true) {
    const tokenRes = validateSafeCliToken(value, path);
    if (isErr(tokenRes)) {
        return tokenRes;
    }
    const raw = tokenRes.value;
    if (raw.includes('/')) {
        if (!allowPrefix) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `No se esperaba sufijo CIDR en "${path}".`,
                    path
                })
            );
        }
        const [addr, maskStr, ...rest] = raw.split('/');
        if (rest.length > 0 || !/^\d{1,3}$/.test(maskStr)) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `Prefijo IP inválido en "${path}".`,
                    path
                })
            );
        }
        const prefixLen = Number.parseInt(maskStr, 10);
        if (addr.includes(':')) {
            if (!/^[0-9A-Fa-f:]+$/.test(addr) || prefixLen < 0 || prefixLen > 128) {
                return err(
                    createDomainError({
                        code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                        category: ERROR_CATEGORIES.INPUT_FORMAT,
                        message: `Prefijo IPv6 inválido en "${path}".`,
                        path
                    })
                );
            }
            return ok(raw);
        }
        const ipv4Check = validateStrictIpv4(addr, path);
        if (isErr(ipv4Check) || prefixLen < 0 || prefixLen > 32) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `Prefijo IPv4 inválido en "${path}".`,
                    path
                })
            );
        }
        return ok(raw);
    }

    if (raw.includes(':')) {
        if (!/^[0-9A-Fa-f:]+$/.test(raw)) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `Dirección IPv6 inválida en "${path}".`,
                    path
                })
            );
        }
        return ok(raw);
    }

    return validateStrictIpv4(raw, path);
}

/**
 * Valida que un objeto estructurado no contenga claves desconocidas o no documentadas.
 * @param {object} obj
 * @param {Set<string>} allowedKeys
 * @param {string} path
 * @returns {{ ok: true, value: object } | { ok: false, errors: readonly object[] }}
 */
export function assertAllowedObjectKeys(obj, allowedKeys, path) {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `Se esperaba un objeto estructurado en "${path}".`,
                path
            })
        );
    }
    for (const key of Object.getOwnPropertyNames(obj)) {
        if (!allowedKeys.has(key)) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.UNKNOWN_FIELD_REJECTED,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `Propiedad desconocida "${key}" rechazada en "${path}".`,
                    path: `${path}.${key}`
                })
            );
        }
    }
    return ok(obj);
}

/**
 * Valida un nombre de dominio DNS (no IP) para comandos como ip domain-name.
 * @param {unknown} value
 * @param {string} path
 * @returns {{ ok: true, value: string } | { ok: false, errors: readonly object[] }}
 */
export function validateDomainName(value, path) {
    const tokenRes = validateSafeCliToken(value, path);
    if (isErr(tokenRes)) {
        return tokenRes;
    }
    const raw = tokenRes.value;
    if (/^\d+\.\d+\.\d+\.\d+$/.test(raw) || raw.includes(':') || !SAFE_HOSTNAME_REGEX.test(raw)) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `Nombre de dominio inválido en "${path}".`,
                path
            })
        );
    }
    return ok(raw);
}

/**
 * Valida IPv4 o hostname FQDN seguro.
 * @param {unknown} value
 * @param {string} path
 * @returns {{ ok: true, value: string } | { ok: false, errors: readonly object[] }}
 */
export function validateHostOrIp(value, path) {
    const tokenRes = validateSafeCliToken(value, path);
    if (isErr(tokenRes)) {
        return tokenRes;
    }
    const ipv4 = validateStrictIpv4(tokenRes.value, path);
    if (!isErr(ipv4)) {
        return ipv4;
    }
    if (tokenRes.value.includes(':')) {
        return validateIpOrPrefix(tokenRes.value, path, false);
    }
    if (!SAFE_HOSTNAME_REGEX.test(tokenRes.value)) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `Hostname o dirección inválida en "${path}".`,
                path
            })
        );
    }
    return ok(tokenRes.value);
}

/**
 * Valida un nombre de interfaz de red sin metacaracteres ni espacios.
 * @param {unknown} value
 * @param {string} path
 * @returns {{ ok: true, value: string } | { ok: false, errors: readonly object[] }}
 */
export function validateInterfaceName(value, path) {
    const tokenRes = validateSafeCliToken(value, path);
    if (isErr(tokenRes)) {
        return tokenRes;
    }
    if (!SAFE_INTERFACE_REGEX.test(tokenRes.value)) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `Nombre de interfaz inválido en "${path}".`,
                path
            })
        );
    }
    return ok(tokenRes.value);
}

/**
 * Valida un entero dentro de un rango inclusivo.
 * @param {unknown} value
 * @param {number} min
 * @param {number} max
 * @param {string} path
 * @returns {{ ok: true, value: number } | { ok: false, errors: readonly object[] }}
 */
export function validateIntRange(value, min, max, path) {
    if (!Number.isInteger(value) || value < min || value > max) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `Se esperaba un entero entre ${min} y ${max} en "${path}".`,
                path
            })
        );
    }
    return ok(value);
}

/**
 * Valida una duración RouterOS simple (ej. 10m, 1h).
 * @param {unknown} value
 * @param {string} path
 * @returns {{ ok: true, value: string } | { ok: false, errors: readonly object[] }}
 */
export function validateDurationToken(value, path) {
    const strCheck = validateScalarString(value, { path, allowEmpty: false });
    if (isErr(strCheck)) {
        return strCheck;
    }
    const clean = value.trim();
    if (!SAFE_DURATION_REGEX.test(clean)) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `Duración inválida en "${path}".`,
                path
            })
        );
    }
    return ok(clean);
}

/**
 * Verifica que las líneas generadas no contengan CR/LF internos, control chars,
 * secretos filtrados, comandos duplicados ni contradicciones.
 * @param {readonly string[]} lines
 * @returns {{ ok: true, value: readonly string[] } | { ok: false, errors: readonly object[] }}
 */
export function finalizeGeneratedLines(lines) {
    const topLevelLines = new Set();
    let subModeLines = new Set();

    for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        const scalarCheck = validateScalarString(line, {
            path: `generatedCommand[${i}]`,
            allowEmpty: false
        });
        if (isErr(scalarCheck)) {
            return scalarCheck;
        }
        const secretCheck = inspectTextSecrets(line, { path: `generatedCommand[${i}]` });
        if (isErr(secretCheck) || secretCheck.value.hasSecrets) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.REDACTED_SECRET_BLOCKED,
                    category: ERROR_CATEGORIES.SECURITY_SECRET,
                    message: `Salida bloqueada: se detectó un posible secreto en la línea generada ${i + 1}.`,
                    path: `generatedCommand[${i}]`
                })
            );
        }

        const trimmed = line.trim();
        if (line.startsWith(' ')) {
            if (trimmed === 'exit') {
                subModeLines = new Set();
                continue;
            }
            if (subModeLines.has(trimmed)) {
                return err(
                    createDomainError({
                        code: GENERATOR_ERROR_CODES.DUPLICATE_COMMAND,
                        category: ERROR_CATEGORIES.GENERATION_GATE,
                        message: `Comando duplicado en submodo: "${trimmed}".`,
                        path: `generatedCommand[${i}]`
                    })
                );
            }
            subModeLines.add(trimmed);
            continue;
        }

        subModeLines = new Set();
        if (topLevelLines.has(trimmed)) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.DUPLICATE_COMMAND,
                    category: ERROR_CATEGORIES.GENERATION_GATE,
                    message: `Comando duplicado detectado en salida: "${trimmed}".`,
                    path: `generatedCommand[${i}]`
                })
            );
        }

        if (trimmed.startsWith('no ')) {
            const positive = trimmed.slice(3);
            if (
                topLevelLines.has(positive) ||
                (positive === 'ip ssh version' && topLevelLines.has('ip ssh version 2'))
            ) {
                return err(
                    createDomainError({
                        code: GENERATOR_ERROR_CODES.CONTRADICTION_DETECTED,
                        category: ERROR_CATEGORIES.GENERATION_GATE,
                        message: `Contradicción detectada en comandos generados: "${trimmed}".`,
                        path: `generatedCommand[${i}]`
                    })
                );
            }
        } else if (
            topLevelLines.has(`no ${trimmed}`) ||
            (trimmed === 'ip ssh version 2' && topLevelLines.has('no ip ssh version')) ||
            (trimmed === '/ip/ssh set strong-crypto=yes' && topLevelLines.has('/ip/ssh set strong-crypto=no')) ||
            (trimmed === '/ip/ssh set strong-crypto=no' && topLevelLines.has('/ip/ssh set strong-crypto=yes'))
        ) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.CONTRADICTION_DETECTED,
                    category: ERROR_CATEGORIES.GENERATION_GATE,
                    message: `Contradicción detectada en comandos generados: "${trimmed}".`,
                    path: `generatedCommand[${i}]`
                })
            );
        }

        topLevelLines.add(trimmed);
    }

    return ok(deepFreeze([...lines]));
}

/**
 * Construye la envoltura determinista común de salida de un generador.
 * @param {object} params
 * @returns {Readonly<object>}
 */
export function buildGeneratorArtifact({
    vendor,
    osFamily,
    osVersion,
    irId,
    commands,
    appliedCapabilities
}) {
    return deepFreeze({
        vendor,
        osFamily,
        osVersion,
        irId,
        commands,
        commandText: commands.join('\n'),
        appliedCapabilities,
        warnings: [MANDATORY_LAB_WARNING],
        commandGenerationExecuted: true,
        deviceExecutionSupported: false,
        remoteExecutionAttempted: false
    });
}
