import { ERROR_CATEGORIES, createDomainError } from '../../core/common/errors.js';
import { ok, err, isErr } from '../../core/common/result.js';
import { validateScalarString } from '../../core/validators/input-validators.js';
import {
    KNOWLEDGE_STATES,
    APPLICABILITY_STATES,
    COMPLETENESS_STATES
} from '../../core/ir/ir-schema.js';
import {
    deepFreeze,
    isTrackedValueCandidate,
    isPresentKnowledge,
    isExplicitNullKnowledge,
    isUnknownKnowledge,
    isRedactedTrackedValue,
    hasUsableLiteralValue
} from '../../core/ir/ir-value.js';
import { validateIrDocument } from '../../core/ir/ir-validator.js';
import { CAPABILITY_VERIFICATION_STATES } from '../capabilities/capability-loader.js';
import {
    CAPABILITY_REGISTRY_ERROR_CODES,
    isTargetVersionInPlatformScope
} from '../capabilities/capability-registry.js';

export const GATE_ERROR_CODES = Object.freeze({
    INVALID_REQUEST: 'NCA_GATE_INVALID_REQUEST',
    UNSUPPORTED_PLATFORM: 'NCA_GATE_UNSUPPORTED_PLATFORM',
    UNSUPPORTED_VERSION: 'NCA_GATE_UNSUPPORTED_VERSION',
    TRUNCATED_IR_BLOCKED: 'NCA_GATE_TRUNCATED_IR_BLOCKED',
    GENERATION_BLOCKED: 'NCA_GATE_GENERATION_BLOCKED'
});

/**
 * Recorre sections del IR manteniendo dominio y ruta relativa de campo.
 * @param {Record<string, unknown>} sections
 * @returns {Array<{ domain: string, field: string, path: string, node: object }>}
 */
function collectIrEntriesWithDomain(sections) {
    const out = [];
    for (const domainKey of Object.keys(sections)) {
        const stack = [{ node: sections[domainKey], relPath: '' }];
        while (stack.length > 0) {
            const { node, relPath } = stack.pop();
            if (isTrackedValueCandidate(node)) {
                const field = relPath || domainKey;
                out.push({
                    domain: domainKey,
                    field,
                    path: relPath ? `${domainKey}.${relPath}` : domainKey,
                    node
                });
                continue;
            }
            if (Array.isArray(node)) {
                for (let i = node.length - 1; i >= 0; i -= 1) {
                    stack.push({ node: node[i], relPath: `${relPath}[${i}]` });
                }
                continue;
            }
            if (node && typeof node === 'object') {
                const keys = Object.keys(node);
                for (let i = keys.length - 1; i >= 0; i -= 1) {
                    const k = keys[i];
                    stack.push({ node: node[k], relPath: relPath ? `${relPath}.${k}` : k });
                }
            }
        }
    }
    return out;
}

/**
 * Evalúa estrictamente si un documento IR normalizado cuenta con autorización verificada
 * para una futura generación de comandos (sin generar ningún comando ni tocar dispositivos).
 * @param {unknown} irDocument
 * @param {ReturnType<import('../capabilities/capability-registry.js').createCapabilityRegistry>} capabilityRegistry
 * @param {object} [options]
 * @param {boolean} [options.requireComplete]
 * @param {boolean} [options.strictUnknown]
 * @param {string[]} [options.requiredPaths]
 * @param {object | null} [options.fieldCapabilityMap]
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function evaluateGenerationGate(
    irDocument,
    capabilityRegistry,
    {
        requireComplete = true,
        strictUnknown = false,
        requiredPaths = [],
        fieldCapabilityMap = null
    } = {}
) {
    const irValidation = validateIrDocument(irDocument);
    if (isErr(irValidation)) {
        return irValidation;
    }

    if (
        !capabilityRegistry ||
        typeof capabilityRegistry.resolveFieldCapability !== 'function' ||
        typeof capabilityRegistry.queryCapabilities !== 'function'
    ) {
        return err(
            createDomainError({
                code: GATE_ERROR_CODES.INVALID_REQUEST,
                category: ERROR_CATEGORIES.GENERATION_GATE,
                message: 'GenerationGate requiere un CapabilityRegistry válido.',
                path: 'capabilityRegistry'
            })
        );
    }

    const ir = irValidation.value;
    const profile = ir.sourceMetadata.targetProfile;

    if (!isTargetVersionInPlatformScope(profile.vendor, profile.osFamily, profile.osVersion)) {
        const probeRes = capabilityRegistry.queryCapabilities({
            vendor: profile.vendor,
            osFamily: profile.osFamily,
            osVersion: profile.osVersion
        });
        if (isErr(probeRes)) {
            return probeRes;
        }
        return err(
            createDomainError({
                code: GATE_ERROR_CODES.UNSUPPORTED_VERSION,
                category: ERROR_CATEGORIES.GENERATION_GATE,
                message: `Versión objetivo "${profile.osVersion}" incompatible para ${profile.vendor}/${profile.osFamily}.`,
                path: 'sourceMetadata.targetProfile.osVersion'
            })
        );
    }

    const platformCheck = capabilityRegistry.queryCapabilities({
        vendor: profile.vendor,
        osFamily: profile.osFamily,
        osVersion: profile.osVersion
    });
    if (isErr(platformCheck)) {
        if (platformCheck.errors[0].code === CAPABILITY_REGISTRY_ERROR_CODES.UNSUPPORTED_PLATFORM) {
            return err(
                createDomainError({
                    code: GATE_ERROR_CODES.UNSUPPORTED_PLATFORM,
                    category: ERROR_CATEGORIES.GENERATION_GATE,
                    message: platformCheck.errors[0].message,
                    path: 'sourceMetadata.targetProfile'
                })
            );
        }
        return platformCheck;
    }

    if (ir.sourceMetadata.completeness === COMPLETENESS_STATES.TRUNCATED) {
        return err(
            createDomainError({
                code: GATE_ERROR_CODES.TRUNCATED_IR_BLOCKED,
                category: ERROR_CATEGORIES.GENERATION_GATE,
                message: 'Generación bloqueada: el IR proviene de una entrada truncada (completeness=truncated).',
                path: 'sourceMetadata.completeness'
            })
        );
    }

    const entries = collectIrEntriesWithDomain(ir.sections);
    const byPath = new Map();
    const authorizedFields = [];
    const blockedFields = [];
    const explicitlyDisabledFields = [];
    const unknownFields = [];
    const redactedFields = [];
    const blockReasons = [];
    const blockErrors = [];

    if (requireComplete && ir.sourceMetadata.completeness !== COMPLETENESS_STATES.COMPLETE) {
        const msg = `Generación bloqueada: el IR tiene completitud "${ir.sourceMetadata.completeness}" y se requiere "complete".`;
        blockReasons.push('incomplete-ir');
        blockErrors.push(
            createDomainError({
                code: GATE_ERROR_CODES.GENERATION_BLOCKED,
                category: ERROR_CATEGORIES.GENERATION_GATE,
                message: msg,
                path: 'sourceMetadata.completeness'
            })
        );
    }

    for (const item of entries) {
        byPath.set(item.path, item.node);
        const { domain, field, path, node } = item;

        if (isUnknownKnowledge(node)) {
            unknownFields.push({
                path,
                domain,
                field,
                knowledgeState: KNOWLEDGE_STATES.UNKNOWN,
                provenanceRef: node.provenance ? node.provenance.sourceRef : null
            });
            continue;
        }

        if (isRedactedTrackedValue(node)) {
            const redactedItem = {
                path,
                domain,
                field,
                knowledgeState: KNOWLEDGE_STATES.PRESENT,
                redactionReason: node.redaction.reason,
                provenanceRef: node.provenance.sourceRef
            };
            redactedFields.push(redactedItem);
            blockedFields.push({
                path,
                domain,
                field,
                knowledgeState: KNOWLEDGE_STATES.PRESENT,
                capabilityId: null,
                capabilityStatus: null,
                reason: 'redacted-secret-present',
                message: `El campo "${path}" está redactado (value=null) y no puede usarse para generar.`
            });
            blockReasons.push('redacted-secret-present');
            blockErrors.push(
                createDomainError({
                    code: GATE_ERROR_CODES.GENERATION_BLOCKED,
                    category: ERROR_CATEGORIES.GENERATION_GATE,
                    message: `Campo redactado bloquea generación en "${path}".`,
                    path
                })
            );
            continue;
        }

        const isExplicitNull = isExplicitNullKnowledge(node);
        const isActionablePresent = isPresentKnowledge(node) && hasUsableLiteralValue(node);
        if (!isExplicitNull && !isActionablePresent) {
            continue;
        }

        if (isExplicitNull) {
            explicitlyDisabledFields.push({
                path,
                domain,
                field,
                knowledgeState: KNOWLEDGE_STATES.NULL,
                provenanceRef: node.provenance.sourceRef
            });
        }

        if (ir.applicabilityByDomain && ir.applicabilityByDomain[domain] === APPLICABILITY_STATES.NOT_APPLICABLE) {
            blockedFields.push({
                path,
                domain,
                field,
                knowledgeState: node.knowledgeState,
                capabilityId: null,
                capabilityStatus: null,
                reason: 'domain-not-applicable',
                message: `El dominio "${domain}" está marcado como not-applicable para esta plataforma.`
            });
            blockReasons.push('domain-not-applicable');
            blockErrors.push(
                createDomainError({
                    code: GATE_ERROR_CODES.GENERATION_BLOCKED,
                    category: ERROR_CATEGORIES.GENERATION_GATE,
                    message: `Campo "${path}" bloqueado por dominio not-applicable.`,
                    path
                })
            );
            continue;
        }

        const capRes = capabilityRegistry.resolveFieldCapability({
            vendor: profile.vendor,
            osFamily: profile.osFamily,
            osVersion: profile.osVersion,
            domain,
            field,
            hardwareFamily: profile.hardwareFamily ?? null,
            licenseTier: profile.licenseTier ?? null,
            fieldCapabilityMap
        });

        if (isErr(capRes)) {
            return capRes;
        }

        if (!capRes.value.found) {
            blockedFields.push({
                path,
                domain,
                field,
                knowledgeState: node.knowledgeState,
                capabilityId: null,
                capabilityStatus: 'unmapped',
                reason: 'unmapped-or-missing-capability',
                message: `No existe capacidad registrada/verificada para "${path}" en ${profile.vendor}/${profile.osFamily}.`
            });
            blockReasons.push('unmapped-or-missing-capability');
            blockErrors.push(
                createDomainError({
                    code: GATE_ERROR_CODES.GENERATION_BLOCKED,
                    category: ERROR_CATEGORIES.GENERATION_GATE,
                    message: `Campo "${path}" sin capacidad mapeada en la matriz.`,
                    path
                })
            );
            continue;
        }

        const cap = capRes.value.capability;
        const compat = capRes.value.compatibility;
        let denyReason = null;
        let denyMessage = null;

        if (cap.normalizedStatus === CAPABILITY_VERIFICATION_STATES.UNKNOWN) {
            denyReason = 'unknown-capability';
            denyMessage = `La capacidad "${cap.capabilityId}" tiene estado "desconocido/unknown".`;
        } else if (cap.normalizedStatus !== CAPABILITY_VERIFICATION_STATES.VERIFIED || !cap.hasValidEvidence) {
            denyReason = 'provisional-or-unverified-capability';
            denyMessage = `La capacidad "${cap.capabilityId}" es "${cap.normalizedStatus}" y no cuenta con verificación ni evidencia reproducible.`;
        } else if (compat.versionStatus !== 'compatible') {
            denyReason = compat.versionStatus;
            denyMessage = compat.reasons[0] || `Incompatibilidad de versión para "${cap.capabilityId}".`;
        } else if (compat.hardwareStatus !== 'compatible') {
            denyReason = compat.hardwareStatus;
            denyMessage = compat.reasons[0] || `Incompatibilidad de hardware para "${cap.capabilityId}".`;
        } else if (compat.cryptoStatus !== 'compatible') {
            denyReason = compat.cryptoStatus;
            denyMessage = compat.reasons[0] || `Requisito criptográfico no confirmado para "${cap.capabilityId}".`;
        } else if (!compat.validatedForTargetVersion) {
            denyReason = 'unvalidated-target-version';
            denyMessage = `La capacidad "${cap.capabilityId}" no está validada específicamente para la versión "${profile.osVersion}".`;
        }

        if (denyReason) {
            blockedFields.push({
                path,
                domain,
                field,
                knowledgeState: node.knowledgeState,
                capabilityId: cap.capabilityId,
                capabilityStatus: cap.normalizedStatus,
                reason: denyReason,
                message: denyMessage
            });
            blockReasons.push(denyReason);
            blockErrors.push(
                createDomainError({
                    code: GATE_ERROR_CODES.GENERATION_BLOCKED,
                    category: ERROR_CATEGORIES.GENERATION_GATE,
                    message: denyMessage,
                    path,
                    details: { capabilityId: cap.capabilityId, status: cap.normalizedStatus, reason: denyReason }
                })
            );
            continue;
        }

        authorizedFields.push({
            path,
            domain,
            field,
            knowledgeState: node.knowledgeState,
            action: isExplicitNull ? 'explicit-disable' : 'configure',
            capabilityId: cap.capabilityId,
            validatedVersion: cap.validatedVersion,
            evidenceFixtures: cap.testFixtureIds
        });
    }

    for (const reqPath of requiredPaths) {
        const pathCheck = validateScalarString(reqPath, { path: 'requiredPaths' });
        if (isErr(pathCheck)) {
            return pathCheck;
        }
        const targetNode = byPath.get(reqPath);
        if (!targetNode || isUnknownKnowledge(targetNode)) {
            const msg = `Campo obligatorio "${reqPath}" ausente o en estado "unknown".`;
            blockReasons.push('required-field-missing-or-unknown');
            blockErrors.push(
                createDomainError({
                    code: GATE_ERROR_CODES.GENERATION_BLOCKED,
                    category: ERROR_CATEGORIES.GENERATION_GATE,
                    message: msg,
                    path: reqPath
                })
            );
        }
    }

    if (strictUnknown && unknownFields.length > 0) {
        blockReasons.push('unknown-fields-present');
        blockErrors.push(
            createDomainError({
                code: GATE_ERROR_CODES.GENERATION_BLOCKED,
                category: ERROR_CATEGORIES.GENERATION_GATE,
                message: `Modo estricto bloquea generación ante ${unknownFields.length} campo(s) en estado "unknown".`,
                path: 'sections'
            })
        );
    }

    if (authorizedFields.length === 0 && blockedFields.length === 0 && blockErrors.length === 0) {
        blockReasons.push('no-verified-actionable-fields');
        blockErrors.push(
            createDomainError({
                code: GATE_ERROR_CODES.GENERATION_BLOCKED,
                category: ERROR_CATEGORIES.GENERATION_GATE,
                message: 'No existen campos verificados y accionables para autorizar generación.',
                path: 'sections'
            })
        );
    }

    const uniqueReasons = Array.from(new Set(blockReasons));
    const authorized =
        uniqueReasons.length === 0 &&
        blockedFields.length === 0 &&
        redactedFields.length === 0 &&
        authorizedFields.length > 0;

    return ok(
        deepFreeze({
            authorized,
            generationAllowed: authorized,
            status: authorized ? 'authorized' : 'blocked',
            commandGenerationExecuted: false,
            deviceExecutionSupported: false,
            irId: ir.sourceMetadata.irId,
            targetProfile: profile,
            completeness: ir.sourceMetadata.completeness,
            authorizedFields,
            blockedFields,
            explicitlyDisabledFields,
            unknownFields,
            redactedFields,
            blockReasons: uniqueReasons,
            blockErrors
        })
    );
}

/**
 * Exige autorización estricta de generación. Devuelve Result.err si cualquier campo
 * o capacidad está bloqueado, no verificado o sin evidencia suficiente.
 * @param {unknown} irDocument
 * @param {ReturnType<import('../capabilities/capability-registry.js').createCapabilityRegistry>} capabilityRegistry
 * @param {object} [options]
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function authorizeGeneration(irDocument, capabilityRegistry, options = {}) {
    const evalRes = evaluateGenerationGate(irDocument, capabilityRegistry, options);
    if (isErr(evalRes)) {
        return evalRes;
    }

    if (evalRes.value.authorized !== true) {
        return err(
            evalRes.value.blockErrors.length > 0
                ? evalRes.value.blockErrors
                : [
                    createDomainError({
                        code: GATE_ERROR_CODES.GENERATION_BLOCKED,
                        category: ERROR_CATEGORIES.GENERATION_GATE,
                        message: 'La generación permanece bloqueada por falta de capacidades verificadas.',
                        path: 'generationGate'
                    })
                ]
        );
    }

    return evalRes;
}
