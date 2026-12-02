import { ERROR_CATEGORIES, createDomainError } from '../common/errors.js';
import { ok, err, isErr } from '../common/result.js';
import { validateScalarString } from '../validators/input-validators.js';
import {
    KNOWLEDGE_STATES,
    COMPLETENESS_STATES,
    INPUT_ORIGINS,
    PROVENANCE_SOURCE_TYPES
} from '../ir/ir-schema.js';
import {
    deepFreeze,
    isTrackedValueCandidate,
    isPresentKnowledge,
    isExplicitNullKnowledge,
    isUnknownKnowledge,
    isRedactedTrackedValue,
    hasUsableLiteralValue
} from '../ir/ir-value.js';
import { validateIrDocument } from '../ir/ir-validator.js';
import { normalizeToIr } from '../normalizer/ir-normalizer.js';
import { evaluateGenerationGate, authorizeGeneration } from '../generation/generation-gate.js';
import { generateConfigurationFromAuthorizedPlan } from '../generators/generator-engine.js';
import { auditConfigurationIr } from '../audit/audit-engine.js';

export const BUILDER_ERROR_CODES = Object.freeze({
    INSUFFICIENT_DATA: 'NCA_BUILDER_INSUFFICIENT_DATA',
    INVALID_DRAFT: 'NCA_BUILDER_INVALID_DRAFT',
    TRUNCATED_IR_NOT_BUILDABLE: 'NCA_BUILDER_TRUNCATED_IR',
    REDACTED_SECRET_REQUIRED: 'NCA_BUILDER_REDACTED_SECRET_REQUIRED'
});

/**
 * Recorre las secciones del IR validado recopilando todos los nodos TrackedValue por ruta.
 * @param {Record<string, unknown>} sections
 * @returns {Array<{ path: string, node: object }>}
 */
function collectTrackedFields(sections) {
    const collected = [];
    const stack = [{ node: sections, path: '' }];

    while (stack.length > 0) {
        const { node, path } = stack.pop();
        if (isTrackedValueCandidate(node)) {
            collected.push({ path, node });
            continue;
        }
        if (Array.isArray(node)) {
            for (let i = node.length - 1; i >= 0; i -= 1) {
                stack.push({ node: node[i], path: `${path}[${i}]` });
            }
            continue;
        }
        if (node && typeof node === 'object') {
            const keys = Object.keys(node);
            for (let i = keys.length - 1; i >= 0; i -= 1) {
                const key = keys[i];
                const nextPath = path ? `${path}.${key}` : key;
                stack.push({ node: node[key], path: nextPath });
            }
        }
    }

    return collected;
}

/**
 * Construye un plan estructurado a partir de un documento IR previamente validado.
 * No genera comandos CLI ni se conecta a dispositivos de red.
 * Rechaza datos insuficientes, configuraciones truncadas (si se exige completitud)
 * y campos requeridos cuyo estado sea unknown o secreto redactado.
 * @param {unknown} irDocument
 * @param {object} [options]
 * @param {string[]} [options.requiredPaths]
 * @param {boolean} [options.requireComplete]
 * @param {boolean} [options.allowEmptyPlan]
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function buildStructuredPlanFromIr(
    irDocument,
    {
        requiredPaths = [],
        requireComplete = false,
        allowEmptyPlan = false
    } = {}
) {
    const irValidation = validateIrDocument(irDocument);
    if (isErr(irValidation)) {
        return irValidation;
    }

    const validatedIr = irValidation.value;
    const errors = [];

    if (requireComplete && validatedIr.sourceMetadata.completeness !== COMPLETENESS_STATES.COMPLETE) {
        errors.push(
            createDomainError({
                code: BUILDER_ERROR_CODES.TRUNCATED_IR_NOT_BUILDABLE,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: `El IR tiene completitud "${validatedIr.sourceMetadata.completeness}"; se requiere "complete" para construir el plan.`,
                path: 'sourceMetadata.completeness'
            })
        );
    }

    const allFields = collectTrackedFields(validatedIr.sections);
    const byPath = new Map();
    const readyFields = [];
    const explicitlyDisabledFields = [];
    const unknownFields = [];
    const redactedFields = [];

    for (const item of allFields) {
        byPath.set(item.path, item.node);

        if (isUnknownKnowledge(item.node)) {
            unknownFields.push(
                Object.freeze({
                    path: item.path,
                    knowledgeState: KNOWLEDGE_STATES.UNKNOWN,
                    provenanceRef: item.node.provenance ? item.node.provenance.sourceRef : null
                })
            );
            continue;
        }

        if (isRedactedTrackedValue(item.node)) {
            redactedFields.push(
                Object.freeze({
                    path: item.path,
                    knowledgeState: KNOWLEDGE_STATES.PRESENT,
                    redactionReason: item.node.redaction.reason,
                    provenanceRef: item.node.provenance.sourceRef
                })
            );
            continue;
        }

        if (isExplicitNullKnowledge(item.node)) {
            explicitlyDisabledFields.push(
                Object.freeze({
                    path: item.path,
                    knowledgeState: KNOWLEDGE_STATES.NULL,
                    provenanceRef: item.node.provenance.sourceRef
                })
            );
            continue;
        }

        if (isPresentKnowledge(item.node) && hasUsableLiteralValue(item.node)) {
            readyFields.push(
                Object.freeze({
                    path: item.path,
                    knowledgeState: KNOWLEDGE_STATES.PRESENT,
                    value: item.node.value,
                    provenanceRef: item.node.provenance.sourceRef
                })
            );
        }
    }

    for (const reqPath of requiredPaths) {
        const pathCheck = validateScalarString(reqPath, { path: 'requiredPaths' });
        if (isErr(pathCheck)) {
            errors.push(...pathCheck.errors);
            continue;
        }

        const targetNode = byPath.get(reqPath);
        if (!targetNode) {
            errors.push(
                createDomainError({
                    code: BUILDER_ERROR_CODES.INSUFFICIENT_DATA,
                    category: ERROR_CATEGORIES.IR_STRUCTURE,
                    message: `Falta el campo obligatorio "${reqPath}" en el IR.`,
                    path: reqPath
                })
            );
            continue;
        }

        if (isUnknownKnowledge(targetNode)) {
            errors.push(
                createDomainError({
                    code: BUILDER_ERROR_CODES.INSUFFICIENT_DATA,
                    category: ERROR_CATEGORIES.IR_STRUCTURE,
                    message: `El campo obligatorio "${reqPath}" está en estado "unknown" (evidencia insuficiente).`,
                    path: reqPath
                })
            );
            continue;
        }

        if (isRedactedTrackedValue(targetNode)) {
            errors.push(
                createDomainError({
                    code: BUILDER_ERROR_CODES.REDACTED_SECRET_REQUIRED,
                    category: ERROR_CATEGORIES.IR_REDACTION,
                    message: `El campo obligatorio "${reqPath}" fue redactado y no dispone de valor literal utilizable.`,
                    path: reqPath
                })
            );
        }
    }

    if (!allowEmptyPlan && readyFields.length === 0 && explicitlyDisabledFields.length === 0) {
        errors.push(
            createDomainError({
                code: BUILDER_ERROR_CODES.INSUFFICIENT_DATA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: 'El IR no contiene campos confirmados suficientes para construir un plan estructurado.',
                path: 'sections'
            })
        );
    }

    if (errors.length > 0) {
        return err(errors);
    }

    return ok(
        deepFreeze({
            irId: validatedIr.sourceMetadata.irId,
            irSchemaVersion: validatedIr.irSchemaVersion,
            targetProfile: validatedIr.sourceMetadata.targetProfile,
            completeness: validatedIr.sourceMetadata.completeness,
            applicabilityByDomain: validatedIr.applicabilityByDomain,
            readyFields,
            explicitlyDisabledFields,
            unknownFields,
            redactedFields,
            deviceExecutionSupported: false,
            commandGenerationExecuted: false
        })
    );
}

/**
 * Construye un documento IR validado desde un borrador guiado del constructor (ConfigBuilder).
 * Preserva campos desconocidos como unknown sin convertirlos en false.
 * @param {object} guidedDraft
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function buildIrFromGuidedDraft(guidedDraft) {
    if (!guidedDraft || typeof guidedDraft !== 'object' || Array.isArray(guidedDraft)) {
        return err(
            createDomainError({
                code: BUILDER_ERROR_CODES.INVALID_DRAFT,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'El borrador del ConfigBuilder debe ser un objeto válido.',
                path: 'guidedDraft'
            })
        );
    }

    if (!Array.isArray(guidedDraft.fields) || guidedDraft.fields.length === 0) {
        return err(
            createDomainError({
                code: BUILDER_ERROR_CODES.INSUFFICIENT_DATA,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'El borrador guiado debe incluir al menos un campo definido.',
                path: 'guidedDraft.fields'
            })
        );
    }

    const entries = [];
    const errors = [];

    for (let i = 0; i < guidedDraft.fields.length; i += 1) {
        const item = guidedDraft.fields[i];
        const fieldPath = `guidedDraft.fields[${i}]`;

        if (!item || typeof item !== 'object' || Array.isArray(item)) {
            errors.push(
                createDomainError({
                    code: BUILDER_ERROR_CODES.INVALID_DRAFT,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: 'Cada campo del borrador debe ser un objeto.',
                    path: fieldPath
                })
            );
            continue;
        }

        const controlId = typeof item.controlId === 'string' && item.controlId.trim().length > 0
            ? item.controlId.trim()
            : `builder-item-${i + 1}`;
        const hasValue = item.value !== undefined && item.value !== null;
        const isUnknown = item.knowledgeState === KNOWLEDGE_STATES.UNKNOWN;
        const isNullOrDisabled = item.knowledgeState === KNOWLEDGE_STATES.NULL || item.disabled === true;
        const isRedacted = item.isRedacted === true;

        if (isUnknown && (isNullOrDisabled || isRedacted || hasValue)) {
            errors.push(
                createDomainError({
                    code: BUILDER_ERROR_CODES.INVALID_DRAFT,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: 'Un campo del borrador en estado "unknown" no puede combinar disabled, isRedacted ni value.',
                    path: fieldPath
                })
            );
            continue;
        }

        if (isNullOrDisabled && (isRedacted || hasValue)) {
            errors.push(
                createDomainError({
                    code: BUILDER_ERROR_CODES.INVALID_DRAFT,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: 'Un campo deshabilitado o en estado "null" no puede declarar isRedacted ni value.',
                    path: fieldPath
                })
            );
            continue;
        }

        if (isUnknown) {
            entries.push({
                domain: item.domain,
                field: item.field,
                knowledgeState: KNOWLEDGE_STATES.UNKNOWN,
                provenance: {
                    sourceType: PROVENANCE_SOURCE_TYPES.BUILDER_FIELD,
                    sourceRef: controlId,
                    redactedSnippet: null,
                    parserRuleId: null,
                    negationObserved: false
                }
            });
            continue;
        }

        if (isNullOrDisabled) {
            entries.push({
                domain: item.domain,
                field: item.field,
                negated: true,
                provenance: {
                    sourceType: PROVENANCE_SOURCE_TYPES.BUILDER_FIELD,
                    sourceRef: controlId,
                    redactedSnippet: null,
                    parserRuleId: null,
                    negationObserved: true
                }
            });
            continue;
        }

        if (isRedacted) {
            entries.push({
                domain: item.domain,
                field: item.field,
                isRedacted: true,
                nonSensitiveMetadata: item.nonSensitiveMetadata || null,
                provenance: {
                    sourceType: PROVENANCE_SOURCE_TYPES.BUILDER_FIELD,
                    sourceRef: controlId,
                    redactedSnippet: null,
                    parserRuleId: null,
                    negationObserved: false
                }
            });
            continue;
        }

        entries.push({
            domain: item.domain,
            field: item.field,
            value: item.value,
            valueType: item.valueType || 'raw',
            preserveOriginal: Boolean(item.preserveOriginal),
            nonSensitiveMetadata: item.nonSensitiveMetadata || null,
            provenance: {
                sourceType: PROVENANCE_SOURCE_TYPES.BUILDER_FIELD,
                sourceRef: controlId,
                redactedSnippet: null,
                parserRuleId: null,
                negationObserved: false
            }
        });
    }

    if (errors.length > 0) {
        return err(errors);
    }

    return normalizeToIr({
        irId: guidedDraft.irId,
        createdAt: guidedDraft.createdAt,
        inputOrigin: INPUT_ORIGINS.BUILDER,
        completeness: guidedDraft.completeness || COMPLETENESS_STATES.PARTIAL,
        targetProfile: guidedDraft.targetProfile,
        applicabilityByDomain: guidedDraft.applicabilityByDomain || {},
        domainCompleteness: guidedDraft.domainCompleteness || {},
        entries,
        unrecognizedLines: []
    });
}

/**
 * Integra ConfigBuilder con CapabilityRegistry y GenerationGate.
 * Construye el plan estructurado y evalúa la autorización estricta de generación
 * sin generar comandos reales ni ejecutar acciones en dispositivos.
 * @param {unknown} irDocument
 * @param {ReturnType<import('../capabilities/capability-registry.js').createCapabilityRegistry>} capabilityRegistry
 * @param {object} [options]
 * @param {string[]} [options.requiredPaths]
 * @param {boolean} [options.requireComplete]
 * @param {boolean} [options.allowEmptyPlan]
 * @param {boolean} [options.strictUnknown]
 * @param {boolean} [options.enforceGate]
 * @param {object | null} [options.fieldCapabilityMap]
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function buildGenerationAuthorizedPlan(
    irDocument,
    capabilityRegistry,
    {
        requiredPaths = [],
        requireComplete = true,
        allowEmptyPlan = false,
        strictUnknown = false,
        enforceGate = true,
        fieldCapabilityMap = null
    } = {}
) {
    const planRes = buildStructuredPlanFromIr(irDocument, {
        requiredPaths,
        requireComplete,
        allowEmptyPlan
    });
    if (isErr(planRes)) {
        return planRes;
    }

    const gateOptions = {
        requireComplete,
        strictUnknown,
        requiredPaths,
        fieldCapabilityMap
    };

    const gateRes = enforceGate
        ? authorizeGeneration(irDocument, capabilityRegistry, gateOptions)
        : evaluateGenerationGate(irDocument, capabilityRegistry, gateOptions);

    if (isErr(gateRes)) {
        return gateRes;
    }

    return ok(
        deepFreeze({
            plan: planRes.value,
            generationGate: gateRes.value,
            generationAuthorized: gateRes.value.authorized,
            commandGenerationExecuted: false,
            deviceExecutionSupported: false
        })
    );
}

/**
 * Integra ConfigBuilder, CapabilityRegistry, GenerationGate y los generadores por fabricante.
 * Mantiene bloqueada la generación si no existen capacidades verificadas con evidencia válida
 * y nunca ejecuta comandos ni se conecta a dispositivos de red.
 * @param {unknown} irDocument
 * @param {ReturnType<import('../capabilities/capability-registry.js').createCapabilityRegistry>} capabilityRegistry
 * @param {object} [options]
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function buildAndGenerateConfig(irDocument, capabilityRegistry, options = {}) {
    const authPlanRes = buildGenerationAuthorizedPlan(irDocument, capabilityRegistry, {
        ...options,
        enforceGate: true
    });
    if (isErr(authPlanRes)) {
        return authPlanRes;
    }

    const genRes = generateConfigurationFromAuthorizedPlan({
        irDocument,
        authorizedGatePlan: authPlanRes.value.generationGate,
        capabilityRegistry,
        rejectUnknownFields: options.rejectUnknownFields ?? true
    });
    if (isErr(genRes)) {
        return genRes;
    }

    return ok(
        deepFreeze({
            plan: authPlanRes.value.plan,
            generationGate: authPlanRes.value.generationGate,
            generatedConfig: genRes.value,
            commandGenerationExecuted: true,
            deviceExecutionSupported: false,
            remoteExecutionAttempted: false
        })
    );
}

/**
 * Integra ConfigBuilder con AuditEngine: construye el plan estructurado
 * y ejecuta la auditoría estática determinista sobre el IR sin alterar
 * el bloqueo estricto de GenerationGate ni conectarse a equipos reales.
 * @param {unknown} irDocument
 * @param {ReturnType<import('../capabilities/capability-registry.js').createCapabilityRegistry>} capabilityRegistry
 * @param {object} [options]
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function auditPlanWithConfigBuilder(irDocument, capabilityRegistry, options = {}) {
    const planRes = buildStructuredPlanFromIr(irDocument, {
        requiredPaths: options.requiredPaths || [],
        requireComplete: options.requireComplete === true,
        allowEmptyPlan: options.allowEmptyPlan !== false
    });
    if (isErr(planRes)) {
        return planRes;
    }

    const auditRes = auditConfigurationIr(irDocument, {
        capabilityRegistry,
        ruleRegistry: options.ruleRegistry || null,
        strictCapabilityVerification: options.strictCapabilityVerification !== false
    });
    if (isErr(auditRes)) {
        return auditRes;
    }

    const gateRes = evaluateGenerationGate(irDocument, capabilityRegistry, {
        requireComplete: options.requireComplete === true,
        strictUnknown: options.strictUnknown === true
    });
    if (isErr(gateRes)) {
        return gateRes;
    }

    return ok(
        deepFreeze({
            plan: planRes.value,
            auditReport: auditRes.value,
            generationGate: gateRes.value,
            generationAuthorized: gateRes.value.authorized,
            deviceExecutionSupported: false,
            remoteExecutionAttempted: false,
            commandGenerationExecuted: false
        })
    );
}
