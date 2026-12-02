import { ERROR_CATEGORIES, createDomainError } from '../../core/common/errors.js';
import { ok, err, isErr } from '../../core/common/result.js';
import { inspectAndRedactJson, inspectAndRedactText } from '../../core/security/secret-redactor.js';
import {
    APPLICABILITY_STATES,
    COMPLETENESS_STATES,
    KNOWLEDGE_STATES,
    REDACTED_MARKER
} from '../../core/ir/ir-schema.js';
import {
    deepFreeze,
    isUnknownKnowledge,
    isRedactedTrackedValue
} from '../../core/ir/ir-value.js';
import { validateIrDocument } from '../../core/ir/ir-validator.js';
import { CAPABILITY_VERIFICATION_STATES } from '../capabilities/capability-loader.js';
import { evaluateCapabilityCompatibility } from '../capabilities/capability-registry.js';
import {
    AUDIT_SEVERITIES,
    AUDIT_STATUSES,
    AUDIT_OBSERVED_STATES,
    AUDIT_DIAGNOSTIC_KINDS,
    RULE_REGISTRY_ERROR_CODES
} from './rule-registry.js';

export const RULE_ENGINE_ERROR_CODES = Object.freeze({
    INVALID_REQUEST: 'NCA_AUDIT_ENGINE_INVALID_REQUEST',
    RULE_EXECUTION_FAILED: 'NCA_AUDIT_RULE_EXECUTION_FAILED'
});

const STATUS_SET = new Set(Object.values(AUDIT_STATUSES));
const SEVERITY_SET = new Set(Object.values(AUDIT_SEVERITIES));
const OBSERVED_SET = new Set(Object.values(AUDIT_OBSERVED_STATES));

/**
 * Redacta cadenas en hallazgos para impedir fugas de secretos incluso ante reglas defectuosas.
 * @param {unknown} val
 * @param {string} fallback
 * @returns {string}
 */
function redactAuditText(val, fallback = '') {
    if (typeof val !== 'string' || val.trim().length === 0) {
        return fallback;
    }
    const res = inspectAndRedactText(val, { path: 'auditText' });
    if (isErr(res)) {
        return fallback;
    }
    return res.value.redactedText;
}

/**
 * Construye evidencia e información de procedencia segura a partir de un TrackedValue.
 * Nunca expone secretos literales ni valores redactados.
 * @param {object | null} node
 * @param {string} affectedField
 * @returns {Readonly<object>}
 */
export function buildSafeEvidence(node, affectedField) {
    if (!node) {
        return deepFreeze({
            affectedField,
            presentInIr: false,
            knowledgeState: 'missing',
            isRedacted: false,
            safeValueSummary: null,
            provenance: null
        });
    }

    let safeSummary = null;
    if (isRedactedTrackedValue(node)) {
        safeSummary = REDACTED_MARKER;
    } else if (isUnknownKnowledge(node)) {
        safeSummary = 'unknown';
    } else if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
        safeSummary = 'explicit-null (negated/disabled)';
    } else {
        const sanitizedVal = inspectAndRedactJson(
            { val: node.value },
            { basePath: `evidence.${affectedField}`, collapseTrackedValues: false }
        );
        safeSummary = isErr(sanitizedVal) ? REDACTED_MARKER : sanitizedVal.value.sanitizedValue.val;
    }

    let safeProvenance = null;
    if (node.provenance && typeof node.provenance === 'object') {
        safeProvenance = {
            sourceType: node.provenance.sourceType,
            sourceRef: redactAuditText(node.provenance.sourceRef, 'ref'),
            redactedSnippet: node.provenance.redactedSnippet
                ? redactAuditText(node.provenance.redactedSnippet, REDACTED_MARKER)
                : null,
            parserRuleId: node.provenance.parserRuleId
                ? redactAuditText(node.provenance.parserRuleId, 'rule')
                : null,
            negationObserved: Boolean(node.provenance.negationObserved)
        };
    }

    return deepFreeze({
        affectedField,
        presentInIr: true,
        knowledgeState: node.knowledgeState,
        isRedacted: isRedactedTrackedValue(node),
        safeValueSummary: safeSummary,
        provenance: safeProvenance
    });
}

function resolveDiagnosticKind(status, severity) {
    if (status === AUDIT_STATUSES.FAIL) {
        return severity === AUDIT_SEVERITIES.CRITICAL || severity === AUDIT_SEVERITIES.HIGH
            ? AUDIT_DIAGNOSTIC_KINDS.CONFIRMED_ERROR
            : AUDIT_DIAGNOSTIC_KINDS.WARNING;
    }
    if (status === AUDIT_STATUSES.PASS) {
        return AUDIT_DIAGNOSTIC_KINDS.INFO;
    }
    if (status === AUDIT_STATUSES.NOT_APPLICABLE) {
        return AUDIT_DIAGNOSTIC_KINDS.NOT_APPLICABLE;
    }
    return AUDIT_DIAGNOSTIC_KINDS.NOT_EVALUABLE;
}

function getFieldFromIr(ir, affectedField) {
    const parts = affectedField.split('.');
    let cursor = ir.sections;
    for (const part of parts) {
        if (!cursor || typeof cursor !== 'object' || !Object.prototype.hasOwnProperty.call(cursor, part)) {
            return null;
        }
        cursor = cursor[part];
    }
    return cursor && typeof cursor === 'object' ? cursor : null;
}

function resolveFieldWithAliases(ir, rule) {
    const candidates = [rule.affectedField, ...(Array.isArray(rule.fieldAliases) ? rule.fieldAliases : [])];
    const found = [];
    for (const path of candidates) {
        const node = getFieldFromIr(ir, path);
        if (node) {
            found.push({ path, node });
        }
    }
    if (found.length === 0) {
        return { node: null, resolvedPath: rule.affectedField, ambiguous: false };
    }
    if (found.length > 1) {
        const serialized = found.map((f) => JSON.stringify({
            knowledgeState: f.node.knowledgeState,
            value: f.node.value
        }));
        const distinct = new Set(serialized);
        if (distinct.size > 1) {
            return {
                node: found[0].node,
                resolvedPath: found.map((f) => f.path).join(' | '),
                ambiguous: true
            };
        }
    }
    return { node: found[0].node, resolvedPath: found[0].path, ambiguous: false };
}

/**
 * Resuelve metadatos de capacidad y referencias oficiales desde CapabilityRegistry.
 */
function resolveRuleCapabilityInfo(rule, ir, capabilityRegistry) {
    if (!rule.capabilityId) {
        return {
            capability: null,
            capabilityStatus: 'not-linked',
            capabilityVerified: false,
            compatibility: null,
            docReferences: []
        };
    }

    const profile = ir.sourceMetadata.targetProfile;
    const capRes = capabilityRegistry.getCapabilityById({
        vendor: profile.vendor,
        osFamily: profile.osFamily,
        capabilityId: rule.capabilityId
    });
    if (isErr(capRes) || !capRes.value) {
        return {
            capability: null,
            capabilityStatus: 'unmapped',
            capabilityVerified: false,
            compatibility: null,
            docReferences: []
        };
    }

    const cap = capRes.value;
    const compat = evaluateCapabilityCompatibility({
        vendor: profile.vendor,
        osFamily: profile.osFamily,
        osVersion: profile.osVersion,
        hardwareFamily: profile.hardwareFamily ?? null,
        licenseTier: profile.licenseTier ?? null,
        capability: cap
    });

    const verifiedForTarget = Boolean(
        cap.normalizedStatus === CAPABILITY_VERIFICATION_STATES.VERIFIED &&
        cap.hasValidEvidence &&
        compat.validatedForTargetVersion
    );

    const refs = Array.isArray(cap.docReferences)
        ? cap.docReferences.map((r) => ({
            publisher: r.publisher,
            documentTitle: r.documentTitle,
            sectionOrCommand: r.sectionOrCommand,
            applicableVersion: r.applicableVersion,
            officialUrl: r.officialUrl,
            sourceVerification: r.sourceVerification
        }))
        : [];

    return {
        capability: cap,
        capabilityStatus: cap.normalizedStatus,
        capabilityVerified: verifiedForTarget,
        compatibility: compat,
        docReferences: refs
    };
}

/**
 * Ejecuta deterministamente las reglas aplicables sobre un IR validado, sin emitir pass
 * sin evidencia suficiente ni exponer secretos.
 * @param {object} params
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function evaluateRulesOnIr({
    irDocument,
    ruleRegistry,
    capabilityRegistry,
    strictCapabilityVerification = true
}) {
    const irRes = validateIrDocument(irDocument);
    if (isErr(irRes)) {
        return irRes;
    }

    if (!ruleRegistry || typeof ruleRegistry.getRulesForPlatform !== 'function') {
        return err(
            createDomainError({
                code: RULE_ENGINE_ERROR_CODES.INVALID_REQUEST,
                category: ERROR_CATEGORIES.AUDIT,
                message: 'RuleEngine requiere un RuleRegistry válido.',
                path: 'ruleRegistry'
            })
        );
    }

    if (!capabilityRegistry || typeof capabilityRegistry.getCapabilityById !== 'function') {
        return err(
            createDomainError({
                code: RULE_ENGINE_ERROR_CODES.INVALID_REQUEST,
                category: ERROR_CATEGORIES.AUDIT,
                message: 'RuleEngine requiere un CapabilityRegistry válido.',
                path: 'capabilityRegistry'
            })
        );
    }

    const ir = irRes.value;
    const profile = ir.sourceMetadata.targetProfile;
    const rulesRes = ruleRegistry.getRulesForPlatform(profile.vendor, profile.osFamily);
    if (isErr(rulesRes)) {
        return rulesRes;
    }

    const findings = [];
    const seenRuleIds = new Set();

    for (const rule of rulesRes.value) {
        if (seenRuleIds.has(rule.ruleId)) {
            continue;
        }
        seenRuleIds.add(rule.ruleId);

        const capInfo = resolveRuleCapabilityInfo(rule, ir, capabilityRegistry);
        const fieldResolution = resolveFieldWithAliases(ir, rule);
        const node = fieldResolution.node;
        const evidence = buildSafeEvidence(node, fieldResolution.resolvedPath);
        const domainApplicability =
            (ir.applicabilityByDomain && ir.applicabilityByDomain[rule.domain]) ||
            APPLICABILITY_STATES.UNDETERMINED;

        let rawOutcome;

        if (domainApplicability === APPLICABILITY_STATES.NOT_APPLICABLE) {
            rawOutcome = {
                status: AUDIT_STATUSES.NOT_APPLICABLE,
                observedState: AUDIT_OBSERVED_STATES.NOT_APPLICABLE,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: `El dominio "${rule.domain}" está declarado como not-applicable en el IR.`
            };
        } else if (fieldResolution.ambiguous) {
            rawOutcome = {
                status: AUDIT_STATUSES.FAIL,
                observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                severity: AUDIT_SEVERITIES.HIGH,
                justification: `Contradicción detectada entre rutas equivalentes en el IR (${fieldResolution.resolvedPath}); la entrada es ambigua.`
            };
        } else if (capInfo.capabilityStatus === CAPABILITY_VERIFICATION_STATES.UNKNOWN) {
            rawOutcome = {
                status: capInfo.compatibility && capInfo.compatibility.hardwareStatus === 'incompatible-hardware'
                    ? AUDIT_STATUSES.NOT_APPLICABLE
                    : AUDIT_STATUSES.NOT_EVALUABLE,
                observedState: capInfo.compatibility && capInfo.compatibility.hardwareStatus === 'incompatible-hardware'
                    ? AUDIT_OBSERVED_STATES.NOT_APPLICABLE
                    : AUDIT_OBSERVED_STATES.NOT_VERIFIABLE,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: `La capacidad "${rule.capabilityId}" tiene estado "desconocido/unknown" y no posee evidencia suficiente para evaluación definitiva.`
            };
        } else if (!node) {
            const completeness = ir.sourceMetadata.completeness;
            const domainComp = ir.domainCompleteness && ir.domainCompleteness[rule.domain];
            const isMissingBecauseIncomplete =
                completeness === COMPLETENESS_STATES.TRUNCATED ||
                completeness === COMPLETENESS_STATES.PARTIAL ||
                domainComp !== COMPLETENESS_STATES.COMPLETE;

            rawOutcome = {
                status: AUDIT_STATUSES.NOT_EVALUABLE,
                observedState: isMissingBecauseIncomplete
                    ? AUDIT_OBSERVED_STATES.UNKNOWN
                    : AUDIT_OBSERVED_STATES.NOT_VERIFIABLE,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: isMissingBecauseIncomplete
                    ? `Campo "${rule.affectedField}" ausente en IR de completitud "${completeness}"; no se asume cumplimiento ni valor por defecto.`
                    : `Campo "${rule.affectedField}" no presente en el IR; requiere evidencia explícita para evaluar.`
            };
        } else if (isUnknownKnowledge(node)) {
            rawOutcome = {
                status: AUDIT_STATUSES.NOT_EVALUABLE,
                observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: `El campo "${rule.affectedField}" tiene knowledgeState "unknown"; la incertidumbre nunca se interpreta como cumplimiento.`
            };
        } else {
            try {
                rawOutcome = rule.evaluate({
                    ir,
                    node,
                    profile,
                    capInfo,
                    evidence
                });
            } catch {
                return err(
                    createDomainError({
                        code: RULE_ENGINE_ERROR_CODES.RULE_EXECUTION_FAILED,
                        category: ERROR_CATEGORIES.AUDIT,
                        message: `Error controlado al evaluar regla "${rule.ruleId}".`,
                        path: rule.affectedField
                    })
                );
            }
        }

        if (!rawOutcome || typeof rawOutcome !== 'object' || !STATUS_SET.has(rawOutcome.status)) {
            return err(
                createDomainError({
                    code: RULE_ENGINE_ERROR_CODES.RULE_EXECUTION_FAILED,
                    category: ERROR_CATEGORIES.AUDIT,
                    message: `La regla "${rule.ruleId}" devolvió un estado inválido.`,
                    path: rule.ruleId
                })
            );
        }

        let finalStatus = rawOutcome.status;
        let finalObserved = OBSERVED_SET.has(rawOutcome.observedState)
            ? rawOutcome.observedState
            : AUDIT_OBSERVED_STATES.NOT_VERIFIABLE;
        let finalSeverity = SEVERITY_SET.has(rawOutcome.severity)
            ? rawOutcome.severity
            : rule.severity;
        let finalJustification = redactAuditText(
            rawOutcome.justification,
            'Resultado evaluado de forma determinista sin exponer secretos.'
        );
        let finalRecommendation = redactAuditText(
            rawOutcome.recommendation || rule.recommendation,
            rule.recommendation
        );

        if (
            finalStatus === AUDIT_STATUSES.PASS &&
            strictCapabilityVerification &&
            rule.requiresVerifiedCapabilityForPass &&
            !capInfo.capabilityVerified
        ) {
            finalStatus = AUDIT_STATUSES.NOT_EVALUABLE;
            finalObserved = AUDIT_OBSERVED_STATES.NOT_VERIFIABLE;
            finalSeverity = AUDIT_SEVERITIES.INFORMATIONAL;
            finalJustification =
                `${finalJustification} Resultado marcado como no verificable (not-evaluable) porque la capacidad "${rule.capabilityId}" permanece en estado "${capInfo.capabilityStatus}" sin evidencia reproducible.`;
        }

        if (finalStatus === AUDIT_STATUSES.PASS) {
            finalSeverity = AUDIT_SEVERITIES.INFORMATIONAL;
        }

        const sanitizedFindingRes = inspectAndRedactJson(
            {
                ruleId: rule.ruleId,
                severity: finalSeverity,
                status: finalStatus,
                observedState: finalObserved,
                diagnosticKind: resolveDiagnosticKind(finalStatus, finalSeverity),
                vendor: profile.vendor,
                osFamily: profile.osFamily,
                osVersion: profile.osVersion,
                domain: rule.domain,
                affectedField: rule.affectedField,
                capabilityId: rule.capabilityId,
                capabilityStatus: capInfo.capabilityStatus,
                capabilityVerified: capInfo.capabilityVerified,
                title: rule.title,
                description: redactAuditText(rawOutcome.description || rule.description, rule.description),
                justification: finalJustification,
                recommendation: finalRecommendation,
                applicability: domainApplicability,
                evidence,
                provenance: evidence.provenance,
                docReferences: capInfo.docReferences
            },
            { basePath: `findings[${findings.length}]`, collapseTrackedValues: false }
        );

        if (isErr(sanitizedFindingRes)) {
            return sanitizedFindingRes;
        }

        findings.push(sanitizedFindingRes.value.sanitizedValue);
    }

    return ok(deepFreeze(findings));
}
