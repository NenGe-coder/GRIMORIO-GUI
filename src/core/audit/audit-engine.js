import { ERROR_CATEGORIES, createDomainError } from '../common/errors.js';
import { ok, err, isErr } from '../common/result.js';
import { COMPLETENESS_STATES } from '../ir/ir-schema.js';
import { deepFreeze } from '../ir/ir-value.js';
import { validateIrDocument } from '../ir/ir-validator.js';
import { CAPABILITY_VERIFICATION_STATES } from '../capabilities/capability-loader.js';
import { isTargetVersionInPlatformScope } from '../capabilities/capability-registry.js';
import {
    AUDIT_DIAGNOSTIC_KINDS,
    AUDIT_OBSERVED_STATES,
    AUDIT_SEVERITIES,
    AUDIT_STATUSES,
    createRuleRegistry
} from './rule-registry.js';
import { evaluateRulesOnIr } from './rule-engine.js';
import { CISCO_IOS_AUDIT_RULES } from './rules/cisco-ios-rules.js';
import { MIKROTIK_ROS_AUDIT_RULES } from './rules/mikrotik-ros-rules.js';

export const AUDIT_ENGINE_ERROR_CODES = Object.freeze({
    INVALID_REQUEST: 'NCA_AUDIT_ENGINE_INVALID_REQUEST',
    UNSUPPORTED_VERSION: 'NCA_AUDIT_UNSUPPORTED_VERSION',
    UNSUPPORTED_PLATFORM: 'NCA_AUDIT_UNSUPPORTED_PLATFORM'
});

const SEVERITY_RANK = Object.freeze({
    [AUDIT_SEVERITIES.CRITICAL]: 1,
    [AUDIT_SEVERITIES.HIGH]: 2,
    [AUDIT_SEVERITIES.MEDIUM]: 3,
    [AUDIT_SEVERITIES.LOW]: 4,
    [AUDIT_SEVERITIES.INFORMATIONAL]: 5
});

const STATUS_RANK = Object.freeze({
    [AUDIT_STATUSES.FAIL]: 1,
    [AUDIT_STATUSES.NOT_EVALUABLE]: 2,
    [AUDIT_STATUSES.NOT_APPLICABLE]: 3,
    [AUDIT_STATUSES.PASS]: 4
});

/**
 * Construye un RuleRegistry inicializado con las reglas deterministas por defecto
 * de Cisco IOS 15.x y MikroTik RouterOS 7.x.
 * @returns {{ ok: true, value: ReturnType<typeof createRuleRegistry> } | { ok: false, errors: readonly object[] }}
 */
export function createDefaultRuleRegistry() {
    const registry = createRuleRegistry();
    const ciscoRes = registry.registerMany(CISCO_IOS_AUDIT_RULES);
    if (isErr(ciscoRes)) {
        return ciscoRes;
    }
    const mtRes = registry.registerMany(MIKROTIK_ROS_AUDIT_RULES);
    if (isErr(mtRes)) {
        return mtRes;
    }
    return ok(registry);
}

/**
 * Ejecuta una auditoría estática determinista sobre un IR validado sin inventar
 * valores por defecto ni ejecutar comandos en dispositivos reales.
 * @param {unknown} irDocument
 * @param {object} options
 * @param {ReturnType<import('../capabilities/capability-registry.js').createCapabilityRegistry>} options.capabilityRegistry
 * @param {ReturnType<typeof createRuleRegistry>} [options.ruleRegistry]
 * @param {boolean} [options.strictCapabilityVerification=true]
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function auditConfigurationIr(
    irDocument,
    {
        capabilityRegistry,
        ruleRegistry = null,
        strictCapabilityVerification = true
    } = {}
) {
    const irRes = validateIrDocument(irDocument);
    if (isErr(irRes)) {
        return irRes;
    }

    if (!capabilityRegistry || typeof capabilityRegistry.getCapabilityById !== 'function') {
        return err(
            createDomainError({
                code: AUDIT_ENGINE_ERROR_CODES.INVALID_REQUEST,
                category: ERROR_CATEGORIES.AUDIT,
                message: 'AuditEngine requiere un CapabilityRegistry válido.',
                path: 'capabilityRegistry'
            })
        );
    }

    const ir = irRes.value;
    const profile = ir.sourceMetadata.targetProfile;

    if (!isTargetVersionInPlatformScope(profile.vendor, profile.osFamily, profile.osVersion)) {
        return err(
            createDomainError({
                code: AUDIT_ENGINE_ERROR_CODES.UNSUPPORTED_VERSION,
                category: ERROR_CATEGORIES.AUDIT,
                message: `La versión objetivo "${profile.osVersion}" está fuera del alcance soportado para ${profile.vendor}/${profile.osFamily}.`,
                path: 'sourceMetadata.targetProfile.osVersion'
            })
        );
    }

    let activeRuleRegistry = ruleRegistry;
    if (!activeRuleRegistry) {
        const defRes = createDefaultRuleRegistry();
        if (isErr(defRes)) {
            return defRes;
        }
        activeRuleRegistry = defRes.value;
    }

    const evalRes = evaluateRulesOnIr({
        irDocument: ir,
        ruleRegistry: activeRuleRegistry,
        capabilityRegistry,
        strictCapabilityVerification
    });
    if (isErr(evalRes)) {
        return evalRes;
    }

    const sortedFindings = [...evalRes.value].sort((a, b) => {
        const statusDiff = (STATUS_RANK[a.status] ?? 99) - (STATUS_RANK[b.status] ?? 99);
        if (statusDiff !== 0) {
            return statusDiff;
        }
        const sevDiff = (SEVERITY_RANK[a.severity] ?? 99) - (SEVERITY_RANK[b.severity] ?? 99);
        if (sevDiff !== 0) {
            return sevDiff;
        }
        return a.ruleId.localeCompare(b.ruleId);
    });

    const byStatus = {
        [AUDIT_STATUSES.PASS]: 0,
        [AUDIT_STATUSES.FAIL]: 0,
        [AUDIT_STATUSES.NOT_APPLICABLE]: 0,
        [AUDIT_STATUSES.NOT_EVALUABLE]: 0
    };

    const byObservedState = {
        [AUDIT_OBSERVED_STATES.COMPLIANT]: 0,
        [AUDIT_OBSERVED_STATES.NON_COMPLIANT]: 0,
        [AUDIT_OBSERVED_STATES.UNKNOWN]: 0,
        [AUDIT_OBSERVED_STATES.NOT_APPLICABLE]: 0,
        [AUDIT_OBSERVED_STATES.NOT_VERIFIABLE]: 0
    };

    const bySeverity = {
        [AUDIT_SEVERITIES.CRITICAL]: 0,
        [AUDIT_SEVERITIES.HIGH]: 0,
        [AUDIT_SEVERITIES.MEDIUM]: 0,
        [AUDIT_SEVERITIES.LOW]: 0,
        [AUDIT_SEVERITIES.INFORMATIONAL]: 0
    };

    const byDiagnosticKind = {
        [AUDIT_DIAGNOSTIC_KINDS.CONFIRMED_ERROR]: 0,
        [AUDIT_DIAGNOSTIC_KINDS.WARNING]: 0,
        [AUDIT_DIAGNOSTIC_KINDS.INFO]: 0,
        [AUDIT_DIAGNOSTIC_KINDS.NOT_EVALUABLE]: 0,
        [AUDIT_DIAGNOSTIC_KINDS.NOT_APPLICABLE]: 0
    };

    let verifiedCapabilitiesCount = 0;
    let provisionalFindingsCount = 0;
    let unknownCapabilitiesCount = 0;

    for (const f of sortedFindings) {
        byStatus[f.status] = (byStatus[f.status] || 0) + 1;
        byObservedState[f.observedState] = (byObservedState[f.observedState] || 0) + 1;
        bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
        byDiagnosticKind[f.diagnosticKind] = (byDiagnosticKind[f.diagnosticKind] || 0) + 1;

        if (f.capabilityVerified) {
            verifiedCapabilitiesCount += 1;
        } else if (f.capabilityStatus === CAPABILITY_VERIFICATION_STATES.PROVISIONAL) {
            provisionalFindingsCount += 1;
        } else if (f.capabilityStatus === CAPABILITY_VERIFICATION_STATES.UNKNOWN) {
            unknownCapabilitiesCount += 1;
        }
    }

    const integrityWarnings = [];
    const completeness = ir.sourceMetadata.completeness;
    if (completeness === COMPLETENESS_STATES.TRUNCATED || completeness === COMPLETENESS_STATES.PARTIAL) {
        integrityWarnings.push(
            `El IR tiene completitud "${completeness}"; los campos ausentes o inciertos se clasificaron como not-evaluable y nunca como cumplimiento.`
        );
    }

    if (provisionalFindingsCount > 0 || unknownCapabilitiesCount > 0) {
        integrityWarnings.push(
            `Capacidades sin verificación reproducible (${provisionalFindingsCount} provisional(es), ${unknownCapabilitiesCount} desconocida(s)); ninguna capacidad provisional se reporta como verificada ni habilita cumplimiento confirmado.`
        );
    }

    const redactedCount = Number.isInteger(ir.sourceMetadata.secretsRedactedCount)
        ? ir.sourceMetadata.secretsRedactedCount
        : 0;
    if (redactedCount > 0) {
        integrityWarnings.push(
            `Se detectaron ${redactedCount} elemento(s) redactado(s) en el IR; la auditoría evaluó únicamente metadatos no sensibles sin exponer secretos.`
        );
    }

    integrityWarnings.push(
        'Auditoría estática determinista: valide cualquier remediación o cambio en laboratorio antes de aplicarlo en producción.'
    );

    return ok(
        deepFreeze({
            auditSchemaVersion: '1.0.0',
            irId: ir.sourceMetadata.irId,
            irSchemaVersion: ir.irSchemaVersion,
            targetProfile: profile,
            completeness,
            strictCapabilityVerification: Boolean(strictCapabilityVerification),
            summary: {
                totalFindings: sortedFindings.length,
                byStatus,
                byObservedState,
                bySeverity,
                byDiagnosticKind,
                capabilityVerification: {
                    verifiedCapabilitiesCount,
                    provisionalFindingsCount,
                    unknownCapabilitiesCount
                }
            },
            findings: sortedFindings,
            integrityWarnings,
            deviceExecutionSupported: false,
            remoteExecutionAttempted: false,
            commandGenerationExecuted: false
        })
    );
}
