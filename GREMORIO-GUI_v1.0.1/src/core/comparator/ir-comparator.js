import { ERROR_CATEGORIES, createDomainError } from '../common/errors.js';
import { ok, err, isErr } from '../common/result.js';
import { inspectAndRedactJson } from '../security/secret-redactor.js';
import { deepFreeze } from '../ir/ir-value.js';
import { validateIrDocument } from '../ir/ir-validator.js';
import { isTargetVersionInPlatformScope } from '../capabilities/capability-registry.js';
import { auditConfigurationIr } from '../audit/audit-engine.js';
import { computeIrDifferences } from './difference-engine.js';
import { classifyDifferences } from './change-classifier.js';
import { buildComparisonReport } from './comparison-report-builder.js';

export const COMPARATOR_ERROR_CODES = Object.freeze({
    INVALID_REQUEST: 'NCA_CMP_INVALID_REQUEST',
    PLATFORM_MISMATCH: 'NCA_CMP_PLATFORM_MISMATCH',
    UNSUPPORTED_VERSION: 'NCA_CMP_UNSUPPORTED_VERSION'
});

/**
 * Valida ambos documentos IR y verifica compatibilidad estricta de fabricante,
 * familia de SO y versión dentro del alcance soportado.
 * @param {unknown} baselineIr
 * @param {unknown} targetIr
 * @returns {{ ok: true, value: { baseline: object, target: object } } | { ok: false, errors: readonly object[] }}
 */
function validateCompatibleIrPair(baselineIr, targetIr) {
    const baseValid = validateIrDocument(baselineIr);
    if (isErr(baseValid)) {
        return baseValid;
    }

    const targetValid = validateIrDocument(targetIr);
    if (isErr(targetValid)) {
        return targetValid;
    }

    const bIr = baseValid.value;
    const tIr = targetValid.value;
    const bProfile = bIr.sourceMetadata.targetProfile;
    const tProfile = tIr.sourceMetadata.targetProfile;

    const bVendor = String(bProfile.vendor).trim().toLowerCase();
    const tVendor = String(tProfile.vendor).trim().toLowerCase();
    const bOs = String(bProfile.osFamily).trim().toLowerCase();
    const tOs = String(tProfile.osFamily).trim().toLowerCase();

    if (bVendor !== tVendor || bOs !== tOs) {
        return err(
            createDomainError({
                code: COMPARATOR_ERROR_CODES.PLATFORM_MISMATCH,
                category: ERROR_CATEGORIES.COMPARISON,
                message: `No se pueden comparar IR de plataformas distintas (${bVendor}/${bOs} vs ${tVendor}/${tOs}); no se inventan equivalencias entre fabricantes.`,
                path: 'targetProfile'
            })
        );
    }

    if (!isTargetVersionInPlatformScope(bVendor, bOs, bProfile.osVersion)) {
        return err(
            createDomainError({
                code: COMPARATOR_ERROR_CODES.UNSUPPORTED_VERSION,
                category: ERROR_CATEGORIES.COMPARISON,
                message: `La versión del IR base ("${bProfile.osVersion}") está fuera del alcance soportado para ${bVendor}/${bOs}.`,
                path: 'baseline.sourceMetadata.targetProfile.osVersion'
            })
        );
    }

    if (!isTargetVersionInPlatformScope(tVendor, tOs, tProfile.osVersion)) {
        return err(
            createDomainError({
                code: COMPARATOR_ERROR_CODES.UNSUPPORTED_VERSION,
                category: ERROR_CATEGORIES.COMPARISON,
                message: `La versión del IR destino ("${tProfile.osVersion}") está fuera del alcance soportado para ${tVendor}/${tOs}.`,
                path: 'target.sourceMetadata.targetProfile.osVersion'
            })
        );
    }

    return ok({ baseline: bIr, target: tIr });
}

/**
 * Compara deterministamente dos documentos IR del mismo fabricante y familia SO.
 * Valida ambos IR antes de comparar, protege contra prototype pollution y redacta cualquier secreto.
 * @param {unknown} baselineIr
 * @param {unknown} targetIr
 * @param {object} [options]
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function compareIrDocuments(
    baselineIr,
    targetIr,
    {
        baselineAudit = null,
        targetAudit = null
    } = {}
) {
    const pairRes = validateCompatibleIrPair(baselineIr, targetIr);
    if (isErr(pairRes)) {
        return pairRes;
    }

    const { baseline: bIr, target: tIr } = pairRes.value;
    const diffRes = computeIrDifferences(bIr, tIr);
    if (isErr(diffRes)) {
        return diffRes;
    }

    const classified = classifyDifferences(diffRes.value, {
        baselineAudit,
        targetAudit
    });

    const report = buildComparisonReport({
        baselineIr: bIr,
        targetIr: tIr,
        classifiedDiffs: classified,
        baselineAudit,
        targetAudit
    });

    // Barrera final de defensa en profundidad contra cualquier secreto filtrado en el informe
    const sanitizedReportRes = inspectAndRedactJson(report, {
        basePath: 'comparisonReport',
        collapseTrackedValues: false
    });
    if (isErr(sanitizedReportRes)) {
        return sanitizedReportRes;
    }

    return ok(deepFreeze(sanitizedReportRes.value.sanitizedValue));
}

/**
 * Ejecuta comparación determinista junto con AuditEngine en ambos IR sin modificar
 * el contrato de AuditEngine ni habilitar generación o ejecución remota.
 * @param {unknown} baselineIr
 * @param {unknown} targetIr
 * @param {object} options
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function compareIrDocumentsWithAudit(
    baselineIr,
    targetIr,
    {
        capabilityRegistry,
        ruleRegistry = null,
        strictCapabilityVerification = true
    } = {}
) {
    const pairRes = validateCompatibleIrPair(baselineIr, targetIr);
    if (isErr(pairRes)) {
        return pairRes;
    }

    const { baseline: bIr, target: tIr } = pairRes.value;

    const baseAuditRes = auditConfigurationIr(bIr, {
        capabilityRegistry,
        ruleRegistry,
        strictCapabilityVerification
    });
    if (isErr(baseAuditRes)) {
        return baseAuditRes;
    }

    const targetAuditRes = auditConfigurationIr(tIr, {
        capabilityRegistry,
        ruleRegistry,
        strictCapabilityVerification
    });
    if (isErr(targetAuditRes)) {
        return targetAuditRes;
    }

    const cmpRes = compareIrDocuments(bIr, tIr, {
        baselineAudit: baseAuditRes.value,
        targetAudit: targetAuditRes.value
    });
    if (isErr(cmpRes)) {
        return cmpRes;
    }

    return ok(
        deepFreeze({
            comparisonReport: cmpRes.value,
            baselineAuditReport: baseAuditRes.value,
            targetAuditReport: targetAuditRes.value,
            localOnly: true,
            generationAuthorized: false,
            commandGenerationExecuted: false,
            deviceExecutionSupported: false,
            remoteExecutionAttempted: false
        })
    );
}
