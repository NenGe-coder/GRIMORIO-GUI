import { COMPLETENESS_STATES } from '../ir/ir-schema.js';
import { deepFreeze } from '../ir/ir-value.js';
import { CHANGE_TYPES } from './difference-engine.js';
import { CHANGE_CERTAINTIES, SECURITY_DIRECTIONS, SECURITY_IMPACTS } from './change-classifier.js';

const IMPACT_RANK = Object.freeze({
    [SECURITY_IMPACTS.CRITICAL]: 1,
    [SECURITY_IMPACTS.HIGH]: 2,
    [SECURITY_IMPACTS.MEDIUM]: 3,
    [SECURITY_IMPACTS.LOW]: 4,
    [SECURITY_IMPACTS.INFORMATIONAL]: 5
});

const CHANGE_RANK = Object.freeze({
    [CHANGE_TYPES.MODIFIED]: 1,
    [CHANGE_TYPES.ADDED]: 2,
    [CHANGE_TYPES.REMOVED]: 3,
    [CHANGE_TYPES.NOT_COMPARABLE]: 4,
    [CHANGE_TYPES.UNCHANGED]: 5
});

/**
 * Construye el informe estructurado JSON determinista listo para visualización y exportación.
 * Nunca incluye secretos en claro ni marca ejecución remota/generación autorizada.
 * @param {object} params
 * @returns {Readonly<object>}
 */
export function buildComparisonReport({
    baselineIr,
    targetIr,
    classifiedDiffs,
    baselineAudit = null,
    targetAudit = null
}) {
    const sortedDiffs = [...classifiedDiffs].sort((a, b) => {
        const changeDiff = (CHANGE_RANK[a.changeType] ?? 99) - (CHANGE_RANK[b.changeType] ?? 99);
        if (changeDiff !== 0) return changeDiff;
        const impDiff = (IMPACT_RANK[a.securityImpact] ?? 99) - (IMPACT_RANK[b.securityImpact] ?? 99);
        if (impDiff !== 0) return impDiff;
        return a.canonicalPath.localeCompare(b.canonicalPath);
    });

    const byChangeType = {
        [CHANGE_TYPES.ADDED]: 0,
        [CHANGE_TYPES.REMOVED]: 0,
        [CHANGE_TYPES.MODIFIED]: 0,
        [CHANGE_TYPES.UNCHANGED]: 0,
        [CHANGE_TYPES.NOT_COMPARABLE]: 0
    };

    const byCertainty = {
        [CHANGE_CERTAINTIES.CONFIRMED]: 0,
        [CHANGE_CERTAINTIES.UNCERTAIN]: 0
    };

    const bySecurityImpact = {
        [SECURITY_IMPACTS.CRITICAL]: 0,
        [SECURITY_IMPACTS.HIGH]: 0,
        [SECURITY_IMPACTS.MEDIUM]: 0,
        [SECURITY_IMPACTS.LOW]: 0,
        [SECURITY_IMPACTS.INFORMATIONAL]: 0
    };

    const bySecurityDirection = {
        [SECURITY_DIRECTIONS.HARDENING]: 0,
        [SECURITY_DIRECTIONS.WEAKENING]: 0,
        [SECURITY_DIRECTIONS.NEUTRAL]: 0,
        [SECURITY_DIRECTIONS.INDETERMINATE]: 0
    };

    let securityRelevantChangesCount = 0;
    for (const item of sortedDiffs) {
        byChangeType[item.changeType] = (byChangeType[item.changeType] || 0) + 1;
        byCertainty[item.certainty] = (byCertainty[item.certainty] || 0) + 1;
        bySecurityImpact[item.securityImpact] = (bySecurityImpact[item.securityImpact] || 0) + 1;
        bySecurityDirection[item.securityDirection] = (bySecurityDirection[item.securityDirection] || 0) + 1;
        if (item.isSecurityRelevant) {
            securityRelevantChangesCount += 1;
        }
    }

    const baseProfile = baselineIr.sourceMetadata.targetProfile;
    const targetProfile = targetIr.sourceMetadata.targetProfile;
    const integrityWarnings = [];

    if (
        baselineIr.sourceMetadata.completeness !== COMPLETENESS_STATES.COMPLETE ||
        targetIr.sourceMetadata.completeness !== COMPLETENESS_STATES.COMPLETE
    ) {
        integrityWarnings.push(
            `Comparación con completitud desigual o incompleta (baseline="${baselineIr.sourceMetadata.completeness}", target="${targetIr.sourceMetadata.completeness}"); los campos ausentes no se asumen como valores predeterminados.`
        );
    }

    if (baseProfile.osVersion !== targetProfile.osVersion) {
        integrityWarnings.push(
            `Las versiones objetivo difieren entre origen ("${baseProfile.osVersion}") y destino ("${targetProfile.osVersion}"); validar restricciones por release antes de aplicar cambios.`
        );
    }

    const totalRedactedInputs =
        (baselineIr.sourceMetadata.secretsRedactedCount || 0) +
        (targetIr.sourceMetadata.secretsRedactedCount || 0);
    if (totalRedactedInputs > 0 || sortedDiffs.some((d) => d.secretEqualityVerified === false)) {
        integrityWarnings.push(
            'Existen credenciales redactadas: el comparador nunca compara ni expone secretos en texto claro.'
        );
    }

    const baseUnrecCount = Array.isArray(baselineIr.unrecognizedLines) ? baselineIr.unrecognizedLines.length : 0;
    const targetUnrecCount = Array.isArray(targetIr.unrecognizedLines) ? targetIr.unrecognizedLines.length : 0;
    if (baseUnrecCount > 0 || targetUnrecCount > 0) {
        integrityWarnings.push(
            `Existen líneas no reconocidas conservadas (baseline=${baseUnrecCount}, target=${targetUnrecCount}); la comparación puede no cubrir directivas fuera de los adaptadores.`
        );
    }

    integrityWarnings.push(
        'Comparación local estática: validar cualquier cambio en laboratorio antes de aplicarlo en producción.'
    );

    let auditComparison = null;
    if (baselineAudit && targetAudit) {
        auditComparison = {
            baselineIrId: baselineAudit.irId,
            targetIrId: targetAudit.irId,
            baselineFailCount: baselineAudit.summary.byStatus.fail,
            targetFailCount: targetAudit.summary.byStatus.fail,
            failDelta: targetAudit.summary.byStatus.fail - baselineAudit.summary.byStatus.fail,
            baselineNotEvaluableCount: baselineAudit.summary.byStatus['not-evaluable'],
            targetNotEvaluableCount: targetAudit.summary.byStatus['not-evaluable']
        };
    }

    return deepFreeze({
        comparisonSchemaVersion: '1.0.0',
        platform: {
            vendor: baseProfile.vendor,
            osFamily: baseProfile.osFamily
        },
        baselineMeta: {
            irId: baselineIr.sourceMetadata.irId,
            irSchemaVersion: baselineIr.irSchemaVersion,
            osVersion: baseProfile.osVersion,
            completeness: baselineIr.sourceMetadata.completeness,
            inputOrigin: baselineIr.sourceMetadata.inputOrigin,
            secretsRedactedCount: baselineIr.sourceMetadata.secretsRedactedCount,
            unrecognizedLinesCount: baseUnrecCount
        },
        targetMeta: {
            irId: targetIr.sourceMetadata.irId,
            irSchemaVersion: targetIr.irSchemaVersion,
            osVersion: targetProfile.osVersion,
            completeness: targetIr.sourceMetadata.completeness,
            inputOrigin: targetIr.sourceMetadata.inputOrigin,
            secretsRedactedCount: targetIr.sourceMetadata.secretsRedactedCount,
            unrecognizedLinesCount: targetUnrecCount
        },
        summary: {
            totalItems: sortedDiffs.length,
            securityRelevantChangesCount,
            byChangeType,
            byCertainty,
            bySecurityImpact,
            bySecurityDirection
        },
        differences: sortedDiffs,
        unrecognizedLinesComparison: {
            baselineLines: baselineIr.unrecognizedLines || [],
            targetLines: targetIr.unrecognizedLines || []
        },
        auditComparison,
        integrityWarnings,
        localOnly: true,
        generationAuthorized: false,
        commandGenerationExecuted: false,
        deviceExecutionSupported: false,
        remoteExecutionAttempted: false
    });
}
