import { OPERATIONAL_LIMITS } from '../../core/common/limits.js';
import { ERROR_CATEGORIES, ERROR_CODES, createDomainError } from '../../core/common/errors.js';
import { ok, err, isErr } from '../../core/common/result.js';
import { validateScalarString } from '../../core/validators/input-validators.js';
import { inspectAndRedactJson, inspectAndRedactText } from '../../core/security/secret-redactor.js';
import { parseSafeJson } from '../json/safe-json.js';
import { validateIrDocument } from '../../core/ir/ir-validator.js';

const SAFE_FILENAME_REGEX = /^[a-zA-Z0-9._-]{1,120}$/;
const pendingObjectUrls = new Map();

function sanitizeExportFilename(rawName, fallback) {
    const check = validateScalarString(rawName, { path: 'exportFilename', allowEmpty: false });
    if (isErr(check)) {
        return fallback;
    }
    const clean = check.value.trim().replace(/[^a-zA-Z0-9._-]/g, '-');
    return SAFE_FILENAME_REGEX.test(clean) ? clean : fallback;
}

/**
 * Construye nombres de archivo deterministas y seguros para exportaciones IR, Auditoría y Comparación.
 */
export function buildExportFilename(kind, { vendor = 'generic', irId = 'config', targetId = '', ext = 'json' } = {}) {
    const cleanVendor = String(vendor || 'generic').trim().toLowerCase().replace(/[^a-z0-9-]/g, '-');
    const cleanId = String(irId || 'config').trim().replace(/[^a-zA-Z0-9._-]/g, '-').slice(0, 48);
    const cleanTarget = String(targetId || '').trim().replace(/[^a-zA-Z0-9._-]/g, '-').slice(0, 40);
    const cleanExt = ext === 'txt' ? 'txt' : 'json';

    if (kind === 'audit') {
        return sanitizeExportFilename(`netconfig-audit-${cleanVendor}-${cleanId}.${cleanExt}`, `netconfig-audit.${cleanExt}`);
    }
    if (kind === 'compare') {
        return sanitizeExportFilename(`netconfig-compare-${cleanVendor}-${cleanId}-vs-${cleanTarget || 'target'}.${cleanExt}`, `netconfig-compare.${cleanExt}`);
    }
    return sanitizeExportFilename(`netconfig-ir-${cleanVendor}-${cleanId}.${cleanExt}`, `netconfig-ir.${cleanExt}`);
}

/**
 * Libera inmediatamente todas las ObjectURLs pendientes y cancela sus temporizadores.
 */
export function revokeAllPendingExportUrls() {
    let revokedCount = 0;
    for (const [objectUrl, timerId] of pendingObjectUrls.entries()) {
        if (timerId !== null && typeof clearTimeout === 'function') {
            clearTimeout(timerId);
        }
        if (typeof URL !== 'undefined' && typeof URL.revokeObjectURL === 'function') {
            try {
                URL.revokeObjectURL(objectUrl);
            } catch {
                // Ignorar URL ya liberada por el navegador
            }
        }
        revokedCount += 1;
    }
    pendingObjectUrls.clear();
    return revokedCount;
}

/**
 * Devuelve la cantidad de ObjectURLs activas aún pendientes de liberación.
 */
export function getPendingExportUrlCount() {
    return pendingObjectUrls.size;
}

/**
 * Prepara metadatos explícitos de exportación para un informe de auditoría en JSON.
 */
export function prepareAuditJsonExport(auditReport, exportedAt = new Date().toISOString()) {
    return {
        exportSchemaVersion: '1.0.0',
        exportKind: 'audit-report',
        exportedAt,
        redactionPolicy: 'SecretRedactor aplicado; credenciales excluidas de evidencia, procedencia y reportes.',
        capabilityVerificationNotice: 'Estados provisional/unknown no equivalen a pass ni habilitan generación.',
        ...auditReport
    };
}

/**
 * Prepara metadatos explícitos de exportación para un informe de comparación en JSON.
 */
export function prepareComparisonJsonExport(comparisonReport, exportedAt = new Date().toISOString()) {
    const core = comparisonReport && comparisonReport.comparisonReport
        ? comparisonReport.comparisonReport
        : comparisonReport;
    return {
        exportSchemaVersion: '1.0.0',
        exportKind: 'comparison-report',
        exportedAt,
        redactionPolicy: 'SecretRedactor aplicado; secretos redactados nunca se comparan en claro (secretEqualityVerified: false).',
        ...core
    };
}

/**
 * Formatea deterministamente un reporte de auditoría en texto plano legible,
 * preservando metadatos, evidencia, procedencia, estados inciertos y referencias.
 * @param {object} auditReport
 * @param {string} [exportedAt]
 * @returns {string}
 */
export function formatAuditReportAsText(auditReport, exportedAt = new Date().toISOString()) {
    const capVer = auditReport.summary.capabilityVerification || { verifiedCapabilitiesCount: 0, provisionalFindingsCount: 0, unknownCapabilitiesCount: 0 };
    const lines = [
        '=== GRIMORIO GUI (NENGEBIT:TELECOM) — REPORTE DE AUDITORIA ESTATICA ===',
        `Exportado: ${exportedAt}`,
        `IR ID: ${auditReport.irId} (IR Schema ${auditReport.irSchemaVersion || '1.0.0'})`,
        `Plataforma: ${auditReport.targetProfile.vendor}/${auditReport.targetProfile.osFamily} ${auditReport.targetProfile.osVersion}`,
        `Completitud: ${auditReport.completeness}`,
        `Capacidades verificadas: ${capVer.verifiedCapabilitiesCount} | Provisionales: ${capVer.provisionalFindingsCount} | Desconocidas: ${capVer.unknownCapabilitiesCount || 0}`,
        `Resumen -> Fail: ${auditReport.summary.byStatus.fail}, No evaluable (unknown/not-verifiable): ${auditReport.summary.byStatus['not-evaluable']}, No aplicable: ${auditReport.summary.byStatus['not-applicable']}, Pass: ${auditReport.summary.byStatus.pass}`,
        '',
        '--- ADVERTENCIAS DE INTEGRIDAD ---',
        ...(auditReport.integrityWarnings || []).map((w) => `* ${w}`),
        '',
        '--- HALLAZGOS ---'
    ];

    for (const f of auditReport.findings || []) {
        const provRef = f.provenance && f.provenance.sourceRef ? `${f.provenance.sourceType}:${f.provenance.sourceRef}` : 'sin-procedencia';
        const evState = f.evidence ? `knowledge=${f.evidence.knowledgeState}, redacted=${Boolean(f.evidence.isRedacted)}` : 'sin-evidencia';
        lines.push(
            `[${f.ruleId}] (${String(f.severity).toUpperCase()} | status=${f.status} | observado=${f.observedState} | cap=${f.capabilityStatus}:${f.capabilityVerified ? 'verified' : 'not-verified'}) ${f.title}`,
            `  Campo IR: ${f.affectedField}`,
            `  Evidencia: ${evState} | Procedencia: ${provRef}`,
            `  Justificacion: ${f.justification}`,
            `  Recomendacion: ${f.recommendation}`,
            ''
        );
    }

    return lines.join('\n');
}

/**
 * Formatea deterministamente un reporte de comparación en texto plano legible,
 * diferenciando cambios confirmados de unknown, null, redactados y not-comparable.
 * @param {object} report
 * @param {string} [exportedAt]
 * @returns {string}
 */
export function formatComparisonReportAsText(report, exportedAt = new Date().toISOString()) {
    const core = report && report.comparisonReport ? report.comparisonReport : report;
    const unrec = core.unrecognizedLinesComparison || { baselineLines: [], targetLines: [] };
    const lines = [
        '=== GRIMORIO GUI (NENGEBIT:TELECOM) — REPORTE DE COMPARACION IR ===',
        `Exportado: ${exportedAt}`,
        `Plataforma: ${core.platform.vendor}/${core.platform.osFamily}`,
        `Base (A): ${core.baselineMeta.irId} (ver=${core.baselineMeta.osVersion}, completitud=${core.baselineMeta.completeness}, origen=${core.baselineMeta.inputOrigin || 'n/a'})`,
        `Destino (B): ${core.targetMeta.irId} (ver=${core.targetMeta.osVersion}, completitud=${core.targetMeta.completeness}, origen=${core.targetMeta.inputOrigin || 'n/a'})`,
        `Resumen -> Total: ${core.summary.totalItems} | Modificados: ${core.summary.byChangeType.modified} | Añadidos: ${core.summary.byChangeType.added} | Eliminados: ${core.summary.byChangeType.removed} | No comparables: ${core.summary.byChangeType['not-comparable']} | Sin cambios: ${core.summary.byChangeType.unchanged}`,
        `Lineas no reconocidas conservadas -> Base: ${(unrec.baselineLines || []).length} | Destino: ${(unrec.targetLines || []).length}`,
        ...(core.auditComparison ? [`Correlacion Auditoria -> Fail Base: ${core.auditComparison.baselineFailCount}, Fail Destino: ${core.auditComparison.targetFailCount}, Delta: ${core.auditComparison.failDelta}`] : []),
        '',
        '--- ADVERTENCIAS DE INTEGRIDAD ---',
        ...(core.integrityWarnings || []).map((w) => `* ${w}`),
        '',
        '--- DIFERENCIAS ---'
    ];

    for (const d of core.differences || []) {
        const baseProv = d.baseline && d.baseline.provenance ? d.baseline.provenance.sourceRef : 'ausente';
        const targetProv = d.target && d.target.provenance ? d.target.provenance.sourceRef : 'ausente';
        const baseVal = d.baseline ? JSON.stringify(d.baseline.valueSummary) : 'null';
        const targetVal = d.target ? JSON.stringify(d.target.valueSummary) : 'null';
        lines.push(
            `[${d.canonicalPath}] tipo=${d.changeType} | certeza=${d.certainty} | igualdadConfirmada=${Boolean(d.equalityConfirmed)} | impacto=${d.securityImpact} | direccion=${d.securityDirection}`,
            `  Base (${baseProv}): ${baseVal}  -->  Destino (${targetProv}): ${targetVal}`,
            `  Explicacion: ${d.explanation}`,
            ''
        );
    }

    return lines.join('\n');
}

/**
 * Exporta y valida específicamente un documento IR en JSON manteniendo compatibilidad de reimportación.
 */
export function exportIrDocumentControlled(irDocument, options = {}) {
    const validRes = validateIrDocument(irDocument);
    if (isErr(validRes)) {
        return validRes;
    }
    const doc = validRes.value;
    const filename = options.filename || buildExportFilename('ir', {
        vendor: doc.sourceMetadata.targetProfile.vendor,
        irId: doc.sourceMetadata.irId,
        ext: 'json'
    });
    return exportContentControlled({
        ...options,
        content: doc,
        mimeType: 'application/json;charset=utf-8',
        filename
    });
}

/**
 * Prepara de forma segura una exportación Blob validando JSON con parseSafeJson,
 * redactando secretos residuales y liberando el ObjectURL tras su descarga controlada.
 */
export function exportContentControlled({
    content,
    mimeType = 'text/plain;charset=utf-8',
    filename = 'netconfig-export.txt',
    triggerDownload = true,
    revokeDelayMs = OPERATIONAL_LIMITS.OBJECT_URL_REVOKE_DELAY_MS
} = {}) {
    if (content === undefined || content === null) {
        return err(
            createDomainError({
                code: ERROR_CODES.EMPTY_REQUIRED_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'No hay contenido disponible para exportar.',
                path: 'exportContent'
            })
        );
    }

    const isJson = typeof mimeType === 'string' && mimeType.includes('json');
    let safeText;

    if (isJson) {
        let obj = content;
        if (typeof content === 'string') {
            const parsedRes = parseSafeJson(content, {
                maxBytes: OPERATIONAL_LIMITS.JSON_IR_MAX_BYTES,
                maxDepth: OPERATIONAL_LIMITS.JSON_MAX_DEPTH,
                path: 'exportJson'
            });
            if (isErr(parsedRes)) {
                return parsedRes;
            }
            obj = parsedRes.value;
        }
        const redactedJson = inspectAndRedactJson(obj, {
            basePath: 'exportJson',
            collapseTrackedValues: false
        });
        if (isErr(redactedJson)) {
            return redactedJson;
        }
        safeText = JSON.stringify(redactedJson.value.sanitizedValue, null, 2);
        if (new TextEncoder().encode(safeText).length > OPERATIONAL_LIMITS.JSON_IR_MAX_BYTES) {
            return err(
                createDomainError({
                    code: ERROR_CODES.SIZE_LIMIT_EXCEEDED,
                    category: ERROR_CATEGORIES.INPUT_LIMIT,
                    message: `La exportación JSON supera el límite operativo de ${OPERATIONAL_LIMITS.JSON_IR_MAX_BYTES} bytes.`,
                    path: 'exportJson'
                })
            );
        }
    } else {
        const rawText = typeof content === 'string' ? content : JSON.stringify(content, null, 2);
        if (new TextEncoder().encode(rawText).length > OPERATIONAL_LIMITS.JSON_IR_MAX_BYTES) {
            return err(
                createDomainError({
                    code: ERROR_CODES.SIZE_LIMIT_EXCEEDED,
                    category: ERROR_CATEGORIES.INPUT_LIMIT,
                    message: `La exportación de texto supera el límite operativo de ${OPERATIONAL_LIMITS.JSON_IR_MAX_BYTES} bytes.`,
                    path: 'exportText'
                })
            );
        }
        const redactedText = inspectAndRedactText(rawText, { path: 'exportText' });
        if (isErr(redactedText)) {
            return redactedText;
        }
        safeText = redactedText.value.redactedText;
    }

    const safeName = sanitizeExportFilename(filename, isJson ? 'netconfig-export.json' : 'netconfig-export.txt');
    const blob = new Blob([safeText], { type: mimeType });

    if (typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function') {
        return ok({
            filename: safeName,
            byteSize: blob.size,
            previewText: safeText,
            downloaded: false
        });
    }

    const objectUrl = URL.createObjectURL(blob);
    let downloaded = false;

    try {
        if (triggerDownload && typeof document !== 'undefined') {
            const anchor = document.createElement('a');
            anchor.href = objectUrl;
            anchor.download = safeName;
            anchor.rel = 'noopener';
            anchor.style.display = 'none';
            document.body.appendChild(anchor);
            anchor.click();
            anchor.remove();
            downloaded = true;
        }

        if (typeof setTimeout === 'function' && revokeDelayMs > 0) {
            const timerId = setTimeout(() => {
                pendingObjectUrls.delete(objectUrl);
                try {
                    URL.revokeObjectURL(objectUrl);
                } catch {
                    // Ignorar revocación redundante
                }
            }, revokeDelayMs);
            pendingObjectUrls.set(objectUrl, timerId);
        } else {
            URL.revokeObjectURL(objectUrl);
        }
    } catch {
        try {
            URL.revokeObjectURL(objectUrl);
        } catch {
            // Ignorar error secundario
        }
        return err(
            createDomainError({
                code: ERROR_CODES.INTERNAL,
                category: ERROR_CATEGORIES.INTERNAL,
                message: 'Error controlado al preparar la descarga local del archivo exportado.',
                path: 'exportDownload'
            })
        );
    }

    return ok({
        filename: safeName,
        byteSize: blob.size,
        previewText: safeText,
        downloaded
    });
}
