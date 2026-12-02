import { OPERATIONAL_LIMITS } from '../common/limits.js';
import { ERROR_CATEGORIES, ERROR_CODES, createDomainError } from '../common/errors.js';
import { ok, err, isErr } from '../common/result.js';
import { validateScalarString } from '../validators/input-validators.js';
import { parseSafeJson } from '../../infrastructure/json/safe-json.js';
import { COMPLETENESS_STATES, IR_SCHEMA_VERSION } from '../ir/ir-schema.js';
import { deepFreeze } from '../ir/ir-value.js';
import { validateIrDocument } from '../ir/ir-validator.js';
import { migrateIrDocument } from '../ir/ir-migrator.js';
import { isTargetVersionInPlatformScope } from '../capabilities/capability-registry.js';
import {
    createParserRegistry,
    parseWithEngine,
    parseAndNormalizeToIr,
    PARSER_ERROR_CODES
} from '../parser/parser-engine.js';
import { ciscoIosParserAdapter } from '../parser/adapters/cisco-ios-adapter.js';
import { mikroTikRosParserAdapter } from '../parser/adapters/mikrotik-ros-adapter.js';
import { normalizeToIr } from '../normalizer/ir-normalizer.js';
import { auditConfigurationIr } from '../audit/audit-engine.js';

export const IMPORTER_ERROR_CODES = Object.freeze({
    INVALID_IMPORT_REQUEST: 'NCA_IMPORT_INVALID_REQUEST',
    INVALID_LOCAL_FILE: 'NCA_IMPORT_INVALID_LOCAL_FILE',
    UNSUPPORTED_TARGET_VERSION: 'NCA_IMPORT_UNSUPPORTED_VERSION',
    FILE_READ_FAILED: 'NCA_IMPORT_FILE_READ_FAILED'
});

let importSequence = 0;

function nextDeterministicImportId(prefix = 'imported-ir') {
    importSequence += 1;
    return `${prefix}-${importSequence}`;
}

/**
 * Crea un ParserRegistry inicializado con los adaptadores oficiales implementados
 * (Cisco IOS 15.x y MikroTik RouterOS 7.x), manteniendo createParserRegistry() vacío por contrato.
 * @returns {{ ok: true, value: ReturnType<typeof createParserRegistry> } | { ok: false, errors: readonly object[] }}
 */
export function createDefaultParserRegistry() {
    const registry = createParserRegistry();
    for (const adapter of [ciscoIosParserAdapter, mikroTikRosParserAdapter]) {
        const res = registry.register(adapter);
        if (isErr(res)) {
            return res;
        }
    }
    return ok(registry);
}

/**
 * Lee un archivo local seleccionado por el usuario en el navegador (File / Blob)
 * verificando tamaño antes de materializar texto en memoria, sin red ni backend.
 * @param {Blob} file
 * @param {object} [options]
 * @param {number} [options.maxBytes]
 * @param {string} [options.path]
 * @returns {Promise<{ ok: true, value: { text: string, fileName: string | null, byteSize: number } } | { ok: false, errors: readonly object[] }>}
 */
export async function readLocalBrowserFileControlled(
    file,
    {
        maxBytes = OPERATIONAL_LIMITS.CLI_MAX_BYTES,
        path = 'localFile'
    } = {}
) {
    if (!file || typeof file !== 'object' || typeof file.text !== 'function' || typeof file.size !== 'number') {
        return err(
            createDomainError({
                code: IMPORTER_ERROR_CODES.INVALID_LOCAL_FILE,
                category: ERROR_CATEGORIES.IMPORT,
                message: 'El objeto proporcionado no es un archivo o Blob local legible del navegador.',
                path
            })
        );
    }

    if (file.size === 0) {
        return err(
            createDomainError({
                code: ERROR_CODES.EMPTY_REQUIRED_VALUE,
                category: ERROR_CATEGORIES.IMPORT,
                message: 'El archivo local seleccionado está vacío.',
                path
            })
        );
    }

    if (file.size > maxBytes) {
        return err(
            createDomainError({
                code: ERROR_CODES.SIZE_LIMIT_EXCEEDED,
                category: ERROR_CATEGORIES.INPUT_LIMIT,
                message: `El archivo local (${file.size} bytes) supera el límite provisional de ${maxBytes} bytes.`,
                path,
                details: { byteSize: file.size, maxBytes }
            })
        );
    }

    let safeName = null;
    if (typeof file.name === 'string' && file.name.trim().length > 0) {
        const nameCheck = validateScalarString(file.name, { path: `${path}.name`, allowEmpty: false });
        if (isErr(nameCheck)) {
            return nameCheck;
        }
        safeName = nameCheck.value.trim();
    }

    try {
        const text = await file.text();
        return ok(
            deepFreeze({
                text,
                fileName: safeName,
                byteSize: file.size
            })
        );
    } catch {
        return err(
            createDomainError({
                code: IMPORTER_ERROR_CODES.FILE_READ_FAILED,
                category: ERROR_CATEGORIES.IMPORT,
                message: 'No se pudo leer el contenido del archivo local en el navegador.',
                path
            })
        );
    }
}

/**
 * Importa localmente texto de configuración CLI, redacta secretos antes de analizar,
 * valida límites y convierte a IR v1.0.0 preservando procedencia y líneas no reconocidas.
 * Nunca transmite datos por red ni marca capacidades como verified.
 * @param {object} request
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function importCliConfigText(request) {
    if (!request || typeof request !== 'object' || Array.isArray(request)) {
        return err(
            createDomainError({
                code: IMPORTER_ERROR_CODES.INVALID_IMPORT_REQUEST,
                category: ERROR_CATEGORIES.IMPORT,
                message: 'La solicitud de importación CLI debe ser un objeto válido.',
                path: 'importRequest'
            })
        );
    }

    const profile = request.targetProfile;
    if (!profile || typeof profile !== 'object' || Array.isArray(profile)) {
        return err(
            createDomainError({
                code: IMPORTER_ERROR_CODES.INVALID_IMPORT_REQUEST,
                category: ERROR_CATEGORIES.IMPORT,
                message: 'targetProfile es obligatorio para importar una configuración.',
                path: 'importRequest.targetProfile'
            })
        );
    }

    const vCheck = validateScalarString(profile.vendor, { path: 'targetProfile.vendor', allowEmpty: false });
    const osCheck = validateScalarString(profile.osFamily, { path: 'targetProfile.osFamily', allowEmpty: false });
    const verCheck = validateScalarString(profile.osVersion, { path: 'targetProfile.osVersion', allowEmpty: false });
    if (isErr(vCheck) || isErr(osCheck) || isErr(verCheck)) {
        const errs = [];
        if (isErr(vCheck)) errs.push(...vCheck.errors);
        if (isErr(osCheck)) errs.push(...osCheck.errors);
        if (isErr(verCheck)) errs.push(...verCheck.errors);
        return err(errs);
    }

    let registry = request.parserRegistry || null;
    if (!registry) {
        const defRes = createDefaultParserRegistry();
        if (isErr(defRes)) {
            return defRes;
        }
        registry = defRes.value;
    }

    if (!registry.resolve(profile.vendor, profile.osFamily)) {
        return err(
            createDomainError({
                code: PARSER_ERROR_CODES.UNSUPPORTED_VENDOR_PARSER,
                category: ERROR_CATEGORIES.IMPORT,
                message: `Fabricante o familia no soportada para importación: ${profile.vendor}/${profile.osFamily}.`,
                path: 'importRequest.targetProfile'
            })
        );
    }

    if (!isTargetVersionInPlatformScope(profile.vendor, profile.osFamily, profile.osVersion)) {
        return err(
            createDomainError({
                code: IMPORTER_ERROR_CODES.UNSUPPORTED_TARGET_VERSION,
                category: ERROR_CATEGORIES.IMPORT,
                message: `Versión objetivo "${profile.osVersion}" fuera del alcance permitido para ${profile.vendor}/${profile.osFamily}.`,
                path: 'importRequest.targetProfile.osVersion'
            })
        );
    }

    const sourceMode = request.sourceMode === 'full' ? 'full' : 'fragment';
    const irId = typeof request.irId === 'string' && request.irId.trim().length > 0
        ? request.irId.trim()
        : nextDeterministicImportId('cli-import');
    const createdAt = typeof request.createdAt === 'string' && request.createdAt.trim().length > 0
        ? request.createdAt.trim()
        : new Date().toISOString();

    const parsedRes = parseWithEngine(registry, {
        rawText: request.rawText,
        targetProfile: profile,
        sourceMode
    });
    if (isErr(parsedRes)) {
        return parsedRes;
    }

    const parsed = parsedRes.value;
    const normRes = normalizeToIr({
        irId,
        createdAt,
        inputOrigin: 'parser',
        completeness: parsed.completeness,
        targetProfile: profile,
        applicabilityByDomain: request.applicabilityByDomain || {},
        domainCompleteness: request.domainCompleteness || {},
        entries: parsed.irEntries,
        unrecognizedLines: parsed.unrecognizedLines,
        secretsRedactedCount: parsed.secretsRedactedCount
    });
    if (isErr(normRes)) {
        return normRes;
    }

    const irDoc = normRes.value.document;
    const warnings = [];
    if (parsed.completeness === COMPLETENESS_STATES.TRUNCATED) {
        warnings.push(
            'Se detectaron indicadores de truncamiento en la configuración importada; el resultado queda marcado como "truncated" y ningún campo ausente se interpreta como cumplimiento.'
        );
    } else if (parsed.completeness === COMPLETENESS_STATES.PARTIAL) {
        warnings.push(
            'La importación representa un análisis parcial (fragmento o líneas no reconocidas conservadas); requiere revisión antes de auditar o comparar.'
        );
    }
    if (parsed.unrecognizedLines.length > 0) {
        warnings.push(
            `Se conservaron ${parsed.unrecognizedLines.length} línea(s) no reconocida(s) en ir.unrecognizedLines sin descartarlas silenciosamente.`
        );
    }
    if (parsed.secretsRedactedCount > 0) {
        warnings.push(
            `Se redactaron ${parsed.secretsRedactedCount} secreto(s) antes de construir el IR; verifique que no existan credenciales atípicas adicionales.`
        );
    }

    return ok(
        deepFreeze({
            importKind: 'cli-text',
            localOnly: true,
            remoteTransmissionAttempted: false,
            document: irDoc,
            trace: normRes.value.trace,
            parserSummary: {
                adapterId: parsed.adapterId,
                detectionSignals: parsed.detection.signals,
                truncationIndicators: parsed.detection.truncationIndicators,
                statementsCount: parsed.analysis.statementsCount,
                unrecognizedLinesCount: parsed.analysis.unrecognizedLinesCount,
                completeness: parsed.completeness,
                secretsRedactedCount: parsed.secretsRedactedCount,
                secretFindingsSummary: parsed.secretFindingsSummary
            },
            bestEffortSecretDisclaimer: parsed.bestEffortSecretDisclaimer,
            warnings
        })
    );
}

/**
 * Importa localmente un documento JSON IR existente mediante SafeJSON,
 * redacción de secretos, migración controlada y validación estructural.
 * @param {object} request
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function importJsonIrText(request) {
    if (!request || typeof request !== 'object' || Array.isArray(request)) {
        return err(
            createDomainError({
                code: IMPORTER_ERROR_CODES.INVALID_IMPORT_REQUEST,
                category: ERROR_CATEGORIES.IMPORT,
                message: 'La solicitud de importación JSON debe ser un objeto válido.',
                path: 'importJsonRequest'
            })
        );
    }

    const parsedJson = parseSafeJson(request.rawJsonText, {
        maxBytes: request.maxBytes ?? OPERATIONAL_LIMITS.JSON_IR_MAX_BYTES,
        maxDepth: request.maxDepth ?? OPERATIONAL_LIMITS.JSON_MAX_DEPTH,
        path: 'importJsonText'
    });
    if (isErr(parsedJson)) {
        return parsedJson;
    }

    const migratedRes = migrateIrDocument(parsedJson.value, {
        targetVersion: IR_SCHEMA_VERSION,
        rejectUnknownRootFields: request.rejectUnknownRootFields === true
    });
    if (isErr(migratedRes)) {
        return migratedRes;
    }

    const docRes = validateIrDocument(migratedRes.value.document);
    if (isErr(docRes)) {
        return docRes;
    }

    const doc = docRes.value;
    const warnings = Array.isArray(migratedRes.value.notes) ? [...migratedRes.value.notes] : [];
    if (migratedRes.value.hasPreservedUnknownFields) {
        warnings.push(
            'El JSON IR importado contiene campos desconocidos preservados sin descartarse silenciosamente.'
        );
    }
    if (doc.sourceMetadata.completeness !== COMPLETENESS_STATES.COMPLETE) {
        warnings.push(
            `El IR JSON importado tiene completitud "${doc.sourceMetadata.completeness}".`
        );
    }
    const redactedCount = Number.isInteger(doc.sourceMetadata.secretsRedactedCount)
        ? doc.sourceMetadata.secretsRedactedCount
        : 0;
    if (redactedCount > 0) {
        warnings.push(
            `Se conservaron o aplicaron ${redactedCount} redacción(es) de secretos en el IR importado.`
        );
    }

    return ok(
        deepFreeze({
            importKind: 'json-ir',
            localOnly: true,
            remoteTransmissionAttempted: false,
            document: doc,
            migrationReport: {
                sourceVersion: migratedRes.value.sourceVersion,
                targetVersion: migratedRes.value.targetVersion,
                appliedSteps: migratedRes.value.appliedSteps,
                hasPreservedUnknownFields: migratedRes.value.hasPreservedUnknownFields
            },
            warnings
        })
    );
}

/**
 * Flujo integrado local de importación (CLI o JSON IR) + auditoría estática determinista,
 * sin habilitar generación no autorizada ni conexión a equipos de red.
 * @param {object} request
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function importAndAuditConfig(request) {
    if (!request || typeof request !== 'object' || Array.isArray(request)) {
        return err(
            createDomainError({
                code: IMPORTER_ERROR_CODES.INVALID_IMPORT_REQUEST,
                category: ERROR_CATEGORIES.IMPORT,
                message: 'La solicitud de importación y auditoría debe ser un objeto válido.',
                path: 'importAuditRequest'
            })
        );
    }

    const kind = request.inputKind || (request.rawJsonText !== undefined ? 'json' : 'cli');
    const importRes = kind === 'json'
        ? importJsonIrText(request)
        : importCliConfigText(request);

    if (isErr(importRes)) {
        return importRes;
    }

    const auditRes = auditConfigurationIr(importRes.value.document, {
        capabilityRegistry: request.capabilityRegistry,
        ruleRegistry: request.ruleRegistry || null,
        strictCapabilityVerification: request.strictCapabilityVerification !== false
    });
    if (isErr(auditRes)) {
        return auditRes;
    }

    return ok(
        deepFreeze({
            importResult: importRes.value,
            auditReport: auditRes.value,
            localOnly: true,
            generationAuthorized: false,
            commandGenerationExecuted: false,
            deviceExecutionSupported: false,
            remoteExecutionAttempted: false
        })
    );
}
