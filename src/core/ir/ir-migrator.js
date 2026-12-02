import { ERROR_CATEGORIES, ERROR_CODES, createDomainError } from '../common/errors.js';
import { ok, err, isErr } from '../common/result.js';
import { inspectAndRedactJson } from '../security/secret-redactor.js';
import {
    IR_SCHEMA_VERSION,
    IR_SUPPORTED_MAJOR,
    TRACKED_VALUE_KIND,
    APPLICABILITY_STATES,
    COMPLETENESS_STATES,
    KNOWLEDGE_STATES
} from './ir-schema.js';
import { deepFreeze } from './ir-value.js';
import { validateIrDocument } from './ir-validator.js';

export const MIGRATOR_ERROR_CODES = Object.freeze({
    NO_MIGRATION_PATH: 'NCA_IR_MIGRATION_NO_PATH',
    STEP_FAILED: 'NCA_IR_MIGRATION_STEP_FAILED',
    INVALID_MIGRATION_REGISTRY: 'NCA_IR_INVALID_MIGRATION_REGISTRY'
});

const SEMVER_REGEX = /^(\d+)\.(\d+)\.(\d+)$/;

const CANONICAL_TRACKED_KEYS = new Set([
    'kind',
    'knowledgeState',
    'value',
    'redaction',
    'nonSensitiveMetadata',
    'provenance'
]);

const KNOWN_IR_V1_ROOT_KEYS = new Set([
    'irSchemaVersion',
    'sourceMetadata',
    'applicabilityByDomain',
    'domainCompleteness',
    'sections',
    'unrecognizedLines'
]);

/**
 * Parsea una versión SemVer X.Y.Z.
 * @param {unknown} version
 * @returns {{ major: number, minor: number, patch: number, raw: string } | null}
 */
export function parseSemVer(version) {
    if (typeof version !== 'string') {
        return null;
    }
    const match = SEMVER_REGEX.exec(version.trim());
    if (!match) {
        return null;
    }
    return {
        major: Number.parseInt(match[1], 10),
        minor: Number.parseInt(match[2], 10),
        patch: Number.parseInt(match[3], 10),
        raw: version.trim()
    };
}

/**
 * Compara dos versiones SemVer (-1, 0, 1).
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
export function compareSemVer(a, b) {
    const pa = parseSemVer(a);
    const pb = parseSemVer(b);
    if (!pa || !pb) {
        throw new TypeError('compareSemVer requiere versiones SemVer válidas.');
    }
    if (pa.major !== pb.major) {
        return pa.major < pb.major ? -1 : 1;
    }
    if (pa.minor !== pb.minor) {
        return pa.minor < pb.minor ? -1 : 1;
    }
    if (pa.patch !== pb.patch) {
        return pa.patch < pb.patch ? -1 : 1;
    }
    return 0;
}

/**
 * Pasos deterministas integrados hacia IR 1.0.0.
 * Conserva procedencia, evita convertir desconocidos en false y registra campos extra.
 */
export const DEFAULT_MIGRATION_STEPS = Object.freeze([
    Object.freeze({
        from: '0.1.0',
        to: '0.2.0',
        description: 'Normaliza metadata heredada a sourceMetadata y agrega domainCompleteness sin inventar valores.',
        migrate(doc, context) {
            const next = { ...doc };
            if (!next.sourceMetadata && next.metadata && typeof next.metadata === 'object') {
                next.sourceMetadata = { ...next.metadata };
                delete next.metadata;
            }
            if (!next.domainCompleteness || typeof next.domainCompleteness !== 'object') {
                const domainCompleteness = {};
                if (next.sections && typeof next.sections === 'object') {
                    for (const domainKey of Object.keys(next.sections)) {
                        domainCompleteness[domainKey] = COMPLETENESS_STATES.PARTIAL;
                    }
                }
                next.domainCompleteness = domainCompleteness;
            }
            if (!next.applicabilityByDomain || typeof next.applicabilityByDomain !== 'object') {
                const applicabilityByDomain = {};
                if (next.sections && typeof next.sections === 'object') {
                    for (const domainKey of Object.keys(next.sections)) {
                        applicabilityByDomain[domainKey] = APPLICABILITY_STATES.UNDETERMINED;
                    }
                }
                next.applicabilityByDomain = applicabilityByDomain;
            }
            if (!Array.isArray(next.unrecognizedLines)) {
                next.unrecognizedLines = [];
            }
            next.irSchemaVersion = '0.2.0';
            context.notes.push('0.1.0 -> 0.2.0: domainCompleteness inicializado en partial y applicability en undetermined.');
            return next;
        }
    }),
    Object.freeze({
        from: '0.2.0',
        to: '1.0.0',
        description: 'Agrega kind tracked-value, estructura redaction sin alterar unknown y preserva campos heredados.',
        migrate(doc, context) {
            function upgradeSectionNode(node, nodePath) {
                if (node === null || typeof node !== 'object') {
                    return node;
                }
                if (Array.isArray(node)) {
                    return node.map((item, idx) => upgradeSectionNode(item, `${nodePath}[${idx}]`));
                }
                if (Object.prototype.hasOwnProperty.call(node, 'knowledgeState')) {
                    const extraNodeFields = {};
                    for (const key of Object.keys(node)) {
                        if (!CANONICAL_TRACKED_KEYS.has(key)) {
                            extraNodeFields[key] = node[key];
                        }
                    }
                    if (Object.keys(extraNodeFields).length > 0) {
                        context.preservedNodeFields[nodePath] = extraNodeFields;
                    }
                    const updated = {
                        kind: TRACKED_VALUE_KIND,
                        knowledgeState: node.knowledgeState,
                        value: node.knowledgeState === KNOWLEDGE_STATES.UNKNOWN ? null : (node.value ?? null),
                        redaction: node.redaction && typeof node.redaction === 'object'
                            ? { ...node.redaction }
                            : { isRedacted: false, reason: null },
                        nonSensitiveMetadata: node.nonSensitiveMetadata ?? null,
                        provenance: node.provenance ?? null
                    };
                    return updated;
                }
                const out = {};
                for (const key of Object.keys(node)) {
                    out[key] = upgradeSectionNode(node[key], `${nodePath}.${key}`);
                }
                return out;
            }

            const next = {
                ...doc,
                irSchemaVersion: '1.0.0',
                sections: doc.sections && typeof doc.sections === 'object'
                    ? upgradeSectionNode(doc.sections, 'sections')
                    : {}
            };

            if (next.sourceMetadata && typeof next.sourceMetadata === 'object') {
                next.sourceMetadata = {
                    ...next.sourceMetadata,
                    secretsRedactedCount:
                        typeof next.sourceMetadata.secretsRedactedCount === 'number'
                            ? next.sourceMetadata.secretsRedactedCount
                            : 0
                };
            }

            context.notes.push('0.2.0 -> 1.0.0: nodos actualizados a TrackedValue v1.0.0 preservando procedencia y unknown.');
            return next;
        }
    })
]);

/**
 * Busca la secuencia determinista de pasos entre sourceVersion y targetVersion.
 * @param {string} sourceVersion
 * @param {string} targetVersion
 * @param {readonly object[]} steps
 * @returns {object[] | null}
 */
function findMigrationChain(sourceVersion, targetVersion, steps) {
    if (sourceVersion === targetVersion) {
        return [];
    }

    const bySource = new Map();
    for (const step of steps) {
        if (!step || typeof step.from !== 'string' || typeof step.to !== 'string' || typeof step.migrate !== 'function') {
            return null;
        }
        if (!bySource.has(step.from)) {
            bySource.set(step.from, []);
        }
        bySource.get(step.from).push(step);
    }

    const chain = [];
    const visited = new Set([sourceVersion]);
    let current = sourceVersion;

    while (current !== targetVersion) {
        const candidates = bySource.get(current) || [];
        const nextStep = candidates.find((c) => !visited.has(c.to));
        if (!nextStep) {
            return null;
        }
        chain.push(nextStep);
        visited.add(nextStep.to);
        current = nextStep.to;
    }

    return chain;
}

/**
 * Detecta claves desconocidas de nivel raíz para no descartarlas silenciosamente.
 * @param {Record<string, unknown>} doc
 * @returns {Record<string, unknown>}
 */
function extractUnknownRootFields(doc) {
    const preserved = {};
    for (const key of Object.keys(doc)) {
        if (!KNOWN_IR_V1_ROOT_KEYS.has(key)) {
            preserved[key] = doc[key];
        }
    }
    return preserved;
}

/**
 * Migra un documento IR desde su versión de origen hacia la versión objetivo (por defecto 1.0.0),
 * aplicando inspección/redacción de secretos previa y validación estructural final con ir-validator.js.
 * @param {unknown} rawIrDocument
 * @param {object} [options]
 * @param {string} [options.targetVersion]
 * @param {readonly object[]} [options.steps]
 * @param {boolean} [options.rejectUnknownRootFields]
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function migrateIrDocument(
    rawIrDocument,
    {
        targetVersion = IR_SCHEMA_VERSION,
        steps = DEFAULT_MIGRATION_STEPS,
        rejectUnknownRootFields = false
    } = {}
) {
    if (!rawIrDocument || typeof rawIrDocument !== 'object' || Array.isArray(rawIrDocument)) {
        return err(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_SCHEMA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: 'El documento IR para migrar debe ser un objeto plano.',
                path: 'ir'
            })
        );
    }

    const parsedTarget = parseSemVer(targetVersion);
    if (!parsedTarget || parsedTarget.major !== IR_SUPPORTED_MAJOR) {
        return err(
            createDomainError({
                code: ERROR_CODES.IR_UNSUPPORTED_VERSION,
                category: ERROR_CATEGORIES.IR_VERSION,
                message: `Versión destino de migración no soportada: ${String(targetVersion)}.`,
                path: 'targetVersion'
            })
        );
    }

    const sourceVersion = rawIrDocument.irSchemaVersion;
    if (typeof sourceVersion !== 'string' || sourceVersion.trim().length === 0) {
        return err(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_SCHEMA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: 'irSchemaVersion es obligatorio y debe ser una cadena SemVer.',
                path: 'irSchemaVersion'
            })
        );
    }

    const parsedSource = parseSemVer(sourceVersion);
    if (!parsedSource) {
        return err(
            createDomainError({
                code: ERROR_CODES.IR_UNSUPPORTED_VERSION,
                category: ERROR_CATEGORIES.IR_VERSION,
                message: `Formato de versión IR inválido: "${sourceVersion}". Se esperaba SemVer (X.Y.Z).`,
                path: 'irSchemaVersion'
            })
        );
    }

    if (parsedSource.major > IR_SUPPORTED_MAJOR) {
        return err(
            createDomainError({
                code: ERROR_CODES.IR_UNSUPPORTED_VERSION,
                category: ERROR_CATEGORIES.IR_VERSION,
                message: `Versión MAJOR de origen (${parsedSource.major}) incompatible con el núcleo v${IR_SUPPORTED_MAJOR}.`,
                path: 'irSchemaVersion',
                details: { sourceVersion, targetVersion }
            })
        );
    }

    const redactedInputRes = inspectAndRedactJson(rawIrDocument, { basePath: 'irMigrationInput' });
    if (isErr(redactedInputRes)) {
        return redactedInputRes;
    }

    let workingDoc = redactedInputRes.value.sanitizedValue;
    const chain = findMigrationChain(sourceVersion, targetVersion, steps);

    if (chain === null) {
        return err(
            createDomainError({
                code: MIGRATOR_ERROR_CODES.NO_MIGRATION_PATH,
                category: ERROR_CATEGORIES.IR_VERSION,
                message: `No existe ruta de migración verificada desde ${sourceVersion} hacia ${targetVersion}.`,
                path: 'irSchemaVersion',
                details: { sourceVersion, targetVersion }
            })
        );
    }

    const context = { notes: [], preservedNodeFields: {} };
    const appliedSteps = [];

    for (const step of chain) {
        try {
            const migrated = step.migrate(workingDoc, context);
            if (!migrated || typeof migrated !== 'object' || Array.isArray(migrated)) {
                return err(
                    createDomainError({
                        code: MIGRATOR_ERROR_CODES.STEP_FAILED,
                        category: ERROR_CATEGORIES.IR_VERSION,
                        message: `El paso de migración ${step.from} -> ${step.to} devolvió un resultado inválido.`,
                        path: 'irSchemaVersion'
                    })
                );
            }
            workingDoc = migrated;
            appliedSteps.push(`${step.from}->${step.to}`);
        } catch {
            return err(
                createDomainError({
                    code: MIGRATOR_ERROR_CODES.STEP_FAILED,
                    category: ERROR_CATEGORIES.IR_VERSION,
                    message: `Fallo controlado durante la migración ${step.from} -> ${step.to}.`,
                    path: 'irSchemaVersion'
                })
            );
        }
    }

    const preservedUnknownFields = extractUnknownRootFields(workingDoc);
    const preservedKeys = Object.keys(preservedUnknownFields);
    const preservedNodeKeys = Object.keys(context.preservedNodeFields);

    if (rejectUnknownRootFields && preservedKeys.length > 0) {
        return err(
            createDomainError({
                code: ERROR_CODES.IR_INVALID_SCHEMA,
                category: ERROR_CATEGORIES.IR_STRUCTURE,
                message: `Campos desconocidos detectados sin descartar: ${preservedKeys.join(', ')}.`,
                path: 'ir'
            })
        );
    }

    let finalSourceMetadata = workingDoc.sourceMetadata;
    if (
        finalSourceMetadata &&
        typeof finalSourceMetadata === 'object' &&
        !Array.isArray(finalSourceMetadata) &&
        redactedInputRes.value.secretsRedactedCount > 0 &&
        Number.isInteger(finalSourceMetadata.secretsRedactedCount) &&
        finalSourceMetadata.secretsRedactedCount >= 0
    ) {
        finalSourceMetadata = {
            ...finalSourceMetadata,
            secretsRedactedCount:
                finalSourceMetadata.secretsRedactedCount + redactedInputRes.value.secretsRedactedCount
        };
    }

    const cleanDocForValidation = {
        irSchemaVersion: workingDoc.irSchemaVersion,
        sourceMetadata: finalSourceMetadata,
        applicabilityByDomain: workingDoc.applicabilityByDomain,
        domainCompleteness: workingDoc.domainCompleteness,
        sections: workingDoc.sections,
        unrecognizedLines: workingDoc.unrecognizedLines
    };

    const validationRes = validateIrDocument(cleanDocForValidation);
    if (isErr(validationRes)) {
        return validationRes;
    }

    return ok(
        deepFreeze({
            sourceVersion,
            targetVersion,
            appliedSteps,
            notes: context.notes,
            secretsRedactedDuringMigration: redactedInputRes.value.secretsRedactedCount,
            preservedUnknownFields,
            preservedUnknownNodeFields: context.preservedNodeFields,
            hasPreservedUnknownFields: preservedKeys.length > 0 || preservedNodeKeys.length > 0,
            document: validationRes.value
        })
    );
}
