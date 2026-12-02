import { ERROR_CATEGORIES, createDomainError } from '../common/errors.js';
import { ok, err, isErr } from '../common/result.js';
import { validateCliTextInput, validateScalarString } from '../validators/input-validators.js';
import { inspectAndRedactText, inspectTextSecrets, inspectAndRedactJson, isSensitiveFieldName, SECRET_DETECTION_DISCLAIMER } from '../security/secret-redactor.js';
import { COMPLETENESS_STATES, INPUT_ORIGINS, PROVENANCE_SOURCE_TYPES, REDACTED_MARKER } from '../ir/ir-schema.js';
import { deepFreeze } from '../ir/ir-value.js';
import { normalizeToIr } from '../normalizer/ir-normalizer.js';

export const PARSER_ERROR_CODES = Object.freeze({
    INVALID_ADAPTER: 'NCA_PARSER_INVALID_ADAPTER',
    DUPLICATE_ADAPTER: 'NCA_PARSER_DUPLICATE_ADAPTER',
    UNSUPPORTED_VENDOR_PARSER: 'NCA_PARSER_UNSUPPORTED_VENDOR',
    DETECTION_REJECTED: 'NCA_PARSER_DETECTION_REJECTED',
    ANALYSIS_FAILED: 'NCA_PARSER_ANALYSIS_FAILED',
    INVALID_REQUEST: 'NCA_PARSER_INVALID_REQUEST'
});

/**
 * Valida que un adaptador de fabricante cumpla el contrato común de ParserEngine.
 * @param {unknown} adapter
 * @returns {{ ok: true, value: object } | { ok: false, errors: readonly object[] }}
 */
export function validateParserAdapter(adapter) {
    if (!adapter || typeof adapter !== 'object' || Array.isArray(adapter)) {
        return err(
            createDomainError({
                code: PARSER_ERROR_CODES.INVALID_ADAPTER,
                category: ERROR_CATEGORIES.INTERNAL,
                message: 'El adaptador de parser debe ser un objeto válido.',
                path: 'parserAdapter'
            })
        );
    }

    const errors = [];
    for (const key of ['adapterId', 'vendor', 'osFamily', 'osVersionScope']) {
        const check = validateScalarString(adapter[key], { path: `parserAdapter.${key}` });
        if (isErr(check)) {
            errors.push(
                createDomainError({
                    code: PARSER_ERROR_CODES.INVALID_ADAPTER,
                    category: ERROR_CATEGORIES.INTERNAL,
                    message: `Campo obligatorio inválido en adaptador ("${key}"): ${check.errors[0].message}`,
                    path: `parserAdapter.${key}`,
                    details: { causeCode: check.errors[0].code }
                })
            );
        }
    }

    if (typeof adapter.detect !== 'function') {
        errors.push(
            createDomainError({
                code: PARSER_ERROR_CODES.INVALID_ADAPTER,
                category: ERROR_CATEGORIES.INTERNAL,
                message: 'El adaptador de parser debe implementar la función detect(lines, context).',
                path: 'parserAdapter.detect'
            })
        );
    }

    if (typeof adapter.parse !== 'function') {
        errors.push(
            createDomainError({
                code: PARSER_ERROR_CODES.INVALID_ADAPTER,
                category: ERROR_CATEGORIES.INTERNAL,
                message: 'El adaptador de parser debe implementar la función parse(lines, context).',
                path: 'parserAdapter.parse'
            })
        );
    }

    if (errors.length > 0) {
        return err(errors);
    }

    return ok(adapter);
}

/**
 * Crea un registro de adaptadores de parser.
 * Por diseño inicia vacío: no inventa soporte para fabricantes no implementados.
 */
export function createParserRegistry() {
    const adapters = new Map();

    /**
     * Construye clave determinista por fabricante y familia de SO.
     * @param {string} vendor
     * @param {string} osFamily
     * @returns {string}
     */
    function makeKey(vendor, osFamily) {
        return `${String(vendor).trim().toLowerCase()}::${String(osFamily).trim().toLowerCase()}`;
    }

    return Object.freeze({
        /**
         * Registra un adaptador validado por contrato.
         * @param {object} adapter
         */
        register(adapter) {
            const validRes = validateParserAdapter(adapter);
            if (isErr(validRes)) {
                return validRes;
            }
            const key = makeKey(adapter.vendor, adapter.osFamily);
            if (adapters.has(key)) {
                return err(
                    createDomainError({
                        code: PARSER_ERROR_CODES.DUPLICATE_ADAPTER,
                        category: ERROR_CATEGORIES.INTERNAL,
                        message: `Ya existe un adaptador registrado para ${adapter.vendor}/${adapter.osFamily}.`,
                        path: key
                    })
                );
            }
            adapters.set(key, adapter);
            return ok(adapter.adapterId);
        },

        /**
         * Obtiene el adaptador registrado para (vendor, osFamily) o null si no existe.
         * @param {string} vendor
         * @param {string} osFamily
         * @returns {object | null}
         */
        resolve(vendor, osFamily) {
            if (typeof vendor !== 'string' || typeof osFamily !== 'string') {
                return null;
            }
            return adapters.get(makeKey(vendor, osFamily)) || null;
        },

        /**
         * Lista identificadores de adaptadores registrados sin asumir soporte implícito.
         * @returns {string[]}
         */
        listRegisteredAdapters() {
            return Array.from(adapters.values()).map((a) => a.adapterId);
        }
    });
}

/**
 * Sanitiza un texto proveniente de un adaptador aplicando redacción de secretos.
 * @param {unknown} rawMessage
 * @param {string} fallbackMessage
 * @returns {string}
 */
function sanitizeAdapterMessage(rawMessage, fallbackMessage) {
    if (typeof rawMessage !== 'string' || rawMessage.trim().length === 0) {
        return fallbackMessage;
    }
    const res = inspectAndRedactText(rawMessage, { path: 'adapterMessage' });
    if (isErr(res)) {
        return fallbackMessage;
    }
    return res.value.redactedText;
}

const SAFE_ERROR_CODE_REGEX = /^[A-Z0-9_.-]{1,64}$/i;

/**
 * Normaliza los errores devueltos por un adaptador para evitar filtración de secretos o detalles crudos.
 * @param {readonly unknown[]} rawErrors
 * @returns {object[]}
 */
function sanitizeAdapterErrors(rawErrors) {
    return rawErrors.map((item, idx) => {
        let safeCode = PARSER_ERROR_CODES.ANALYSIS_FAILED;
        if (item && typeof item.code === 'string' && SAFE_ERROR_CODE_REGEX.test(item.code.trim())) {
            const codeCheck = inspectTextSecrets(item.code, { path: `adapterError[${idx}].code` });
            if (codeCheck.ok && !codeCheck.value.hasSecrets) {
                safeCode = item.code.trim();
            }
        }
        const safeCategory =
            item && typeof item.category === 'string' && Object.values(ERROR_CATEGORIES).includes(item.category)
                ? item.category
                : ERROR_CATEGORIES.INPUT_FORMAT;
        const safePath = item && typeof item.path === 'string' && item.path.length > 0
            ? sanitizeAdapterMessage(item.path, `adapterError[${idx}]`)
            : `adapterError[${idx}]`;
        const safeMessage = sanitizeAdapterMessage(
            item && item.message,
            'Error reportado por el adaptador de parser.'
        );
        return createDomainError({
            code: safeCode,
            category: safeCategory,
            message: safeMessage,
            path: safePath
        });
    });
}

/**
 * Ejecuta la fase de detección y análisis controlado del ParserEngine.
 * Aplica validación de entrada y redacción previa de secretos antes de invocar al adaptador.
 * @param {ReturnType<typeof createParserRegistry>} registry
 * @param {object} request
 * @param {string} request.rawText
 * @param {object} request.targetProfile
 * @param {'full' | 'fragment'} [request.sourceMode]
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function parseWithEngine(registry, request) {
    if (!registry || typeof registry.resolve !== 'function') {
        return err(
            createDomainError({
                code: PARSER_ERROR_CODES.INVALID_REQUEST,
                category: ERROR_CATEGORIES.INTERNAL,
                message: 'Se requiere un ParserRegistry válido.',
                path: 'registry'
            })
        );
    }

    if (!request || typeof request !== 'object' || Array.isArray(request)) {
        return err(
            createDomainError({
                code: PARSER_ERROR_CODES.INVALID_REQUEST,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'La solicitud del ParserEngine debe ser un objeto.',
                path: 'parserRequest'
            })
        );
    }

    const profile = request.targetProfile;
    if (!profile || typeof profile !== 'object' || Array.isArray(profile)) {
        return err(
            createDomainError({
                code: PARSER_ERROR_CODES.INVALID_REQUEST,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: 'targetProfile es obligatorio para seleccionar el adaptador de parser.',
                path: 'parserRequest.targetProfile'
            })
        );
    }

    const inputCheck = validateCliTextInput(request.rawText, { path: 'parserRequest.rawText' });
    if (isErr(inputCheck)) {
        return inputCheck;
    }

    const adapter = registry.resolve(profile.vendor, profile.osFamily);
    if (!adapter) {
        return err(
            createDomainError({
                code: PARSER_ERROR_CODES.UNSUPPORTED_VENDOR_PARSER,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `No existe adaptador de parser implementado/registrado para ${String(profile.vendor)}/${String(profile.osFamily)}.`,
                path: 'parserRequest.targetProfile'
            })
        );
    }

    const redactionRes = inspectAndRedactText(inputCheck.value.normalizedText, {
        path: 'parserRequest.rawText'
    });
    if (isErr(redactionRes)) {
        return redactionRes;
    }

    const redactedLines = redactionRes.value.redactedText.split('\n');
    const sourceMode = request.sourceMode === 'full' ? 'full' : 'fragment';
    const context = Object.freeze({
        targetProfile: Object.freeze({ ...profile }),
        sourceMode,
        lineCount: redactedLines.length
    });

    let detectionResult;
    try {
        detectionResult = adapter.detect(redactedLines, context);
    } catch {
        return err(
            createDomainError({
                code: PARSER_ERROR_CODES.DETECTION_REJECTED,
                category: ERROR_CATEGORIES.INTERNAL,
                message: 'Fallo controlado durante la fase de detección del adaptador.',
                path: 'parserAdapter.detect'
            })
        );
    }

    if (!detectionResult || detectionResult.matched !== true) {
        return err(
            createDomainError({
                code: PARSER_ERROR_CODES.DETECTION_REJECTED,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: sanitizeAdapterMessage(
                    detectionResult && detectionResult.reason,
                    'La fase de detección rechazó la entrada por no coincidir con el formato esperado.'
                ),
                path: 'parserAdapter.detect'
            })
        );
    }

    let analysisResult;
    try {
        analysisResult = adapter.parse(redactedLines, context);
    } catch {
        return err(
            createDomainError({
                code: PARSER_ERROR_CODES.ANALYSIS_FAILED,
                category: ERROR_CATEGORIES.INTERNAL,
                message: 'Fallo controlado durante la fase de análisis del adaptador.',
                path: 'parserAdapter.parse'
            })
        );
    }

    if (!analysisResult || typeof analysisResult !== 'object') {
        return err(
            createDomainError({
                code: PARSER_ERROR_CODES.ANALYSIS_FAILED,
                category: ERROR_CATEGORIES.INTERNAL,
                message: 'El adaptador devolvió un resultado de análisis inválido.',
                path: 'parserAdapter.parse'
            })
        );
    }

    if (Array.isArray(analysisResult.errors) && analysisResult.errors.length > 0) {
        return err(sanitizeAdapterErrors(analysisResult.errors));
    }

    const rawStatements = Array.isArray(analysisResult.statements) ? analysisResult.statements : [];
    const normalizedEntries = [];
    const redactedLineSet = new Set(redactionRes.value.redactedLineNumbers);
    let extraRedactionsByEngine = 0;

    for (let i = 0; i < rawStatements.length; i += 1) {
        const stmt = rawStatements[i];
        if (!stmt || typeof stmt !== 'object') {
            return err(
                createDomainError({
                    code: PARSER_ERROR_CODES.ANALYSIS_FAILED,
                    category: ERROR_CATEGORIES.INTERNAL,
                    message: 'Declaración inválida emitida por el adaptador.',
                    path: `statements[${i}]`
                })
            );
        }

        if (typeof stmt.domain === 'string' && stmt.domain.trim().length > 0) {
            const domainSecretCheck = inspectTextSecrets(stmt.domain, { path: `statements[${i}].domain` });
            if (isErr(domainSecretCheck) || domainSecretCheck.value.hasSecrets) {
                return err(
                    createDomainError({
                        code: PARSER_ERROR_CODES.ANALYSIS_FAILED,
                        category: ERROR_CATEGORIES.SECURITY_SECRET,
                        message: 'El adaptador devolvió un nombre de dominio inválido o con posible secreto.',
                        path: `statements[${i}].domain`
                    })
                );
            }
        }
        if (typeof stmt.field === 'string' && stmt.field.trim().length > 0) {
            const fieldSecretCheck = inspectTextSecrets(stmt.field, { path: `statements[${i}].field` });
            if (isErr(fieldSecretCheck) || fieldSecretCheck.value.hasSecrets) {
                return err(
                    createDomainError({
                        code: PARSER_ERROR_CODES.ANALYSIS_FAILED,
                        category: ERROR_CATEGORIES.SECURITY_SECRET,
                        message: 'El adaptador devolvió un nombre de campo inválido o con posible secreto.',
                        path: `statements[${i}].field`
                    })
                );
            }
        }

        const lineNum =
            Number.isInteger(stmt.lineNumber) && stmt.lineNumber >= 1 && stmt.lineNumber <= redactedLines.length
                ? stmt.lineNumber
                : null;
        let provSecretCount = 0;
        let sourceRef;
        if (lineNum !== null) {
            sourceRef = `L${lineNum}`;
        } else if (stmt.provenance && typeof stmt.provenance.sourceRef === 'string' && stmt.provenance.sourceRef.trim().length > 0) {
            const refRes = inspectAndRedactText(stmt.provenance.sourceRef, { path: `statements[${i}].provenance.sourceRef` });
            if (isErr(refRes)) {
                sourceRef = `stmt-${i + 1}`;
            } else {
                sourceRef = refRes.value.redactedText;
                provSecretCount += refRes.value.secretsRedactedCount;
            }
        } else {
            sourceRef = `stmt-${i + 1}`;
        }

        let snippet = null;
        if (lineNum !== null) {
            snippet = redactedLines[lineNum - 1];
        } else if (stmt.provenance && typeof stmt.provenance.redactedSnippet === 'string' && stmt.provenance.redactedSnippet.trim().length > 0) {
            const snipRes = inspectAndRedactText(stmt.provenance.redactedSnippet, { path: `statements[${i}].provenance.redactedSnippet` });
            if (isErr(snipRes)) {
                snippet = REDACTED_MARKER;
            } else {
                snippet = snipRes.value.redactedText;
                provSecretCount += snipRes.value.secretsRedactedCount;
            }
        }

        const valueCheck = inspectAndRedactJson(
            {
                stmtValue: stmt.value === undefined ? null : stmt.value
            },
            { basePath: `statements[${i}].value`, collapseTrackedValues: false }
        );
        if (isErr(valueCheck)) {
            return valueCheck;
        }

        let sanitizedMeta = null;
        let metaSecretCount = 0;
        if (stmt.nonSensitiveMetadata !== undefined && stmt.nonSensitiveMetadata !== null) {
            const metaCheck = inspectAndRedactJson(stmt.nonSensitiveMetadata, {
                basePath: `statements[${i}].nonSensitiveMetadata`,
                collapseTrackedValues: false
            });
            if (isErr(metaCheck)) {
                return metaCheck;
            }
            sanitizedMeta = metaCheck.value.sanitizedValue;
            metaSecretCount = metaCheck.value.secretsRedactedCount;
        }

        const sanitizedStmtValue = stmt.value === undefined ? undefined : valueCheck.value.sanitizedValue.stmtValue;
        const valueContainedSecret = valueCheck.value.secretsRedactedCount > 0;
        const valueIsMarker = sanitizedStmtValue === REDACTED_MARKER;
        const isSensitiveStmtField =
            isSensitiveFieldName(stmt.field) && stmt.value !== undefined && stmt.value !== null;
        const lineWasRedacted = lineNum !== null && redactedLineSet.has(lineNum);
        const mustRedactStmt =
            !Boolean(stmt.negated) &&
            (Boolean(stmt.isRedacted) || valueContainedSecret || valueIsMarker || isSensitiveStmtField);

        const didIncrementExtra = mustRedactStmt && !lineWasRedacted;
        if (didIncrementExtra) {
            extraRedactionsByEngine += 1;
        } else if (Boolean(stmt.negated) && valueContainedSecret) {
            extraRedactionsByEngine += valueCheck.value.secretsRedactedCount;
        }
        if (provSecretCount > 0 && !didIncrementExtra) {
            extraRedactionsByEngine += provSecretCount;
        }
        extraRedactionsByEngine += metaSecretCount;

        const normalizedEntry = {
            domain: stmt.domain,
            field: stmt.field,
            valueType: stmt.valueType || 'raw',
            preserveOriginal: Boolean(stmt.preserveOriginal),
            negated: Boolean(stmt.negated),
            isRedacted: mustRedactStmt,
            alreadyCountedRedaction: mustRedactStmt,
            nonSensitiveMetadata: sanitizedMeta,
            provenance: {
                sourceType: PROVENANCE_SOURCE_TYPES.CLI_LINE,
                sourceRef,
                redactedSnippet: snippet,
                parserRuleId: sanitizeAdapterMessage(stmt.parserRuleId, adapter.adapterId),
                negationObserved: Boolean(stmt.negated)
            }
        };

        if (!mustRedactStmt && !Boolean(stmt.negated) && sanitizedStmtValue !== undefined) {
            normalizedEntry.value = sanitizedStmtValue;
        }
        if (stmt.knowledgeState !== undefined) {
            normalizedEntry.knowledgeState = stmt.knowledgeState;
        }

        normalizedEntries.push(normalizedEntry);
    }

    const rawUnrecognized = Array.isArray(analysisResult.unrecognizedLines)
        ? analysisResult.unrecognizedLines
        : [];
    const safeUnrecognized = [];

    for (let i = 0; i < rawUnrecognized.length; i += 1) {
        const entry = rawUnrecognized[i];
        if (!entry || !Number.isInteger(entry.lineNumber) || entry.lineNumber < 1) {
            return err(
                createDomainError({
                    code: PARSER_ERROR_CODES.ANALYSIS_FAILED,
                    category: ERROR_CATEGORIES.IR_STRUCTURE,
                    message: 'Toda línea no reconocida debe incluir lineNumber entero positivo.',
                    path: `unrecognizedLines[${i}]`
                })
            );
        }

        let finalRedactedLine = '';
        if (entry.lineNumber <= redactedLines.length) {
            finalRedactedLine = redactedLines[entry.lineNumber - 1];
        } else if (typeof entry.redactedText === 'string' && entry.redactedText.length > 0) {
            const lineRedactCheck = inspectAndRedactText(entry.redactedText, {
                path: `unrecognizedLines[${i}]`
            });
            if (isErr(lineRedactCheck)) {
                return lineRedactCheck;
            }
            finalRedactedLine = lineRedactCheck.value.redactedText;
            extraRedactionsByEngine += lineRedactCheck.value.secretsRedactedCount;
        }

        safeUnrecognized.push({
            lineNumber: entry.lineNumber,
            redactedText: finalRedactedLine
        });
    }

    const truncationDetected = Boolean(analysisResult.truncationDetected);
    let completeness;
    if (truncationDetected) {
        completeness = COMPLETENESS_STATES.TRUNCATED;
    } else if (sourceMode === 'fragment' || safeUnrecognized.length > 0) {
        completeness = COMPLETENESS_STATES.PARTIAL;
    } else {
        completeness = COMPLETENESS_STATES.COMPLETE;
    }

    const safeSignals = Array.isArray(detectionResult.signals)
        ? detectionResult.signals.map((s) => sanitizeAdapterMessage(s, 'signal'))
        : [];
    const safeTruncationIndicators = Array.isArray(detectionResult.truncationIndicators)
        ? detectionResult.truncationIndicators.map((s) => sanitizeAdapterMessage(s, 'truncation'))
        : [];

    return ok(
        deepFreeze({
            adapterId: adapter.adapterId,
            detection: {
                matched: true,
                signals: safeSignals,
                truncationIndicators: safeTruncationIndicators
            },
            analysis: {
                statementsCount: normalizedEntries.length,
                unrecognizedLinesCount: safeUnrecognized.length,
                truncationDetected
            },
            completeness,
            secretsRedactedCount: redactionRes.value.secretsRedactedCount + extraRedactionsByEngine,
            secretFindingsSummary: redactionRes.value.findingsSummary,
            bestEffortSecretDisclaimer: SECRET_DETECTION_DISCLAIMER,
            irEntries: normalizedEntries,
            unrecognizedLines: safeUnrecognized
        })
    );
}

/**
 * Ejecuta parseWithEngine y normaliza directamente a un documento IR v1.0.0 validado.
 * @param {ReturnType<typeof createParserRegistry>} registry
 * @param {object} request
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function parseAndNormalizeToIr(registry, request) {
    const parseRes = parseWithEngine(registry, request);
    if (isErr(parseRes)) {
        return parseRes;
    }

    const parsed = parseRes.value;
    return normalizeToIr({
        irId: request.irId,
        createdAt: request.createdAt,
        inputOrigin: INPUT_ORIGINS.PARSER,
        completeness: parsed.completeness,
        targetProfile: request.targetProfile,
        applicabilityByDomain: request.applicabilityByDomain || {},
        domainCompleteness: request.domainCompleteness || {},
        entries: parsed.irEntries,
        unrecognizedLines: parsed.unrecognizedLines,
        secretsRedactedCount: parsed.secretsRedactedCount
    });
}
