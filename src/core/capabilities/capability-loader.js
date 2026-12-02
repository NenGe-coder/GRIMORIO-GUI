import { OPERATIONAL_LIMITS } from '../../core/common/limits.js';
import { ERROR_CATEGORIES, ERROR_CODES, createDomainError } from '../../core/common/errors.js';
import { ok, err, isErr } from '../../core/common/result.js';
import { validateScalarString } from '../../core/validators/input-validators.js';
import { IR_DOMAINS, SUPPORTED_VENDORS } from '../../core/ir/ir-schema.js';
import { deepFreeze } from '../../core/ir/ir-value.js';
import { parseSafeJson, loadStaticJson } from '../../infrastructure/json/safe-json.js';

export const CAPABILITY_MATRIX_SUPPORTED_MAJOR = 1;

export const CAPABILITY_VERIFICATION_STATES = Object.freeze({
    VERIFIED: 'verified',
    PROVISIONAL: 'provisional',
    UNKNOWN: 'unknown'
});

export const CAPABILITY_LOADER_ERROR_CODES = Object.freeze({
    INVALID_MATRIX_SCHEMA: 'NCA_CAP_INVALID_MATRIX_SCHEMA',
    UNSUPPORTED_MATRIX_VERSION: 'NCA_CAP_UNSUPPORTED_MATRIX_VERSION',
    INVALID_VENDOR: 'NCA_CAP_INVALID_VENDOR',
    INVALID_STATUS: 'NCA_CAP_INVALID_STATUS',
    TAMPERED_OR_UNVERIFIED_EVIDENCE: 'NCA_CAP_TAMPERED_EVIDENCE',
    AMBIGUOUS_CAPABILITY: 'NCA_CAP_AMBIGUOUS'
});

const SEMVER_REGEX = /^(\d+)\.(\d+)\.(\d+)$/;
const HTTPS_URL_REGEX = /^https:\/\/[^\s]+$/i;
const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const ALLOWED_MATRIX_VENDORS = new Set([SUPPORTED_VENDORS.CISCO, SUPPORTED_VENDORS.MIKROTIK]);
const ALLOWED_IR_DOMAINS = new Set(IR_DOMAINS);

const RAW_STATUS_NORMALIZATION = Object.freeze({
    verified: CAPABILITY_VERIFICATION_STATES.VERIFIED,
    verificado: CAPABILITY_VERIFICATION_STATES.VERIFIED,
    provisional: CAPABILITY_VERIFICATION_STATES.PROVISIONAL,
    unknown: CAPABILITY_VERIFICATION_STATES.UNKNOWN,
    desconocido: CAPABILITY_VERIFICATION_STATES.UNKNOWN
});

/**
 * Comprueba si un valor es un objeto plano con prototipo seguro.
 * @param {unknown} val
 * @returns {boolean}
 */
function isSafePlainObject(val) {
    if (val === null || typeof val !== 'object' || Array.isArray(val)) {
        return false;
    }
    const proto = Object.getPrototypeOf(val);
    return proto === Object.prototype || proto === null;
}

/**
 * Inspecciona iterativamente un árbol para rechazar claves de prototype pollution,
 * propiedades de preautorización manipuladas (`generationAllowed`) y valores `undefined`.
 * @param {unknown} root
 * @param {string} basePath
 * @param {object[]} errors
 */
function inspectMatrixTreeSecurity(root, basePath, errors) {
    const stack = [{ node: root, path: basePath, depth: 1 }];

    while (stack.length > 0) {
        const { node, path, depth } = stack.pop();

        if (depth > OPERATIONAL_LIMITS.JSON_MAX_DEPTH) {
            errors.push(
                createDomainError({
                    code: ERROR_CODES.JSON_DEPTH_EXCEEDED,
                    category: ERROR_CATEGORIES.JSON_SECURITY,
                    message: `La matriz de capacidades excede la profundidad máxima de ${OPERATIONAL_LIMITS.JSON_MAX_DEPTH}.`,
                    path
                })
            );
            continue;
        }

        if (node === null || typeof node === 'boolean' || typeof node === 'number') {
            if (typeof node === 'number' && !Number.isFinite(node)) {
                errors.push(
                    createDomainError({
                        code: ERROR_CODES.INVALID_TYPE,
                        category: ERROR_CATEGORIES.CAPABILITY,
                        message: 'Los valores numéricos en matriz de capacidades deben ser finitos.',
                        path
                    })
                );
            }
            continue;
        }

        if (typeof node === 'string') {
            const strCheck = validateScalarString(node, { path, allowEmpty: true });
            if (isErr(strCheck)) {
                errors.push(...strCheck.errors);
            }
            continue;
        }

        if (node === undefined) {
            errors.push(
                createDomainError({
                    code: CAPABILITY_LOADER_ERROR_CODES.INVALID_MATRIX_SCHEMA,
                    category: ERROR_CATEGORIES.CAPABILITY,
                    message: 'No se permiten valores undefined en matrices de capacidades.',
                    path
                })
            );
            continue;
        }

        if (Array.isArray(node)) {
            for (let i = node.length - 1; i >= 0; i -= 1) {
                stack.push({ node: node[i], path: `${path}[${i}]`, depth: depth + 1 });
            }
            continue;
        }

        if (!isSafePlainObject(node)) {
            errors.push(
                createDomainError({
                    code: ERROR_CODES.JSON_PROTOTYPE_POLLUTION,
                    category: ERROR_CATEGORIES.JSON_SECURITY,
                    message: 'Objeto con prototipo alterado o no plano detectado en matriz de capacidades.',
                    path
                })
            );
            continue;
        }

        const keys = Object.getOwnPropertyNames(node);
        for (let i = keys.length - 1; i >= 0; i -= 1) {
            const key = keys[i];
            if (FORBIDDEN_JSON_KEYS.has(key)) {
                errors.push(
                    createDomainError({
                        code: ERROR_CODES.JSON_PROTOTYPE_POLLUTION,
                        category: ERROR_CATEGORIES.JSON_SECURITY,
                        message: `Clave JSON prohibida por seguridad en matriz: "${key}".`,
                        path: `${path}.${key}`,
                        details: { forbiddenKey: key }
                    })
                );
                continue;
            }
            if (key === 'generationAllowed') {
                errors.push(
                    createDomainError({
                        code: CAPABILITY_LOADER_ERROR_CODES.TAMPERED_OR_UNVERIFIED_EVIDENCE,
                        category: ERROR_CATEGORIES.CAPABILITY,
                        message: 'La matriz no puede declarar generationAllowed manualmente; la autorización la calcula GenerationGate.',
                        path: `${path}.${key}`
                    })
                );
                continue;
            }
            stack.push({ node: node[key], path: `${path}.${key}`, depth: depth + 1 });
        }
    }
}

/**
 * Normaliza el estado de verificación sin promover nunca provisional/unknown a verified.
 * @param {unknown} rawStatus
 * @returns {'verified' | 'provisional' | 'unknown' | null}
 */
export function normalizeVerificationStatus(rawStatus) {
    if (typeof rawStatus !== 'string') {
        return null;
    }
    const key = rawStatus.trim().toLowerCase();
    return Object.prototype.hasOwnProperty.call(RAW_STATUS_NORMALIZATION, key)
        ? RAW_STATUS_NORMALIZATION[key]
        : null;
}

/**
 * Valida un arreglo de cadenas escalares no vacías.
 * @param {unknown} arr
 * @param {string} path
 * @param {object[]} errors
 * @param {boolean} [allowEmptyArray]
 */
function validateStringArray(arr, path, errors, allowEmptyArray = false) {
    if (!Array.isArray(arr)) {
        errors.push(
            createDomainError({
                code: CAPABILITY_LOADER_ERROR_CODES.INVALID_MATRIX_SCHEMA,
                category: ERROR_CATEGORIES.CAPABILITY,
                message: `${path} debe ser un arreglo.`,
                path
            })
        );
        return;
    }
    if (!allowEmptyArray && arr.length === 0) {
        errors.push(
            createDomainError({
                code: CAPABILITY_LOADER_ERROR_CODES.INVALID_MATRIX_SCHEMA,
                category: ERROR_CATEGORIES.CAPABILITY,
                message: `${path} no puede estar vacío.`,
                path
            })
        );
        return;
    }
    for (let i = 0; i < arr.length; i += 1) {
        const itemCheck = validateScalarString(arr[i], { path: `${path}[${i}]`, allowEmpty: false });
        if (isErr(itemCheck)) {
            errors.push(...itemCheck.errors);
        }
    }
}

/**
 * Valida una referencia documental y determina si aporta enlace oficial verificado.
 * @param {unknown} ref
 * @param {string} path
 * @param {object[]} errors
 * @returns {boolean}
 */
function validateDocReference(ref, path, errors) {
    if (!isSafePlainObject(ref)) {
        errors.push(
            createDomainError({
                code: CAPABILITY_LOADER_ERROR_CODES.INVALID_MATRIX_SCHEMA,
                category: ERROR_CATEGORIES.CAPABILITY,
                message: 'Cada referencia documental debe ser un objeto válido.',
                path
            })
        );
        return false;
    }

    for (const reqKey of ['publisher', 'documentTitle', 'sectionOrCommand', 'applicableVersion', 'sourceVerification']) {
        const check = validateScalarString(ref[reqKey], { path: `${path}.${reqKey}`, allowEmpty: false });
        if (isErr(check)) {
            errors.push(...check.errors);
        }
    }

    let hasVerifiedUrl = false;
    if (ref.officialUrl !== null) {
        const urlCheck = validateScalarString(ref.officialUrl, { path: `${path}.officialUrl`, allowEmpty: false });
        if (isErr(urlCheck)) {
            errors.push(...urlCheck.errors);
        } else if (!HTTPS_URL_REGEX.test(ref.officialUrl.trim())) {
            errors.push(
                createDomainError({
                    code: CAPABILITY_LOADER_ERROR_CODES.INVALID_MATRIX_SCHEMA,
                    category: ERROR_CATEGORIES.CAPABILITY,
                    message: 'officialUrl debe ser null o una URL HTTPS oficial válida.',
                    path: `${path}.officialUrl`
                })
            );
        } else if (ref.sourceVerification === 'direct-url-observed-in-search') {
            hasVerifiedUrl = true;
        }
    }

    return hasVerifiedUrl;
}

/**
 * Valida estructuralmente y contra manipulación una matriz de capacidades completa.
 * Garantiza que ninguna capacidad declarada como verified carezca de evidencia verificable.
 * @param {unknown} rawMatrix
 * @param {object} [options]
 * @param {string} [options.sourceLabel]
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function validateCapabilityMatrix(rawMatrix, { sourceLabel = 'capabilityMatrix' } = {}) {
    if (!isSafePlainObject(rawMatrix)) {
        return err(
            createDomainError({
                code: rawMatrix !== null && typeof rawMatrix === 'object' && !Array.isArray(rawMatrix)
                    ? ERROR_CODES.JSON_PROTOTYPE_POLLUTION
                    : CAPABILITY_LOADER_ERROR_CODES.INVALID_MATRIX_SCHEMA,
                category: ERROR_CATEGORIES.CAPABILITY,
                message: 'La matriz de capacidades debe ser un objeto plano válido.',
                path: sourceLabel
            })
        );
    }

    const errors = [];
    inspectMatrixTreeSecurity(rawMatrix, sourceLabel, errors);
    if (errors.length > 0) {
        return err(errors);
    }

    const versionCheck = validateScalarString(rawMatrix.matrixSchemaVersion, {
        path: 'matrixSchemaVersion',
        allowEmpty: false
    });
    if (isErr(versionCheck)) {
        errors.push(...versionCheck.errors);
    } else {
        const semverMatch = SEMVER_REGEX.exec(rawMatrix.matrixSchemaVersion.trim());
        if (!semverMatch) {
            errors.push(
                createDomainError({
                    code: CAPABILITY_LOADER_ERROR_CODES.UNSUPPORTED_MATRIX_VERSION,
                    category: ERROR_CATEGORIES.CAPABILITY,
                    message: `Formato SemVer inválido en matrixSchemaVersion: "${rawMatrix.matrixSchemaVersion}".`,
                    path: 'matrixSchemaVersion'
                })
            );
        } else {
            const major = Number.parseInt(semverMatch[1], 10);
            if (major !== CAPABILITY_MATRIX_SUPPORTED_MAJOR) {
                errors.push(
                    createDomainError({
                        code: CAPABILITY_LOADER_ERROR_CODES.UNSUPPORTED_MATRIX_VERSION,
                        category: ERROR_CATEGORIES.CAPABILITY,
                        message: `Versión MAJOR de matriz no soportada: ${major}. Soportada: ${CAPABILITY_MATRIX_SUPPORTED_MAJOR}.x.x.`,
                        path: 'matrixSchemaVersion'
                    })
                );
            }
        }
    }

    const vendorRaw = typeof rawMatrix.vendor === 'string' ? rawMatrix.vendor.trim().toLowerCase() : '';
    if (!ALLOWED_MATRIX_VENDORS.has(vendorRaw)) {
        errors.push(
            createDomainError({
                code: CAPABILITY_LOADER_ERROR_CODES.INVALID_VENDOR,
                category: ERROR_CATEGORIES.CAPABILITY,
                message: `Fabricante no soportado en matriz de capacidades: "${String(rawMatrix.vendor)}".`,
                path: 'vendor'
            })
        );
    }

    for (const reqMeta of ['osFamily', 'targetVersionScope']) {
        const check = validateScalarString(rawMatrix[reqMeta], { path: reqMeta, allowEmpty: false });
        if (isErr(check)) {
            errors.push(...check.errors);
        }
    }

    const normalizedProfileStatus = normalizeVerificationStatus(rawMatrix.profileStatus);
    if (!normalizedProfileStatus) {
        errors.push(
            createDomainError({
                code: CAPABILITY_LOADER_ERROR_CODES.INVALID_STATUS,
                category: ERROR_CATEGORIES.CAPABILITY,
                message: `profileStatus inválido: "${String(rawMatrix.profileStatus)}".`,
                path: 'profileStatus'
            })
        );
    }

    if (!Array.isArray(rawMatrix.capabilities) || rawMatrix.capabilities.length === 0) {
        errors.push(
            createDomainError({
                code: CAPABILITY_LOADER_ERROR_CODES.INVALID_MATRIX_SCHEMA,
                category: ERROR_CATEGORIES.CAPABILITY,
                message: 'La matriz de capacidades debe incluir un arreglo no vacío en capabilities.',
                path: 'capabilities'
            })
        );
        return err(errors);
    }

    const seenCapabilityIds = new Set();
    const normalizedCapabilities = [];
    let verifiedCount = 0;
    let provisionalCount = 0;
    let unknownCount = 0;

    for (let i = 0; i < rawMatrix.capabilities.length; i += 1) {
        const cap = rawMatrix.capabilities[i];
        const capPath = `capabilities[${i}]`;

        if (!isSafePlainObject(cap)) {
            errors.push(
                createDomainError({
                    code: CAPABILITY_LOADER_ERROR_CODES.INVALID_MATRIX_SCHEMA,
                    category: ERROR_CATEGORIES.CAPABILITY,
                    message: 'Cada capacidad debe ser un objeto plano.',
                    path: capPath
                })
            );
            continue;
        }

        const errorsBeforeCap = errors.length;
        for (const reqField of [
            'capabilityId',
            'domain',
            'featureName',
            'introducedIn',
            'documentedVersionScope',
            'osVersionConstraint',
            'hardwareFamily',
            'compatibility'
        ]) {
            const check = validateScalarString(cap[reqField], { path: `${capPath}.${reqField}`, allowEmpty: false });
            if (isErr(check)) {
                errors.push(...check.errors);
            }
        }

        if (typeof cap.domain === 'string' && !ALLOWED_IR_DOMAINS.has(cap.domain.trim())) {
            errors.push(
                createDomainError({
                    code: CAPABILITY_LOADER_ERROR_CODES.INVALID_MATRIX_SCHEMA,
                    category: ERROR_CATEGORIES.CAPABILITY,
                    message: `Dominio no reconocido en capacidad: "${cap.domain}".`,
                    path: `${capPath}.domain`
                })
            );
        }

        if (typeof cap.capabilityId === 'string' && cap.capabilityId.trim().length > 0) {
            const idKey = cap.capabilityId.trim();
            if (seenCapabilityIds.has(idKey)) {
                errors.push(
                    createDomainError({
                        code: CAPABILITY_LOADER_ERROR_CODES.AMBIGUOUS_CAPABILITY,
                        category: ERROR_CATEGORIES.CAPABILITY,
                        message: `capabilityId duplicado en matriz: "${idKey}".`,
                        path: `${capPath}.capabilityId`
                    })
                );
            } else {
                seenCapabilityIds.add(idKey);
            }
        }

        if (cap.validatedVersion !== null) {
            const vvCheck = validateScalarString(cap.validatedVersion, {
                path: `${capPath}.validatedVersion`,
                allowEmpty: false
            });
            if (isErr(vvCheck)) {
                errors.push(...vvCheck.errors);
            }
        }

        validateStringArray(cap.releaseConstraints, `${capPath}.releaseConstraints`, errors, false);
        validateStringArray(cap.cryptoPackageRequirements, `${capPath}.cryptoPackageRequirements`, errors, false);
        validateStringArray(cap.documentedSyntax, `${capPath}.documentedSyntax`, errors, false);
        validateStringArray(cap.testFixtureIds, `${capPath}.testFixtureIds`, errors, true);

        const hasMode = typeof cap.commandMode === 'string' && cap.commandMode.trim().length > 0;
        const hasMenu = typeof cap.commandMenu === 'string' && cap.commandMenu.trim().length > 0;
        if (!hasMode && !hasMenu) {
            errors.push(
                createDomainError({
                    code: CAPABILITY_LOADER_ERROR_CODES.INVALID_MATRIX_SCHEMA,
                    category: ERROR_CATEGORIES.CAPABILITY,
                    message: 'Cada capacidad debe declarar commandMode o commandMenu.',
                    path: capPath
                })
            );
        }

        let hasVerifiedReference = false;
        if (!Array.isArray(cap.docReferences) || cap.docReferences.length === 0) {
            errors.push(
                createDomainError({
                    code: CAPABILITY_LOADER_ERROR_CODES.INVALID_MATRIX_SCHEMA,
                    category: ERROR_CATEGORIES.CAPABILITY,
                    message: 'Cada capacidad requiere al menos una referencia en docReferences.',
                    path: `${capPath}.docReferences`
                })
            );
        } else {
            for (let r = 0; r < cap.docReferences.length; r += 1) {
                if (validateDocReference(cap.docReferences[r], `${capPath}.docReferences[${r}]`, errors)) {
                    hasVerifiedReference = true;
                }
            }
        }

        const normStatus = normalizeVerificationStatus(cap.verificationStatus);
        if (!normStatus) {
            errors.push(
                createDomainError({
                    code: CAPABILITY_LOADER_ERROR_CODES.INVALID_STATUS,
                    category: ERROR_CATEGORIES.CAPABILITY,
                    message: `verificationStatus inválido en "${String(cap.capabilityId)}": "${String(cap.verificationStatus)}".`,
                    path: `${capPath}.verificationStatus`
                })
            );
            continue;
        }

        const hasValidEvidence =
            typeof cap.validatedVersion === 'string' &&
            cap.validatedVersion.trim().length > 0 &&
            Array.isArray(cap.testFixtureIds) &&
            cap.testFixtureIds.length > 0 &&
            hasVerifiedReference &&
            typeof cap.introducedIn === 'string' &&
            !/^(unknown|desconocido)\b/i.test(cap.introducedIn.trim());

        if (normStatus === CAPABILITY_VERIFICATION_STATES.VERIFIED && !hasValidEvidence) {
            errors.push(
                createDomainError({
                    code: CAPABILITY_LOADER_ERROR_CODES.TAMPERED_OR_UNVERIFIED_EVIDENCE,
                    category: ERROR_CATEGORIES.CAPABILITY,
                    message: `Capacidad "${String(cap.capabilityId)}" declarada como verificada sin evidencia oficial, validatedVersion ni testFixtureIds válidos.`,
                    path: `${capPath}.verificationStatus`
                })
            );
            continue;
        }

        if (normStatus === CAPABILITY_VERIFICATION_STATES.VERIFIED) {
            verifiedCount += 1;
        } else if (normStatus === CAPABILITY_VERIFICATION_STATES.PROVISIONAL) {
            provisionalCount += 1;
        } else {
            unknownCount += 1;
        }

        if (errors.length > errorsBeforeCap) {
            continue;
        }

        normalizedCapabilities.push({
            ...cap,
            capabilityId: cap.capabilityId.trim(),
            domain: cap.domain.trim(),
            rawVerificationStatus: cap.verificationStatus,
            normalizedStatus: normStatus,
            hasValidEvidence
        });
    }

    if (normalizedProfileStatus === CAPABILITY_VERIFICATION_STATES.VERIFIED && (verifiedCount === 0 || provisionalCount > 0 || unknownCount > 0)) {
        errors.push(
            createDomainError({
                code: CAPABILITY_LOADER_ERROR_CODES.TAMPERED_OR_UNVERIFIED_EVIDENCE,
                category: ERROR_CATEGORIES.CAPABILITY,
                message: 'El perfil global de la matriz no puede declararse verificado mientras existan capacidades no verificadas.',
                path: 'profileStatus'
            })
        );
    }

    if (errors.length > 0) {
        return err(errors);
    }

    return ok(
        deepFreeze({
            matrixSchemaVersion: rawMatrix.matrixSchemaVersion.trim(),
            vendor: vendorRaw,
            osFamily: rawMatrix.osFamily.trim().toLowerCase(),
            targetVersionScope: rawMatrix.targetVersionScope.trim(),
            rawProfileStatus: rawMatrix.profileStatus,
            profileStatus: normalizedProfileStatus,
            sourceLabel,
            capabilities: normalizedCapabilities,
            stats: {
                total: normalizedCapabilities.length,
                verifiedCount,
                provisionalCount,
                unknownCount
            }
        })
    );
}

/**
 * Parsea y valida de forma segura una matriz de capacidades desde texto JSON crudo.
 * @param {unknown} rawJsonText
 * @param {object} [options]
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function parseCapabilityMatrixJson(rawJsonText, options = {}) {
    const parsedRes = parseSafeJson(rawJsonText, {
        maxBytes: options.maxBytes ?? OPERATIONAL_LIMITS.JSON_IR_MAX_BYTES,
        maxDepth: options.maxDepth ?? OPERATIONAL_LIMITS.JSON_MAX_DEPTH,
        path: options.sourceLabel || 'capabilityMatrixJson'
    });
    if (isErr(parsedRes)) {
        return parsedRes;
    }
    return validateCapabilityMatrix(parsedRes.value, {
        sourceLabel: options.sourceLabel || 'capabilityMatrixJson'
    });
}

/**
 * Carga y valida una matriz de capacidades estática vía Fetch API mediante SafeJSON.
 * @param {string} url
 * @param {object} [options]
 * @returns {Promise<{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }>}
 */
export async function loadCapabilityMatrixFromUrl(url, options = {}) {
    const loadedRes = await loadStaticJson(url, options);
    if (isErr(loadedRes)) {
        return loadedRes;
    }
    return validateCapabilityMatrix(loadedRes.value, { sourceLabel: url });
}

/**
 * Carga de forma segura ambas matrices oficiales base (Cisco IOS 15.x y MikroTik RouterOS 7.x).
 * @param {object} [options]
 * @param {string[]} [options.urls]
 * @param {typeof fetch} [options.fetchFn]
 * @param {number} [options.timeoutMs]
 * @returns {Promise<{ ok: true, value: readonly object[] } | { ok: false, errors: readonly object[] }>}
 */
export async function loadCapabilityMatrices(
    {
        urls = [
            './data/capabilities/cisco-ios-15.json',
            './data/capabilities/mikrotik-ros-7.json'
        ],
        fetchFn = globalThis.fetch,
        timeoutMs = OPERATIONAL_LIMITS.JSON_FETCH_TIMEOUT_MS
    } = {}
) {
    if (!Array.isArray(urls) || urls.length === 0) {
        return err(
            createDomainError({
                code: CAPABILITY_LOADER_ERROR_CODES.INVALID_MATRIX_SCHEMA,
                category: ERROR_CATEGORIES.CAPABILITY,
                message: 'Se requiere al menos una URL de matriz de capacidades para cargar.',
                path: 'urls'
            })
        );
    }

    const matrices = [];
    const errors = [];

    for (const url of urls) {
        const res = await loadCapabilityMatrixFromUrl(url, { fetchFn, timeoutMs });
        if (isErr(res)) {
            errors.push(...res.errors);
        } else {
            matrices.push(res.value);
        }
    }

    if (errors.length > 0) {
        return err(errors);
    }

    return ok(deepFreeze(matrices));
}
