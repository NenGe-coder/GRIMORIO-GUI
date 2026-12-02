import { ERROR_CATEGORIES, createDomainError } from '../../core/common/errors.js';
import { ok, err, isErr } from '../../core/common/result.js';
import { validateScalarString } from '../../core/validators/input-validators.js';
import { IR_DOMAINS, SUPPORTED_VENDORS } from '../../core/ir/ir-schema.js';
import { deepFreeze } from '../../core/ir/ir-value.js';

export const AUDIT_SEVERITIES = Object.freeze({
    CRITICAL: 'critical',
    HIGH: 'high',
    MEDIUM: 'medium',
    LOW: 'low',
    INFORMATIONAL: 'informational'
});

export const AUDIT_STATUSES = Object.freeze({
    PASS: 'pass',
    FAIL: 'fail',
    NOT_APPLICABLE: 'not-applicable',
    NOT_EVALUABLE: 'not-evaluable'
});

export const AUDIT_OBSERVED_STATES = Object.freeze({
    COMPLIANT: 'compliant',
    NON_COMPLIANT: 'non-compliant',
    UNKNOWN: 'unknown',
    NOT_APPLICABLE: 'not-applicable',
    NOT_VERIFIABLE: 'not-verifiable'
});

export const AUDIT_DIAGNOSTIC_KINDS = Object.freeze({
    CONFIRMED_ERROR: 'confirmed-error',
    WARNING: 'warning',
    INFO: 'info',
    NOT_EVALUABLE: 'not-evaluable',
    NOT_APPLICABLE: 'not-applicable'
});

export const RULE_REGISTRY_ERROR_CODES = Object.freeze({
    INVALID_RULE: 'NCA_AUDIT_INVALID_RULE',
    DUPLICATE_RULE: 'NCA_AUDIT_DUPLICATE_RULE',
    UNSUPPORTED_PLATFORM: 'NCA_AUDIT_UNSUPPORTED_PLATFORM',
    INVALID_REQUEST: 'NCA_AUDIT_INVALID_REQUEST'
});

const SEVERITY_SET = new Set(Object.values(AUDIT_SEVERITIES));
const DOMAIN_SET = new Set(IR_DOMAINS);
const VENDOR_SET = new Set([SUPPORTED_VENDORS.CISCO, SUPPORTED_VENDORS.MIKROTIK]);

function makePlatformKey(vendor, osFamily) {
    return `${String(vendor).trim().toLowerCase()}::${String(osFamily).trim().toLowerCase()}`;
}

/**
 * Valida estructuralmente una regla determinista de auditoría antes de registrarla.
 * @param {unknown} rule
 * @returns {{ ok: true, value: object } | { ok: false, errors: readonly object[] }}
 */
export function validateAuditRule(rule) {
    if (!rule || typeof rule !== 'object' || Array.isArray(rule)) {
        return err(
            createDomainError({
                code: RULE_REGISTRY_ERROR_CODES.INVALID_RULE,
                category: ERROR_CATEGORIES.AUDIT,
                message: 'La regla de auditoría debe ser un objeto válido.',
                path: 'auditRule'
            })
        );
    }

    const errors = [];
    for (const key of [
        'ruleId',
        'vendor',
        'osFamily',
        'domain',
        'affectedField',
        'title',
        'description',
        'recommendation'
    ]) {
        const check = validateScalarString(rule[key], { path: `auditRule.${key}`, allowEmpty: false });
        if (isErr(check)) {
            errors.push(
                createDomainError({
                    code: RULE_REGISTRY_ERROR_CODES.INVALID_RULE,
                    category: ERROR_CATEGORIES.AUDIT,
                    message: `Campo obligatorio inválido en regla ("${key}").`,
                    path: `auditRule.${key}`
                })
            );
        }
    }

    if (typeof rule.vendor === 'string' && !VENDOR_SET.has(rule.vendor.trim().toLowerCase())) {
        errors.push(
            createDomainError({
                code: RULE_REGISTRY_ERROR_CODES.INVALID_RULE,
                category: ERROR_CATEGORIES.AUDIT,
                message: `Fabricante no soportado en regla: "${rule.vendor}".`,
                path: 'auditRule.vendor'
            })
        );
    }

    if (typeof rule.domain === 'string' && !DOMAIN_SET.has(rule.domain.trim())) {
        errors.push(
            createDomainError({
                code: RULE_REGISTRY_ERROR_CODES.INVALID_RULE,
                category: ERROR_CATEGORIES.AUDIT,
                message: `Dominio IR no reconocido en regla: "${rule.domain}".`,
                path: 'auditRule.domain'
            })
        );
    }

    if (!SEVERITY_SET.has(rule.severity)) {
        errors.push(
            createDomainError({
                code: RULE_REGISTRY_ERROR_CODES.INVALID_RULE,
                category: ERROR_CATEGORIES.AUDIT,
                message: `Severidad inválida en regla: "${String(rule.severity)}".`,
                path: 'auditRule.severity'
            })
        );
    }

    if (rule.capabilityId !== null && rule.capabilityId !== undefined) {
        const capCheck = validateScalarString(rule.capabilityId, {
            path: 'auditRule.capabilityId',
            allowEmpty: false
        });
        if (isErr(capCheck)) {
            errors.push(...capCheck.errors);
        }
    }

    if (rule.fieldAliases !== undefined) {
        if (!Array.isArray(rule.fieldAliases)) {
            errors.push(
                createDomainError({
                    code: RULE_REGISTRY_ERROR_CODES.INVALID_RULE,
                    category: ERROR_CATEGORIES.AUDIT,
                    message: 'fieldAliases debe ser un arreglo de rutas de campo.',
                    path: 'auditRule.fieldAliases'
                })
            );
        } else {
            for (let i = 0; i < rule.fieldAliases.length; i += 1) {
                const aliasCheck = validateScalarString(rule.fieldAliases[i], {
                    path: `auditRule.fieldAliases[${i}]`,
                    allowEmpty: false
                });
                if (isErr(aliasCheck)) {
                    errors.push(...aliasCheck.errors);
                }
            }
        }
    }

    if (typeof rule.evaluate !== 'function') {
        errors.push(
            createDomainError({
                code: RULE_REGISTRY_ERROR_CODES.INVALID_RULE,
                category: ERROR_CATEGORIES.AUDIT,
                message: 'Toda regla de auditoría debe implementar evaluate(context).',
                path: 'auditRule.evaluate'
            })
        );
    }

    if (errors.length > 0) {
        return err(errors);
    }

    return ok(rule);
}

/**
 * Crea un registro determinista de reglas de auditoría por fabricante/SO.
 */
export function createRuleRegistry() {
    const rulesById = new Map();
    const rulesByPlatform = new Map();

    return Object.freeze({
        /**
         * Registra una regla validada evitando duplicados de ruleId.
         * @param {object} rule
         */
        register(rule) {
            const validRes = validateAuditRule(rule);
            if (isErr(validRes)) {
                return validRes;
            }
            const ruleId = rule.ruleId.trim();
            if (rulesById.has(ruleId)) {
                return err(
                    createDomainError({
                        code: RULE_REGISTRY_ERROR_CODES.DUPLICATE_RULE,
                        category: ERROR_CATEGORIES.AUDIT,
                        message: `Ya existe una regla registrada con ruleId "${ruleId}".`,
                        path: ruleId
                    })
                );
            }

            const normalizedRule = Object.freeze({
                ruleId,
                vendor: rule.vendor.trim().toLowerCase(),
                osFamily: rule.osFamily.trim().toLowerCase(),
                domain: rule.domain.trim(),
                affectedField: rule.affectedField.trim(),
                fieldAliases: Array.isArray(rule.fieldAliases)
                    ? Object.freeze(rule.fieldAliases.map((a) => a.trim()))
                    : Object.freeze([]),
                capabilityId: rule.capabilityId ? rule.capabilityId.trim() : null,
                severity: rule.severity,
                title: rule.title.trim(),
                description: rule.description.trim(),
                recommendation: rule.recommendation.trim(),
                requiresVerifiedCapabilityForPass: rule.requiresVerifiedCapabilityForPass !== false,
                evaluate: rule.evaluate
            });

            rulesById.set(ruleId, normalizedRule);
            const pKey = makePlatformKey(normalizedRule.vendor, normalizedRule.osFamily);
            if (!rulesByPlatform.has(pKey)) {
                rulesByPlatform.set(pKey, []);
            }
            rulesByPlatform.get(pKey).push(normalizedRule);
            return ok(ruleId);
        },

        /**
         * Registra múltiples reglas atómicamente (o reporta el primer error).
         * @param {readonly object[]} rules
         */
        registerMany(rules) {
            if (!Array.isArray(rules)) {
                return err(
                    createDomainError({
                        code: RULE_REGISTRY_ERROR_CODES.INVALID_REQUEST,
                        category: ERROR_CATEGORIES.AUDIT,
                        message: 'registerMany requiere un arreglo de reglas.',
                        path: 'rules'
                    })
                );
            }
            const registered = [];
            for (const rule of rules) {
                const res = this.register(rule);
                if (isErr(res)) {
                    return res;
                }
                registered.push(res.value);
            }
            return ok(deepFreeze(registered));
        },

        /**
         * Obtiene las reglas registradas para un fabricante y SO ordenadas por ruleId.
         * @param {string} vendor
         * @param {string} osFamily
         */
        getRulesForPlatform(vendor, osFamily) {
            if (typeof vendor !== 'string' || typeof osFamily !== 'string') {
                return err(
                    createDomainError({
                        code: RULE_REGISTRY_ERROR_CODES.INVALID_REQUEST,
                        category: ERROR_CATEGORIES.AUDIT,
                        message: 'vendor y osFamily son obligatorios para consultar reglas.',
                        path: 'platform'
                    })
                );
            }
            const pKey = makePlatformKey(vendor, osFamily);
            const list = rulesByPlatform.get(pKey);
            if (!list || list.length === 0) {
                return err(
                    createDomainError({
                        code: RULE_REGISTRY_ERROR_CODES.UNSUPPORTED_PLATFORM,
                        category: ERROR_CATEGORIES.AUDIT,
                        message: `No existen reglas de auditoría registradas para ${vendor}/${osFamily}.`,
                        path: 'targetProfile'
                    })
                );
            }
            return ok(Object.freeze([...list].sort((a, b) => a.ruleId.localeCompare(b.ruleId))));
        },

        /**
         * Lista todos los ruleIds registrados ordenados deterministamente.
         * @returns {readonly string[]}
         */
        listRuleIds() {
            return deepFreeze(Array.from(rulesById.keys()).sort());
        }
    });
}
