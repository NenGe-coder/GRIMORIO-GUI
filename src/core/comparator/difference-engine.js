import { ERROR_CATEGORIES, createDomainError } from '../common/errors.js';
import { ok, err, isErr } from '../common/result.js';
import { inspectAndRedactJson, inspectAndRedactText } from '../security/secret-redactor.js';
import {
    APPLICABILITY_STATES,
    COMPLETENESS_STATES,
    KNOWLEDGE_STATES,
    REDACTED_MARKER
} from '../ir/ir-schema.js';
import {
    deepFreeze,
    isRedactedTrackedValue,
    isTrackedValueCandidate,
    isUnknownKnowledge
} from '../ir/ir-value.js';

export const CHANGE_TYPES = Object.freeze({
    ADDED: 'added',
    REMOVED: 'removed',
    MODIFIED: 'modified',
    UNCHANGED: 'unchanged',
    NOT_COMPARABLE: 'not-comparable'
});

export const DIFF_ERROR_CODES = Object.freeze({
    INVALID_COMPARISON_INPUT: 'NCA_DIFF_INVALID_INPUT'
});

/**
 * Mapa determinista de alias por plataforma hacia ruta canónica única.
 * Permite comparar configuraciones equivalentes sin falsos positivos por nombre de campo.
 */
const PLATFORM_FIELD_ALIASES = Object.freeze({
    'cisco::ios': Object.freeze({
        'managementAccess.httpServer': 'managementAccess.httpEnabled',
        'managementAccess.transportInput': 'managementAccess.vtyTransportInput',
        'localAuthAndAaa.enableAlgorithmType': 'localAuthAndAaa.enableSecret',
        'snmp.snmpCommunity': 'snmp.communities',
        'interfacesAndSegmentation.l2SwitchportMode': 'interfacesAndSegmentation.switchportMode',
        'l3Filtering.ipAccessListStandard': 'l3Filtering.standardAccessList'
    }),
    'mikrotik::routeros': Object.freeze({
        'managementAccess.strongCrypto': 'managementAccess.sshStrongCrypto',
        'managementAccess.services': 'managementAccess.ipServices',
        'localAuthAndAaa.useRadius': 'localAuthAndAaa.managementAaa',
        'loggingAndNtp.loggingHost': 'loggingAndNtp.loggingRules',
        'loggingAndNtp.ntpServers': 'loggingAndNtp.ntpClient',
        'loggingAndNtp.ntpServer': 'loggingAndNtp.ntpClient',
        'snmp.snmpService': 'snmp.communities',
        'l3Filtering.ipFirewallFilter': 'l3Filtering.firewallFilter'
    })
});

function makePlatformKey(vendor, osFamily) {
    return `${String(vendor).trim().toLowerCase()}::${String(osFamily).trim().toLowerCase()}`;
}

/**
 * Serializa de forma canónica un valor para igualdad determinista libre de orden en conjuntos
 * y formatos equivalentes (espacios, mayúsculas de tokens de protocolo/acción),
 * manteniendo orden estricto donde importa (reglas de ACL/firewall).
 * @param {unknown} val
 * @param {string} canonicalPath
 * @returns {unknown}
 */
export function canonicalizeComparableValue(val, canonicalPath = '') {
    if (val === null || val === undefined || typeof val === 'boolean' || typeof val === 'number') {
        return val;
    }
    if (typeof val === 'string') {
        return val.trim();
    }
    if (Array.isArray(val)) {
        // Reglas ACL y firewall dependen del orden secuencial de evaluación
        if (
            canonicalPath.endsWith('.entries') ||
            canonicalPath === 'l3Filtering.firewallFilter' ||
            canonicalPath.endsWith('.rules')
        ) {
            return val.map((item) => canonicalizeComparableValue(item, `${canonicalPath}[]`));
        }

        const mapped = val.map((item) => canonicalizeComparableValue(item, `${canonicalPath}[]`));

        // Colección /ip/service ordenada por nombre único de servicio
        if (canonicalPath === 'managementAccess.ipServices') {
            return [...mapped].sort((a, b) =>
                String(a && a.name ? a.name : '').localeCompare(String(b && b.name ? b.name : ''))
            );
        }

        // Colección ntpServer ordenada por servidor
        if (canonicalPath === 'loggingAndNtp.ntpServer') {
            return [...mapped].sort((a, b) => {
                const sa = typeof a === 'string' ? a : (a && a.server ? String(a.server) : JSON.stringify(a));
                const sb = typeof b === 'string' ? b : (b && b.server ? String(b.server) : JSON.stringify(b));
                return sa.localeCompare(sb);
            });
        }

        // Listas tipo conjunto (protocolos VTY, direcciones, servidores NTP, puertos, grupos)
        const normalizedStrs = mapped.map((x) => (typeof x === 'string' ? x.toLowerCase() : JSON.stringify(x)));
        const seen = new Set();
        const deduped = [];
        const pairs = mapped.map((item, idx) => ({ item, key: normalizedStrs[idx] }));
        pairs.sort((a, b) => a.key.localeCompare(b.key));
        for (const p of pairs) {
            if (!seen.has(p.key)) {
                seen.add(p.key);
                deduped.push(typeof p.item === 'string' && canonicalPath.includes('protocols') ? p.item.toLowerCase() : p.item);
            }
        }
        return deduped;
    }

    if (typeof val === 'object') {
        // Normalizar equivalente corto de sshVersion: { version: 2 } sin domainName === 2
        if (canonicalPath === 'managementAccess.sshVersion' && val.version !== undefined && Object.keys(val).length === 1) {
            return val.version;
        }
        // Normalizar equivalente corto de loggingHost: { host: 'ip' } sin opciones === 'ip'
        if (canonicalPath === 'loggingAndNtp.loggingHost' && typeof val.host === 'string' && Object.keys(val).length === 1) {
            return val.host.trim();
        }
        // Normalizar shorthand protocols array vs objeto en vtyTransportInput
        if (canonicalPath === 'managementAccess.vtyTransportInput' && Array.isArray(val.protocols)) {
            const out = {};
            if (val.firstLine !== undefined && val.firstLine !== null) out.firstLine = val.firstLine;
            if (val.lastLine !== undefined && val.lastLine !== null) out.lastLine = val.lastLine;
            out.protocols = canonicalizeComparableValue(val.protocols, `${canonicalPath}.protocols`);
            return out;
        }
        const out = {};
        const keys = Object.keys(val).sort();
        for (const k of keys) {
            if (val[k] !== undefined) {
                out[k] = canonicalizeComparableValue(val[k], `${canonicalPath}.${k}`);
            }
        }
        return out;
    }

    return val;
}

export function canonicalValuesEqual(a, b, canonicalPath = '') {
    const ca = canonicalizeComparableValue(a, canonicalPath);
    const cb = canonicalizeComparableValue(b, canonicalPath);
    return JSON.stringify(ca) === JSON.stringify(cb);
}

/**
 * Extrae todos los TrackedValue de un IR mapeados a su ruta canónica y detectando
 * contradicciones internas si existen alias incompatibles simultáneamente.
 * @param {object} ir
 * @returns {Map<string, object>}
 */
function indexIrCanonicalFields(ir) {
    const profile = ir.sourceMetadata.targetProfile;
    const aliasMap = PLATFORM_FIELD_ALIASES[makePlatformKey(profile.vendor, profile.osFamily)] || {};
    const indexed = new Map();

    const domains = Object.keys(ir.sections || {}).sort();
    for (const domain of domains) {
        const domainObj = ir.sections[domain];
        if (!domainObj || typeof domainObj !== 'object') {
            continue;
        }
        const fields = Object.keys(domainObj).sort();
        for (const field of fields) {
            const node = domainObj[field];
            if (!isTrackedValueCandidate(node)) {
                continue;
            }
            const rawPath = `${domain}.${field}`;
            const canonicalPath = aliasMap[rawPath] || rawPath;

            if (indexed.has(canonicalPath)) {
                const prev = indexed.get(canonicalPath);
                const sameState = prev.node.knowledgeState === node.knowledgeState;
                const sameRed = prev.node.redaction.isRedacted === node.redaction.isRedacted;
                const sameVal = canonicalValuesEqual(prev.node.value, node.value, canonicalPath);
                const sameMeta = canonicalValuesEqual(prev.node.nonSensitiveMetadata, node.nonSensitiveMetadata, `${canonicalPath}.meta`);
                if (!sameState || !sameRed || !sameVal || !sameMeta) {
                    indexed.set(canonicalPath, {
                        canonicalPath,
                        domain,
                        rawPaths: [...prev.rawPaths, rawPath],
                        contradiction: true,
                        node: prev.node
                    });
                }
                continue;
            }

            indexed.set(canonicalPath, {
                canonicalPath,
                domain,
                rawPaths: [rawPath],
                contradiction: false,
                node
            });
        }
    }

    return indexed;
}

function redactSafeText(raw, fallback = '') {
    if (typeof raw !== 'string' || raw.trim().length === 0) {
        return fallback;
    }
    const res = inspectAndRedactText(raw, { path: 'diffText' });
    return isErr(res) ? fallback : res.value.redactedText;
}

/**
 * Construye resumen seguro sin secretos literales para un TrackedValue en comparación.
 */
function buildNodeSummary(entry, canonicalPath) {
    if (!entry) {
        return deepFreeze({
            presentInIr: false,
            rawPaths: [],
            knowledgeState: 'absent',
            isRedacted: false,
            valueSummary: null,
            nonSensitiveMetadata: null,
            provenance: null
        });
    }

    const { node, rawPaths } = entry;
    let valueSummary = null;
    if (isRedactedTrackedValue(node)) {
        valueSummary = REDACTED_MARKER;
    } else if (isUnknownKnowledge(node)) {
        valueSummary = 'unknown';
    } else if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
        valueSummary = 'explicit-null';
    } else {
        const sanitized = inspectAndRedactJson(
            { v: canonicalizeComparableValue(node.value, canonicalPath) },
            { basePath: `diff.${canonicalPath}`, collapseTrackedValues: false }
        );
        valueSummary = isErr(sanitized) ? REDACTED_MARKER : sanitized.value.sanitizedValue.v;
    }

    let safeMeta = null;
    if (node.nonSensitiveMetadata && typeof node.nonSensitiveMetadata === 'object') {
        const metaSanitized = inspectAndRedactJson(node.nonSensitiveMetadata, {
            basePath: `diffMeta.${canonicalPath}`,
            collapseTrackedValues: false
        });
        safeMeta = isErr(metaSanitized) ? null : metaSanitized.value.sanitizedValue;
    }

    let safeProvenance = null;
    if (node.provenance && typeof node.provenance === 'object') {
        safeProvenance = {
            sourceType: node.provenance.sourceType,
            sourceRef: redactSafeText(node.provenance.sourceRef, 'ref'),
            redactedSnippet: node.provenance.redactedSnippet
                ? redactSafeText(node.provenance.redactedSnippet, REDACTED_MARKER)
                : null,
            parserRuleId: node.provenance.parserRuleId
                ? redactSafeText(node.provenance.parserRuleId, 'rule')
                : null,
            negationObserved: Boolean(node.provenance.negationObserved)
        };
    }

    return deepFreeze({
        presentInIr: true,
        rawPaths,
        knowledgeState: node.knowledgeState,
        isRedacted: isRedactedTrackedValue(node),
        valueSummary,
        nonSensitiveMetadata: safeMeta,
        provenance: safeProvenance
    });
}

/**
 * Calcula las diferencias deterministas campo por campo entre dos documentos IR validados.
 * Nunca asume igualdad entre unknown, null, secretos redactados ni valores no verificables.
 * @param {object} baselineIr
 * @param {object} targetIr
 * @returns {{ ok: true, value: readonly object[] } | { ok: false, errors: readonly object[] }}
 */
export function computeIrDifferences(baselineIr, targetIr) {
    if (!baselineIr || !targetIr || typeof baselineIr !== 'object' || typeof targetIr !== 'object') {
        return err(
            createDomainError({
                code: DIFF_ERROR_CODES.INVALID_COMPARISON_INPUT,
                category: ERROR_CATEGORIES.COMPARISON,
                message: 'Difference Engine requiere dos documentos IR válidos.',
                path: 'comparison'
            })
        );
    }

    const baseMap = indexIrCanonicalFields(baselineIr);
    const targetMap = indexIrCanonicalFields(targetIr);
    const allPaths = Array.from(new Set([...baseMap.keys(), ...targetMap.keys()])).sort();
    const items = [];

    for (const canonicalPath of allPaths) {
        const baseEntry = baseMap.get(canonicalPath) || null;
        const targetEntry = targetMap.get(canonicalPath) || null;
        const domain = (baseEntry && baseEntry.domain) || (targetEntry && targetEntry.domain) || canonicalPath.split('.')[0];

        const baseSummary = buildNodeSummary(baseEntry, canonicalPath);
        const targetSummary = buildNodeSummary(targetEntry, canonicalPath);

        const baseDomainApp = (baselineIr.applicabilityByDomain && baselineIr.applicabilityByDomain[domain]) || APPLICABILITY_STATES.UNDETERMINED;
        const targetDomainApp = (targetIr.applicabilityByDomain && targetIr.applicabilityByDomain[domain]) || APPLICABILITY_STATES.UNDETERMINED;

        let changeType;
        let equalityConfirmed = false;
        let secretEqualityVerified = null;
        let uncertaintyReason = null;

        if ((baseEntry && baseEntry.contradiction) || (targetEntry && targetEntry.contradiction)) {
            changeType = CHANGE_TYPES.NOT_COMPARABLE;
            uncertaintyReason = 'alias-contradiction-detected';
        } else if (baseDomainApp === APPLICABILITY_STATES.NOT_APPLICABLE && targetDomainApp === APPLICABILITY_STATES.NOT_APPLICABLE) {
            changeType = CHANGE_TYPES.NOT_COMPARABLE;
            uncertaintyReason = 'domain-not-applicable';
        } else if (!baseEntry && targetEntry) {
            if (isUnknownKnowledge(targetEntry.node)) {
                changeType = CHANGE_TYPES.NOT_COMPARABLE;
                uncertaintyReason = 'target-unknown-vs-absent';
            } else if (targetEntry.node.knowledgeState === KNOWLEDGE_STATES.NULL) {
                changeType = CHANGE_TYPES.NOT_COMPARABLE;
                uncertaintyReason = 'explicit-null-vs-absent';
            } else {
                changeType = CHANGE_TYPES.ADDED;
                if (
                    baselineIr.sourceMetadata.completeness !== COMPLETENESS_STATES.COMPLETE ||
                    targetIr.sourceMetadata.completeness !== COMPLETENESS_STATES.COMPLETE
                ) {
                    uncertaintyReason = 'incomplete-source-ir-may-omit-baseline';
                }
            }
        } else if (baseEntry && !targetEntry) {
            if (isUnknownKnowledge(baseEntry.node)) {
                changeType = CHANGE_TYPES.NOT_COMPARABLE;
                uncertaintyReason = 'baseline-unknown-vs-absent';
            } else if (baseEntry.node.knowledgeState === KNOWLEDGE_STATES.NULL) {
                changeType = CHANGE_TYPES.NOT_COMPARABLE;
                uncertaintyReason = 'baseline-null-vs-absent';
            } else {
                changeType = CHANGE_TYPES.REMOVED;
                if (
                    baselineIr.sourceMetadata.completeness !== COMPLETENESS_STATES.COMPLETE ||
                    targetIr.sourceMetadata.completeness !== COMPLETENESS_STATES.COMPLETE
                ) {
                    uncertaintyReason = 'incomplete-target-ir-may-omit-field';
                }
            }
        } else {
            // Presentes en ambos IR (pudiendo ser present, null, unknown o redacted)
            const bNode = baseEntry.node;
            const tNode = targetEntry.node;

            if (isUnknownKnowledge(bNode) || isUnknownKnowledge(tNode)) {
                changeType = CHANGE_TYPES.NOT_COMPARABLE;
                uncertaintyReason = 'unknown-state-never-treated-as-equal';
            } else if (isRedactedTrackedValue(bNode) || isRedactedTrackedValue(tNode)) {
                secretEqualityVerified = false;
                if (isRedactedTrackedValue(bNode) !== isRedactedTrackedValue(tNode)) {
                    changeType = CHANGE_TYPES.MODIFIED;
                    uncertaintyReason = 'redaction-state-changed';
                } else if (!canonicalValuesEqual(bNode.nonSensitiveMetadata, tNode.nonSensitiveMetadata, `${canonicalPath}.meta`)) {
                    changeType = CHANGE_TYPES.MODIFIED;
                    uncertaintyReason = 'redacted-secret-metadata-changed-plaintext-unverified';
                } else {
                    changeType = CHANGE_TYPES.NOT_COMPARABLE;
                    uncertaintyReason = 'redacted-secrets-never-compared-in-plaintext';
                }
            } else if (bNode.knowledgeState === KNOWLEDGE_STATES.NULL && tNode.knowledgeState === KNOWLEDGE_STATES.NULL) {
                if (!canonicalValuesEqual(bNode.nonSensitiveMetadata, tNode.nonSensitiveMetadata, `${canonicalPath}.meta`)) {
                    changeType = CHANGE_TYPES.MODIFIED;
                    uncertaintyReason = 'explicit-null-metadata-changed';
                } else {
                    // Regla estricta: no considerar null como igualdad confirmada
                    changeType = CHANGE_TYPES.NOT_COMPARABLE;
                    uncertaintyReason = 'null-not-treated-as-equality';
                }
            } else if (bNode.knowledgeState !== tNode.knowledgeState) {
                changeType = CHANGE_TYPES.MODIFIED;
            } else if (canonicalValuesEqual(bNode.value, tNode.value, canonicalPath)) {
                changeType = CHANGE_TYPES.UNCHANGED;
                equalityConfirmed = true;
            } else {
                changeType = CHANGE_TYPES.MODIFIED;
            }
        }

        items.push({
            canonicalPath,
            domain,
            changeType,
            equalityConfirmed,
            secretEqualityVerified,
            uncertaintyReason,
            baseline: baseSummary,
            target: targetSummary
        });
    }

    return ok(deepFreeze(items));
}
