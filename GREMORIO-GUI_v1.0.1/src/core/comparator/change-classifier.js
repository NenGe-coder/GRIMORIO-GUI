import { KNOWLEDGE_STATES } from '../ir/ir-schema.js';
import { deepFreeze } from '../ir/ir-value.js';
import { AUDIT_SEVERITIES, AUDIT_STATUSES } from '../audit/rule-registry.js';
import { CHANGE_TYPES } from './difference-engine.js';

export const SECURITY_IMPACTS = Object.freeze({
    CRITICAL: AUDIT_SEVERITIES.CRITICAL,
    HIGH: AUDIT_SEVERITIES.HIGH,
    MEDIUM: AUDIT_SEVERITIES.MEDIUM,
    LOW: AUDIT_SEVERITIES.LOW,
    INFORMATIONAL: AUDIT_SEVERITIES.INFORMATIONAL
});

export const SECURITY_DIRECTIONS = Object.freeze({
    HARDENING: 'hardening',
    WEAKENING: 'weakening',
    NEUTRAL: 'neutral',
    INDETERMINATE: 'indeterminate'
});

export const CHANGE_CERTAINTIES = Object.freeze({
    CONFIRMED: 'confirmed',
    UNCERTAIN: 'uncertain'
});

function isVtyCleartext(summary) {
    if (!summary || !summary.presentInIr || summary.knowledgeState !== KNOWLEDGE_STATES.PRESENT) {
        return false;
    }
    const v = summary.valueSummary;
    const protos = Array.isArray(v) ? v : (v && Array.isArray(v.protocols) ? v.protocols : []);
    return protos.some((p) => String(p).toLowerCase() === 'telnet' || String(p).toLowerCase() === 'all');
}

function isVtySshOnly(summary) {
    if (!summary || !summary.presentInIr || summary.knowledgeState !== KNOWLEDGE_STATES.PRESENT) {
        return false;
    }
    const v = summary.valueSummary;
    const protos = Array.isArray(v) ? v : (v && Array.isArray(v.protocols) ? v.protocols : []);
    return protos.length > 0 && protos.every((p) => p === 'ssh' || p === 'none');
}

function getSshVerNum(summary) {
    if (!summary || !summary.presentInIr || summary.knowledgeState !== KNOWLEDGE_STATES.PRESENT) {
        return null;
    }
    const v = summary.valueSummary;
    return typeof v === 'number' ? v : (v && typeof v.version === 'number' ? v.version : null);
}

function isFirewallInputProtected(summary) {
    if (!summary || !summary.presentInIr || summary.knowledgeState !== KNOWLEDGE_STATES.PRESENT) {
        return false;
    }
    const rules = Array.isArray(summary.valueSummary) ? summary.valueSummary : [];
    return rules.some((r) => r && r.chain === 'input' && (r.action === 'drop' || r.action === 'reject'));
}

function hasAclPermitAny(summary) {
    if (!summary || !summary.presentInIr || summary.knowledgeState !== KNOWLEDGE_STATES.PRESENT) {
        return false;
    }
    const entries = summary.valueSummary && Array.isArray(summary.valueSummary.entries)
        ? summary.valueSummary.entries
        : [];
    return entries.some((e) => e && e.action === 'permit' && e.source === 'any');
}

function evaluateSecuritySemantics(diffItem) {
    const path = diffItem.canonicalPath;
    const { changeType, baseline, target } = diffItem;

    if (changeType === CHANGE_TYPES.UNCHANGED) {
        return {
            securityImpact: SECURITY_IMPACTS.INFORMATIONAL,
            securityDirection: SECURITY_DIRECTIONS.NEUTRAL,
            explanation: 'Valores equivalentes tras normalización canónica.'
        };
    }

    if (changeType === CHANGE_TYPES.NOT_COMPARABLE) {
        return {
            securityImpact: diffItem.uncertaintyReason === 'alias-contradiction-detected'
                ? SECURITY_IMPACTS.HIGH
                : SECURITY_IMPACTS.MEDIUM,
            securityDirection: SECURITY_DIRECTIONS.INDETERMINATE,
            explanation: `Diferencia no comparable de forma determinista (${diffItem.uncertaintyReason || 'evidencia-insuficiente'}).`
        };
    }

    // Clasificación determinista basada en reglas documentadas por ruta canónica
    if (path === 'managementAccess.httpEnabled') {
        if (target.knowledgeState === KNOWLEDGE_STATES.PRESENT && target.valueSummary === true) {
            return {
                securityImpact: SECURITY_IMPACTS.CRITICAL,
                securityDirection: SECURITY_DIRECTIONS.WEAKENING,
                explanation: 'Activación o presencia de servidor HTTP administrativo sin cifrado (ip http server).'
            };
        }
        if (changeType === CHANGE_TYPES.MODIFIED && baseline.valueSummary === true && target.knowledgeState === KNOWLEDGE_STATES.NULL) {
            return {
                securityImpact: SECURITY_IMPACTS.HIGH,
                securityDirection: SECURITY_DIRECTIONS.HARDENING,
                explanation: 'Deshabilitación explícita de servidor HTTP administrativo sin cifrado.'
            };
        }
    }

    if (path === 'managementAccess.vtyTransportInput') {
        if (isVtyCleartext(target)) {
            return {
                securityImpact: SECURITY_IMPACTS.CRITICAL,
                securityDirection: SECURITY_DIRECTIONS.WEAKENING,
                explanation: 'Las líneas VTY permiten protocolos en claro (telnet/all).'
            };
        }
        if (changeType === CHANGE_TYPES.MODIFIED && isVtyCleartext(baseline) && isVtySshOnly(target)) {
            return {
                securityImpact: SECURITY_IMPACTS.HIGH,
                securityDirection: SECURITY_DIRECTIONS.HARDENING,
                explanation: 'Restricción de líneas VTY desde acceso en claro hacia SSH/none.'
            };
        }
    }

    if (path === 'managementAccess.sshVersion') {
        const bVer = getSshVerNum(baseline);
        const tVer = getSshVerNum(target);
        if (tVer === 1 || (bVer === 2 && target.knowledgeState === KNOWLEDGE_STATES.NULL)) {
            return {
                securityImpact: SECURITY_IMPACTS.CRITICAL,
                securityDirection: SECURITY_DIRECTIONS.WEAKENING,
                explanation: 'Debilitamiento de protocolo SSH a versión 1 o eliminación de restricción a v2.'
            };
        }
        if (tVer === 2 && (bVer === 1 || baseline.knowledgeState === KNOWLEDGE_STATES.NULL)) {
            return {
                securityImpact: SECURITY_IMPACTS.HIGH,
                securityDirection: SECURITY_DIRECTIONS.HARDENING,
                explanation: 'Endurecimiento de SSH a versión 2 estricta.'
            };
        }
        return {
            securityImpact: SECURITY_IMPACTS.HIGH,
            securityDirection: SECURITY_DIRECTIONS.INDETERMINATE,
            explanation: 'Cambio en configuración de versión SSH.'
        };
    }

    if (path === 'managementAccess.sshStrongCrypto') {
        if (target.valueSummary === false || (baseline.valueSummary === true && target.knowledgeState === KNOWLEDGE_STATES.NULL)) {
            return {
                securityImpact: SECURITY_IMPACTS.HIGH,
                securityDirection: SECURITY_DIRECTIONS.WEAKENING,
                explanation: 'Desactivación de strong-crypto en /ip/ssh (permite cifrados de 128-bit y DH 1024-bit).'
            };
        }
        if (target.valueSummary === true && (baseline.valueSummary === false || baseline.knowledgeState === KNOWLEDGE_STATES.NULL)) {
            return {
                securityImpact: SECURITY_IMPACTS.HIGH,
                securityDirection: SECURITY_DIRECTIONS.HARDENING,
                explanation: 'Activación explícita de strong-crypto=yes en /ip/ssh.'
            };
        }
    }

    if (path === 'managementAccess.ipServices') {
        const hasInsecure = (sum) => Array.isArray(sum.valueSummary) &&
            sum.valueSummary.some((s) => s && s.disabled === false && ['telnet', 'www', 'api'].includes(s.name));
        if (hasInsecure(target) && !hasInsecure(baseline)) {
            return {
                securityImpact: SECURITY_IMPACTS.CRITICAL,
                securityDirection: SECURITY_DIRECTIONS.WEAKENING,
                explanation: 'Habilitación de servicios sin cifrado (telnet/www/api) en /ip/service.'
            };
        }
        if (hasInsecure(baseline) && !hasInsecure(target)) {
            return {
                securityImpact: SECURITY_IMPACTS.HIGH,
                securityDirection: SECURITY_DIRECTIONS.HARDENING,
                explanation: 'Deshabilitación o mitigación de servicios administrativos sin cifrado en /ip/service.'
            };
        }
        return {
            securityImpact: SECURITY_IMPACTS.HIGH,
            securityDirection: SECURITY_DIRECTIONS.INDETERMINATE,
            explanation: 'Cambio en /ip/service (revisar prefijos address y estado disabled).'
        };
    }

    if (path === 'localAuthAndAaa.enableSecret') {
        const bAlg = baseline.nonSensitiveMetadata && baseline.nonSensitiveMetadata.algorithm;
        const tAlg = target.nonSensitiveMetadata && target.nonSensitiveMetadata.algorithm;
        const weak = new Set(['md5', 'plaintext', 'type-7']);
        const strong = new Set(['scrypt', 'sha256']);
        if ((strong.has(bAlg) && weak.has(tAlg)) || target.knowledgeState === KNOWLEDGE_STATES.NULL) {
            return {
                securityImpact: SECURITY_IMPACTS.CRITICAL,
                securityDirection: SECURITY_DIRECTIONS.WEAKENING,
                explanation: 'Degradación o eliminación del secreto enable hacia algoritmo débil o negado.'
            };
        }
        if (weak.has(bAlg) && strong.has(tAlg)) {
            return {
                securityImpact: SECURITY_IMPACTS.HIGH,
                securityDirection: SECURITY_DIRECTIONS.HARDENING,
                explanation: `Mejora criptográfica de enable secret de "${bAlg}" hacia "${tAlg}" (metadatos sin exponer secreto).`
            };
        }
    }

    if (path === 'snmp.communities') {
        const bMeta = baseline.nonSensitiveMetadata || {};
        const tMeta = target.nonSensitiveMetadata || {};
        if (tMeta.accessMode === 'rw' || tMeta.writeAccess === true || tMeta.security === 'none') {
            return {
                securityImpact: SECURITY_IMPACTS.CRITICAL,
                securityDirection: SECURITY_DIRECTIONS.WEAKENING,
                explanation: 'Presencia o transición hacia configuración SNMP insegura (rw / write-access / security=none).'
            };
        }
        if (
            (bMeta.accessMode === 'rw' || bMeta.security === 'none') &&
            (tMeta.accessMode === 'ro' || tMeta.security === 'private' || target.knowledgeState === KNOWLEDGE_STATES.NULL)
        ) {
            return {
                securityImpact: SECURITY_IMPACTS.HIGH,
                securityDirection: SECURITY_DIRECTIONS.HARDENING,
                explanation: 'Endurecimiento de SNMP mediante reducción de privilegios o deshabilitación.'
            };
        }
        return {
            securityImpact: SECURITY_IMPACTS.HIGH,
            securityDirection: SECURITY_DIRECTIONS.INDETERMINATE,
            explanation: 'Cambio en metadatos SNMP (secretos redactados sin comparación en claro).'
        };
    }

    if (path === 'l3Filtering.firewallFilter') {
        if (isFirewallInputProtected(baseline) && !isFirewallInputProtected(target)) {
            return {
                securityImpact: SECURITY_IMPACTS.HIGH,
                securityDirection: SECURITY_DIRECTIONS.WEAKENING,
                explanation: 'Pérdida de regla drop/reject en cadena "input" de /ip/firewall/filter.'
            };
        }
        if (!isFirewallInputProtected(baseline) && isFirewallInputProtected(target)) {
            return {
                securityImpact: SECURITY_IMPACTS.HIGH,
                securityDirection: SECURITY_DIRECTIONS.HARDENING,
                explanation: 'Incorporación de regla drop/reject en cadena "input" de /ip/firewall/filter.'
            };
        }
        return {
            securityImpact: SECURITY_IMPACTS.HIGH,
            securityDirection: SECURITY_DIRECTIONS.INDETERMINATE,
            explanation: 'Modificación de reglas en /ip/firewall/filter.'
        };
    }

    if (path === 'l3Filtering.standardAccessList') {
        if (hasAclPermitAny(target) && !hasAclPermitAny(baseline)) {
            return {
                securityImpact: SECURITY_IMPACTS.HIGH,
                securityDirection: SECURITY_DIRECTIONS.WEAKENING,
                explanation: 'La ACL estándar ahora incluye "permit any".'
            };
        }
        if (hasAclPermitAny(baseline) && !hasAclPermitAny(target)) {
            return {
                securityImpact: SECURITY_IMPACTS.HIGH,
                securityDirection: SECURITY_DIRECTIONS.HARDENING,
                explanation: 'Eliminación de "permit any" en ACL estándar.'
            };
        }
    }

    if (diffItem.domain === 'loggingAndNtp' || path === 'localAuthAndAaa.aaaNewModel' || path === 'interfacesAndSegmentation.bridgeVlanFiltering') {
        return {
            securityImpact: SECURITY_IMPACTS.MEDIUM,
            securityDirection: SECURITY_DIRECTIONS.INDETERMINATE,
            explanation: `Cambio funcional/auditable en "${path}".`
        };
    }

    return {
        securityImpact: SECURITY_IMPACTS.LOW,
        securityDirection: SECURITY_DIRECTIONS.INDETERMINATE,
        explanation: `Cambio detectado en "${path}" (${changeType}).`
    };
}

/**
 * Clasifica cada diferencia detectada por impacto de seguridad, dirección y certeza,
 * correlacionando opcionalmente hallazgos de AuditEngine sin mutar contratos existentes.
 * @param {readonly object[]} rawDiffs
 * @param {object} [context]
 * @returns {readonly object[]}
 */
export function classifyDifferences(rawDiffs, { baselineAudit = null, targetAudit = null } = {}) {
    const baseFindingsByField = new Map();
    const targetFindingsByField = new Map();

    if (baselineAudit && Array.isArray(baselineAudit.findings)) {
        for (const f of baselineAudit.findings) {
            baseFindingsByField.set(f.affectedField, f);
        }
    }
    if (targetAudit && Array.isArray(targetAudit.findings)) {
        for (const f of targetAudit.findings) {
            targetFindingsByField.set(f.affectedField, f);
        }
    }

    return deepFreeze(
        rawDiffs.map((item) => {
            const sem = evaluateSecuritySemantics(item);
            const certainty = item.uncertaintyReason || item.changeType === CHANGE_TYPES.NOT_COMPARABLE
                ? CHANGE_CERTAINTIES.UNCERTAIN
                : CHANGE_CERTAINTIES.CONFIRMED;

            const baseFinding = baseFindingsByField.get(item.canonicalPath) || null;
            const targetFinding = targetFindingsByField.get(item.canonicalPath) || null;
            let auditCorrelation = null;

            if (baseFinding || targetFinding) {
                auditCorrelation = {
                    ruleId: (targetFinding && targetFinding.ruleId) || (baseFinding && baseFinding.ruleId),
                    baselineAuditStatus: baseFinding ? baseFinding.status : null,
                    targetAuditStatus: targetFinding ? targetFinding.status : null,
                    capabilityStatus: (targetFinding && targetFinding.capabilityStatus) || (baseFinding && baseFinding.capabilityStatus) || null,
                    capabilityVerified: Boolean(
                        (targetFinding && targetFinding.capabilityVerified) ||
                        (baseFinding && baseFinding.capabilityVerified)
                    ),
                    auditTransition: `${baseFinding ? baseFinding.status : 'none'}->${targetFinding ? targetFinding.status : 'none'}`
                };
            }

            // Si la capacidad asociada sigue provisional o unknown y hubo cambio, reflejar incertidumbre verificativa
            const adjustedCertainty =
                auditCorrelation && !auditCorrelation.capabilityVerified && item.changeType !== CHANGE_TYPES.UNCHANGED
                    ? CHANGE_CERTAINTIES.UNCERTAIN
                    : certainty;

            const isSecurityRelevant =
                item.changeType !== CHANGE_TYPES.UNCHANGED &&
                (sem.securityImpact === SECURITY_IMPACTS.CRITICAL ||
                    sem.securityImpact === SECURITY_IMPACTS.HIGH ||
                    sem.securityImpact === SECURITY_IMPACTS.MEDIUM ||
                    Boolean(auditCorrelation && auditCorrelation.targetAuditStatus === AUDIT_STATUSES.FAIL));

            return {
                canonicalPath: item.canonicalPath,
                domain: item.domain,
                changeType: item.changeType,
                certainty: adjustedCertainty,
                equalityConfirmed: item.equalityConfirmed,
                secretEqualityVerified: item.secretEqualityVerified,
                uncertaintyReason: item.uncertaintyReason,
                securityImpact: sem.securityImpact,
                securityDirection: sem.securityDirection,
                isSecurityRelevant,
                explanation: sem.explanation,
                baseline: item.baseline,
                target: item.target,
                auditCorrelation
            };
        })
    );
}
