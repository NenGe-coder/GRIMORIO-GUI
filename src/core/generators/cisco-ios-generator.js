import { ERROR_CATEGORIES, createDomainError } from '../../core/common/errors.js';
import { ok, err, isErr } from '../../core/common/result.js';
import { KNOWLEDGE_STATES } from '../../core/ir/ir-schema.js';
import {
    GENERATOR_ERROR_CODES,
    validateAuthorizedGenerationContext,
    assertAllowedObjectKeys,
    validateDomainName,
    validateSafeCliToken,
    validateStrictIpv4,
    validateHostOrIp,
    validateInterfaceName,
    validateIntRange,
    finalizeGeneratedLines,
    buildGeneratorArtifact
} from './generator-common.js';

const SSH_ALLOWED_KEYS = new Set(['version', 'domainName']);
const VTY_ALLOWED_KEYS = new Set(['firstLine', 'lastLine', 'protocols']);
const TIMESTAMPS_ALLOWED_KEYS = new Set(['log', 'debug', 'showTimezone']);
const LOGGING_BUFFERED_ALLOWED_KEYS = new Set(['size', 'severity']);
const LOGGING_HOST_ALLOWED_KEYS = new Set(['host', 'facility', 'port', 'severity', 'vrf']);
const NTP_SERVER_ALLOWED_KEYS = new Set(['server', 'version', 'key', 'source', 'prefer']);
const ACL_ALLOWED_KEYS = new Set(['nameOrNumber', 'entries']);
const ACL_ENTRY_ALLOWED_KEYS = new Set(['action', 'source', 'log']);

const CISCO_VTY_PROTOCOLS = new Set(['all', 'none', 'ssh', 'telnet']);
const CISCO_ENABLE_ALGS = new Set(['md5', 'scrypt', 'sha256']);
const CISCO_SYSLOG_SEVERITIES = new Set([
    'emergencies',
    'alerts',
    'critical',
    'errors',
    'warnings',
    'notifications',
    'informational',
    'debugging'
]);

const CISCO_CAPABILITY_ORDER = Object.freeze({
    'auth.service_password_encryption': 10,
    'auth.aaa_new_model': 20,
    'auth.enable_algorithm_type': 30,
    'mgmt.ssh.version_enforcement': 40,
    'mgmt.http_https_services': 50,
    'logging.timestamps_buffered_and_remote': 60,
    'time.ntp_client': 70,
    'filtering.ip_access_list_standard': 80,
    'mgmt.vty.transport_input': 90
});

function emitSshVersionEnforcement(item, commands) {
    const { node, path } = item;
    if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
        commands.push('no ip ssh version');
        return ok(true);
    }

    const val = node.value;
    if (val === 2) {
        commands.push('ip ssh version 2');
        return ok(true);
    }

    if (val && typeof val === 'object' && !Array.isArray(val)) {
        const keyCheck = assertAllowedObjectKeys(val, SSH_ALLOWED_KEYS, path);
        if (isErr(keyCheck)) return keyCheck;
        if (val.version !== 2) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: 'Solo se admite ip ssh version 2 para endurecimiento SSH.',
                    path
                })
            );
        }
        if (val.domainName !== undefined && val.domainName !== null) {
            const domCheck = validateDomainName(val.domainName, `${path}.domainName`);
            if (isErr(domCheck)) {
                return domCheck;
            }
            commands.push(`ip domain-name ${domCheck.value}`);
        }
        commands.push('ip ssh version 2');
        return ok(true);
    }

    return err(
        createDomainError({
            code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
            category: ERROR_CATEGORIES.INPUT_FORMAT,
            message: `Valor inválido para "${path}": se esperaba 2 o { version: 2, domainName? }.`,
            path
        })
    );
}

function emitVtyTransportInput(item, commands) {
    const { node, path } = item;
    const sourceObj = node.knowledgeState === KNOWLEDGE_STATES.NULL
        ? node.nonSensitiveMetadata
        : node.value;
    if (!sourceObj || typeof sourceObj !== 'object' || Array.isArray(sourceObj)) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `El campo "${path}" requiere un objeto explícito { firstLine, lastLine?, protocols } sin asumir rangos VTY.`,
                path
            })
        );
    }

    const keyCheck = assertAllowedObjectKeys(sourceObj, VTY_ALLOWED_KEYS, path);
    if (isErr(keyCheck)) return keyCheck;

    const firstCheck = validateIntRange(sourceObj.firstLine, 0, 1024, `${path}.firstLine`);
    if (isErr(firstCheck)) {
        return firstCheck;
    }

    let lineHeader = `line vty ${firstCheck.value}`;
    if (sourceObj.lastLine !== undefined && sourceObj.lastLine !== null) {
        const lastCheck = validateIntRange(sourceObj.lastLine, firstCheck.value, 1024, `${path}.lastLine`);
        if (isErr(lastCheck)) {
            return lastCheck;
        }
        lineHeader = `${lineHeader} ${lastCheck.value}`;
    }

    if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
        commands.push(lineHeader, ' no transport input', ' exit');
        return ok(true);
    }

    if (!Array.isArray(sourceObj.protocols) || sourceObj.protocols.length === 0) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `Se requiere lista explícita de protocolos en "${path}.protocols".`,
                path: `${path}.protocols`
            })
        );
    }

    const cleanProtos = [];
    for (let i = 0; i < sourceObj.protocols.length; i += 1) {
        const proto = typeof sourceObj.protocols[i] === 'string' ? sourceObj.protocols[i].trim().toLowerCase() : '';
        if (!CISCO_VTY_PROTOCOLS.has(proto)) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `Protocolo VTY no permitido: "${String(sourceObj.protocols[i])}".`,
                    path: `${path}.protocols[${i}]`
                })
            );
        }
        if (!cleanProtos.includes(proto)) {
            cleanProtos.push(proto);
        }
    }

    if ((cleanProtos.includes('none') || cleanProtos.includes('all')) && cleanProtos.length > 1) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `Combinación inválida de protocolos VTY en "${path}.protocols".`,
                path: `${path}.protocols`
            })
        );
    }

    cleanProtos.sort();
    commands.push(lineHeader, ` transport input ${cleanProtos.join(' ')}`, ' exit');
    return ok(true);
}

function emitHttpHttpsService(item, commands) {
    const { field, node, path } = item;
    const isHttps = field === 'httpsEnabled';
    const cmdName = isHttps ? 'ip http secure-server' : 'ip http server';

    if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
        commands.push(`no ${cmdName}`);
        return ok(true);
    }
    if (typeof node.value !== 'boolean') {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `El campo "${path}" requiere valor booleano explícito.`,
                path
            })
        );
    }
    commands.push(node.value ? cmdName : `no ${cmdName}`);
    return ok(true);
}

function emitGlobalBooleanToggle(item, cmdName, commands) {
    const { node, path } = item;
    if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
        commands.push(`no ${cmdName}`);
        return ok(true);
    }
    if (typeof node.value !== 'boolean') {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `El campo "${path}" requiere valor booleano explícito.`,
                path
            })
        );
    }
    commands.push(node.value ? cmdName : `no ${cmdName}`);
    return ok(true);
}

function emitEnableAlgorithmType(item, commands) {
    const { node, path } = item;
    if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
        const metaAlg = node.nonSensitiveMetadata && typeof node.nonSensitiveMetadata.algorithm === 'string'
            ? node.nonSensitiveMetadata.algorithm.trim().toLowerCase()
            : null;
        if (!metaAlg || !CISCO_ENABLE_ALGS.has(metaAlg)) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `La negación de "${path}" requiere especificar el algoritmo explícito en nonSensitiveMetadata.algorithm ({md5|scrypt|sha256}).`,
                    path
                })
            );
        }
        commands.push(`no enable algorithm-type ${metaAlg}`);
        return ok(true);
    }

    return err(
        createDomainError({
            code: GENERATOR_ERROR_CODES.REDACTED_SECRET_BLOCKED,
            category: ERROR_CATEGORIES.IR_REDACTION,
            message: `No se permite emitir secretos de "${path}" sin secreto literal utilizable (siempre redactado en IR).`,
            path
        })
    );
}

function emitLoggingConfig(item, commands) {
    const { field, node, path } = item;
    const val = node.value;

    if (field === 'serviceTimestamps') {
        if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
            commands.push('no service timestamps log', 'no service timestamps debug');
            return ok(true);
        }
        const keyCheck = assertAllowedObjectKeys(val, TIMESTAMPS_ALLOWED_KEYS, path);
        if (isErr(keyCheck)) return keyCheck;
        const suffix = val.showTimezone === true ? ' show-timezone' : '';
        if (val.log === true) {
            commands.push(`service timestamps log datetime msec localtime${suffix}`);
        }
        if (val.debug === true) {
            commands.push(`service timestamps debug datetime msec localtime${suffix}`);
        }
        if (val.log !== true && val.debug !== true) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `"${path}" debe activar al menos log o debug explícitamente.`,
                    path
                })
            );
        }
        return ok(true);
    }

    if (field === 'loggingBuffered') {
        if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
            commands.push('no logging buffered');
            return ok(true);
        }
        const keyCheck = assertAllowedObjectKeys(val, LOGGING_BUFFERED_ALLOWED_KEYS, path);
        if (isErr(keyCheck)) return keyCheck;
        const parts = ['logging buffered'];
        if (val.size !== undefined && val.size !== null) {
            const sizeCheck = validateIntRange(val.size, 4096, 2147483647, `${path}.size`);
            if (isErr(sizeCheck)) return sizeCheck;
            parts.push(String(sizeCheck.value));
        }
        if (val.severity !== undefined && val.severity !== null) {
            const sev = typeof val.severity === 'string' ? val.severity.trim().toLowerCase() : '';
            if (!CISCO_SYSLOG_SEVERITIES.has(sev)) {
                return err(
                    createDomainError({
                        code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                        category: ERROR_CATEGORIES.INPUT_FORMAT,
                        message: `Severidad syslog inválida en "${path}.severity".`,
                        path: `${path}.severity`
                    })
                );
            }
            parts.push(sev);
        }
        commands.push(parts.join(' '));
        return ok(true);
    }

    if (field === 'loggingHost') {
        const hostRaw = node.knowledgeState === KNOWLEDGE_STATES.NULL
            ? (node.nonSensitiveMetadata && node.nonSensitiveMetadata.host)
            : (typeof val === 'string' ? val : (val && val.host));
        if (node.knowledgeState !== KNOWLEDGE_STATES.NULL && val && typeof val === 'object' && !Array.isArray(val)) {
            const keyCheck = assertAllowedObjectKeys(val, LOGGING_HOST_ALLOWED_KEYS, path);
            if (isErr(keyCheck)) return keyCheck;
        }
        const hostCheck = validateHostOrIp(hostRaw, `${path}.host`);
        if (isErr(hostCheck)) {
            return hostCheck;
        }
        if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
            commands.push(`no logging host ${hostCheck.value}`);
            return ok(true);
        }
        const parts = [`logging host ${hostCheck.value}`];
        if (val && typeof val === 'object') {
            if (val.facility !== undefined && val.facility !== null) {
                const facCheck = validateSafeCliToken(val.facility, `${path}.facility`);
                if (isErr(facCheck)) return facCheck;
                parts.push(`facility ${facCheck.value}`);
            }
            if (val.port !== undefined && val.port !== null) {
                const portCheck = validateIntRange(val.port, 1, 65535, `${path}.port`);
                if (isErr(portCheck)) return portCheck;
                parts.push(`port ${portCheck.value}`);
            }
            if (val.severity !== undefined && val.severity !== null) {
                const sev = typeof val.severity === 'string' ? val.severity.trim().toLowerCase() : '';
                if (!CISCO_SYSLOG_SEVERITIES.has(sev)) {
                    return err(
                        createDomainError({
                            code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                            category: ERROR_CATEGORIES.INPUT_FORMAT,
                            message: `Severidad syslog inválida en "${path}.severity".`,
                            path: `${path}.severity`
                        })
                    );
                }
                parts.push(`severity ${sev}`);
            }
            if (val.vrf !== undefined && val.vrf !== null) {
                const vrfCheck = validateSafeCliToken(val.vrf, `${path}.vrf`);
                if (isErr(vrfCheck)) return vrfCheck;
                parts.push(`vrf ${vrfCheck.value}`);
            }
        }
        commands.push(parts.join(' '));
        return ok(true);
    }

    return err(
        createDomainError({
            code: GENERATOR_ERROR_CODES.UNSUPPORTED_CAPABILITY,
            category: ERROR_CATEGORIES.GENERATION_GATE,
            message: `Campo de logging no soportado: "${path}".`,
            path
        })
    );
}

function emitNtpServer(item, commands) {
    const { node, path } = item;
    if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
        const metaHost = node.nonSensitiveMetadata && node.nonSensitiveMetadata.server;
        const hostCheck = validateHostOrIp(metaHost, `${path}.nonSensitiveMetadata.server`);
        if (isErr(hostCheck)) {
            return hostCheck;
        }
        commands.push(`no ntp server ${hostCheck.value}`);
        return ok(true);
    }

    const rawItems = Array.isArray(node.value) ? node.value : [node.value];
    if (rawItems.length === 0) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `"${path}" requiere al menos un servidor NTP válido.`,
                path
            })
        );
    }

    const emittedNtp = [];
    for (let i = 0; i < rawItems.length; i += 1) {
        const val = rawItems[i];
        const itemPath = Array.isArray(node.value) ? `${path}[${i}]` : path;
        if (val && typeof val === 'object' && !Array.isArray(val)) {
            const keyCheck = assertAllowedObjectKeys(val, NTP_SERVER_ALLOWED_KEYS, itemPath);
            if (isErr(keyCheck)) return keyCheck;
        }
        const rawServer = typeof val === 'string' ? val : (val && val.server);
        const serverCheck = validateHostOrIp(rawServer, `${itemPath}.server`);
        if (isErr(serverCheck)) {
            return serverCheck;
        }

        const parts = [`ntp server ${serverCheck.value}`];
        if (val && typeof val === 'object') {
            if (val.version !== undefined && val.version !== null) {
                const verCheck = validateIntRange(val.version, 1, 4, `${itemPath}.version`);
                if (isErr(verCheck)) return verCheck;
                parts.push(`version ${verCheck.value}`);
            }
            if (val.key !== undefined && val.key !== null) {
                const keyCheck = validateIntRange(val.key, 1, 65535, `${itemPath}.key`);
                if (isErr(keyCheck)) return keyCheck;
                parts.push(`key ${keyCheck.value}`);
            }
            if (val.source !== undefined && val.source !== null) {
                const srcCheck = validateInterfaceName(val.source, `${itemPath}.source`);
                if (isErr(srcCheck)) return srcCheck;
                parts.push(`source ${srcCheck.value}`);
            }
            if (val.prefer === true) {
                parts.push('prefer');
            }
        }
        emittedNtp.push(parts.join(' '));
    }

    emittedNtp.sort();
    commands.push(...emittedNtp);
    return ok(true);
}

function validateStandardAclId(nameOrNumber, path) {
    if (typeof nameOrNumber === 'number') {
        if (
            Number.isInteger(nameOrNumber) &&
            ((nameOrNumber >= 1 && nameOrNumber <= 99) || (nameOrNumber >= 1300 && nameOrNumber <= 1999))
        ) {
            return ok(String(nameOrNumber));
        }
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `Número de ACL estándar fuera de rango (1-99 o 1300-1999) en "${path}".`,
                path
            })
        );
    }
    return validateSafeCliToken(nameOrNumber, path);
}

function emitStandardAccessList(item, commands) {
    const { node, path } = item;
    if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
        const metaName = node.nonSensitiveMetadata && node.nonSensitiveMetadata.nameOrNumber;
        const metaCheck = validateStandardAclId(metaName, `${path}.nonSensitiveMetadata.nameOrNumber`);
        if (isErr(metaCheck)) {
            return metaCheck;
        }
        commands.push(`no ip access-list standard ${metaCheck.value}`);
        return ok(true);
    }

    const val = node.value;
    const keyCheck = assertAllowedObjectKeys(val, ACL_ALLOWED_KEYS, path);
    if (isErr(keyCheck)) {
        return keyCheck;
    }

    const nameCheck = validateStandardAclId(val.nameOrNumber, `${path}.nameOrNumber`);
    if (isErr(nameCheck)) {
        return nameCheck;
    }

    if (!Array.isArray(val.entries) || val.entries.length === 0) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `"${path}.entries" debe incluir al menos una regla explícita.`,
                path: `${path}.entries`
            })
        );
    }

    commands.push(`ip access-list standard ${nameCheck.value}`);
    for (let i = 0; i < val.entries.length; i += 1) {
        const rule = val.entries[i];
        const rulePath = `${path}.entries[${i}]`;
        const ruleKeys = assertAllowedObjectKeys(rule, ACL_ENTRY_ALLOWED_KEYS, rulePath);
        if (isErr(ruleKeys)) return ruleKeys;
        if (rule.action !== 'permit' && rule.action !== 'deny') {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `Acción ACL inválida en "${rulePath}" (permit|deny).`,
                    path: rulePath
                })
            );
        }

        let targetClause;
        if (rule.source === 'any') {
            targetClause = 'any';
        } else if (rule.source && typeof rule.source === 'object' && rule.source.host) {
            const hostIp = validateStrictIpv4(rule.source.host, `${rulePath}.source.host`);
            if (isErr(hostIp)) return hostIp;
            targetClause = `host ${hostIp.value}`;
        } else if (rule.source && typeof rule.source === 'object' && rule.source.ip && rule.source.wildcard) {
            const ipCheck = validateStrictIpv4(rule.source.ip, `${rulePath}.source.ip`);
            const wcCheck = validateStrictIpv4(rule.source.wildcard, `${rulePath}.source.wildcard`);
            if (isErr(ipCheck)) return ipCheck;
            if (isErr(wcCheck)) return wcCheck;
            targetClause = `${ipCheck.value} ${wcCheck.value}`;
        } else {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `Origen ACL inválido en "${rulePath}.source" (use 'any', {host} o {ip, wildcard}).`,
                    path: `${rulePath}.source`
                })
            );
        }

        const logSuffix = rule.log === true ? ' log' : '';
        commands.push(` ${rule.action} ${targetClause}${logSuffix}`);
    }
    commands.push(' exit');
    return ok(true);
}

/**
 * Genera configuración determinista para Cisco IOS 15.x exclusivamente a partir de un IR válido
 * y una autorización aprobada de GenerationGate. Nunca inventa comandos ni ejecuta en equipos.
 * @param {object} params
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function generateCiscoIosConfig({
    irDocument,
    authorizedGatePlan,
    capabilityRegistry = null,
    rejectUnknownFields = true
} = {}) {
    const ctxRes = validateAuthorizedGenerationContext({
        irDocument,
        authorizedGatePlan,
        capabilityRegistry,
        expectedVendor: 'cisco',
        expectedOsFamily: 'ios',
        rejectUnknownFields
    });
    if (isErr(ctxRes)) {
        return ctxRes;
    }

    const { ir, profile, items } = ctxRes.value;
    const sortedItems = [...items].sort((a, b) => {
        const orderA = CISCO_CAPABILITY_ORDER[a.capabilityId] ?? 999;
        const orderB = CISCO_CAPABILITY_ORDER[b.capabilityId] ?? 999;
        if (orderA !== orderB) {
            return orderA - orderB;
        }
        return a.path.localeCompare(b.path);
    });

    const commands = [];
    const appliedCapabilities = [];

    for (const item of sortedItems) {
        let emitRes;
        switch (item.capabilityId) {
            case 'mgmt.ssh.version_enforcement':
                emitRes = emitSshVersionEnforcement(item, commands);
                break;
            case 'mgmt.vty.transport_input':
                emitRes = emitVtyTransportInput(item, commands);
                break;
            case 'mgmt.http_https_services':
                emitRes = emitHttpHttpsService(item, commands);
                break;
            case 'auth.service_password_encryption':
                emitRes = emitGlobalBooleanToggle(item, 'service password-encryption', commands);
                break;
            case 'auth.aaa_new_model':
                emitRes = emitGlobalBooleanToggle(item, 'aaa new-model', commands);
                break;
            case 'auth.enable_algorithm_type':
                emitRes = emitEnableAlgorithmType(item, commands);
                break;
            case 'logging.timestamps_buffered_and_remote':
                emitRes = emitLoggingConfig(item, commands);
                break;
            case 'time.ntp_client':
                emitRes = emitNtpServer(item, commands);
                break;
            case 'filtering.ip_access_list_standard':
                emitRes = emitStandardAccessList(item, commands);
                break;
            default:
                return err(
                    createDomainError({
                        code: GENERATOR_ERROR_CODES.UNSUPPORTED_CAPABILITY,
                        category: ERROR_CATEGORIES.GENERATION_GATE,
                        message: `Capacidad "${item.capabilityId}" sin generador tipado implementado para Cisco IOS 15.x.`,
                        path: item.path
                    })
                );
        }

        if (isErr(emitRes)) {
            return emitRes;
        }
        if (!appliedCapabilities.includes(item.capabilityId)) {
            appliedCapabilities.push(item.capabilityId);
        }
    }

    const finalized = finalizeGeneratedLines(commands);
    if (isErr(finalized)) {
        return finalized;
    }

    return ok(
        buildGeneratorArtifact({
            vendor: profile.vendor,
            osFamily: profile.osFamily,
            osVersion: profile.osVersion,
            irId: ir.sourceMetadata.irId,
            commands: finalized.value,
            appliedCapabilities
        })
    );
}
