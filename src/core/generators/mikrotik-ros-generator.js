import { ERROR_CATEGORIES, createDomainError } from '../../core/common/errors.js';
import { ok, err, isErr } from '../../core/common/result.js';
import { KNOWLEDGE_STATES } from '../../core/ir/ir-schema.js';
import {
    GENERATOR_ERROR_CODES,
    validateAuthorizedGenerationContext,
    assertAllowedObjectKeys,
    validateSafeCliToken,
    validateSafeQuotedText,
    validateStrictIpv4,
    validateIpOrPrefix,
    validateHostOrIp,
    validateInterfaceName,
    validateIntRange,
    validateDurationToken,
    finalizeGeneratedLines,
    buildGeneratorArtifact
} from './generator-common.js';

const SVC_ALLOWED_KEYS = new Set(['name', 'disabled', 'port', 'address']);
const AAA_ALLOWED_KEYS = new Set(['useRadius', 'accounting', 'interimUpdate', 'defaultGroup', 'excludeGroups']);
const LOGGING_ALLOWED_KEYS = new Set(['remoteAddress', 'rules']);
const LOGGING_RULE_ALLOWED_KEYS = new Set(['topics', 'action']);
const NTP_ALLOWED_KEYS = new Set(['enabled', 'mode', 'servers', 'vrf']);
const BRIDGE_ALLOWED_KEYS = new Set(['bridgeName', 'vlanFiltering', 'ports', 'vlans', 'vlanInterfaces']);
const BRIDGE_VLAN_ALLOWED_KEYS = new Set(['vlanId', 'tagged', 'untagged']);
const VLAN_IF_ALLOWED_KEYS = new Set(['name', 'vlanId']);
const HW_OFFLOAD_ALLOWED_KEYS = new Set(['bridgeName', 'interface', 'hw']);
const FW_ALLOWED_KEYS = new Set(['chain', 'action', 'inInterface', 'outInterface', 'comment']);

const MIKROTIK_BUILT_IN_SERVICES = new Set([
    'ssh',
    'telnet',
    'www',
    'www-ssl',
    'api',
    'api-ssl',
    'winbox'
]);
const MIKROTIK_NTP_MODES = new Set(['unicast', 'broadcast', 'multicast', 'manycast']);
const MIKROTIK_FW_CHAINS = new Set(['input', 'forward', 'output']);
const MIKROTIK_FW_ACTIONS = new Set(['accept', 'drop', 'reject', 'jump', 'log', 'passthrough', 'return']);

const MIKROTIK_CAPABILITY_ORDER = Object.freeze({
    'mgmt.ssh.strong_crypto': 10,
    'mgmt.ip_services': 20,
    'auth.management_aaa': 30,
    'logging.rules_and_remote_actions': 40,
    'time.ntp_client': 50,
    'interfaces.bridge_vlan_filtering': 60,
    'interfaces.bridge_vlan_hardware_offload': 70,
    'filtering.ip_firewall_filter': 80
});

function toRouterOsBool(flag) {
    return flag ? 'yes' : 'no';
}

function emitSshStrongCrypto(item, commands) {
    const { node, path } = item;
    if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
        commands.push('/ip/ssh set strong-crypto=no');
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
    commands.push(`/ip/ssh set strong-crypto=${toRouterOsBool(node.value)}`);
    return ok(true);
}

function emitIpServices(item, commands) {
    const { node, path } = item;
    if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
        const metaSvcs = node.nonSensitiveMetadata && node.nonSensitiveMetadata.services;
        const list = Array.isArray(metaSvcs) ? metaSvcs : (typeof metaSvcs === 'string' ? [metaSvcs] : []);
        if (list.length === 0) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `La deshabilitación explícita en "${path}" requiere nonSensitiveMetadata.services.`,
                    path
                })
            );
        }
        const sortedNames = Array.from(new Set(list.map((s) => String(s).trim().toLowerCase()))).sort();
        for (const name of sortedNames) {
            if (!MIKROTIK_BUILT_IN_SERVICES.has(name)) {
                return err(
                    createDomainError({
                        code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                        category: ERROR_CATEGORIES.INPUT_FORMAT,
                        message: `Servicio "${name}" no permitido en /ip/service.`,
                        path
                    })
                );
            }
            commands.push(`/ip/service set ${name} disabled=yes`);
        }
        return ok(true);
    }

    const rawList = Array.isArray(node.value) ? node.value : [node.value];
    if (rawList.length === 0) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `El campo "${path}" requiere al menos un servicio integrado válido.`,
                path
            })
        );
    }

    const sorted = [...rawList].sort((a, b) =>
        String(a && a.name).localeCompare(String(b && b.name))
    );
    const seenServices = new Set();

    for (let i = 0; i < sorted.length; i += 1) {
        const svc = sorted[i];
        const svcPath = `${path}[${i}]`;
        const keyCheck = assertAllowedObjectKeys(svc, SVC_ALLOWED_KEYS, svcPath);
        if (isErr(keyCheck)) return keyCheck;
        if (typeof svc.name !== 'string') {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `Servicio inválido en "${svcPath}".`,
                    path: svcPath
                })
            );
        }
        const name = svc.name.trim().toLowerCase();
        if (!MIKROTIK_BUILT_IN_SERVICES.has(name)) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `Servicio "${name}" no permitido en /ip/service (solo servicios integrados).`,
                    path: `${svcPath}.name`
                })
            );
        }
        if (seenServices.has(name)) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.DUPLICATE_COMMAND,
                    category: ERROR_CATEGORIES.GENERATION_GATE,
                    message: `Servicio duplicado en "${svcPath}": "${name}".`,
                    path: `${svcPath}.name`
                })
            );
        }
        seenServices.add(name);
        if (typeof svc.disabled !== 'boolean') {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `El campo disabled debe ser booleano en "${svcPath}".`,
                    path: `${svcPath}.disabled`
                })
            );
        }

        const parts = [`/ip/service set ${name} disabled=${toRouterOsBool(svc.disabled)}`];
        if (svc.port !== undefined && svc.port !== null) {
            const portCheck = validateIntRange(svc.port, 1, 65535, `${svcPath}.port`);
            if (isErr(portCheck)) return portCheck;
            parts.push(`port=${portCheck.value}`);
        }
        if (svc.address !== undefined && svc.address !== null) {
            const addrs = Array.isArray(svc.address) ? svc.address : [svc.address];
            const cleanAddrs = [];
            for (let a = 0; a < addrs.length; a += 1) {
                const ipCheck = validateIpOrPrefix(addrs[a], `${svcPath}.address[${a}]`, true);
                if (isErr(ipCheck)) return ipCheck;
                if (!cleanAddrs.includes(ipCheck.value)) {
                    cleanAddrs.push(ipCheck.value);
                }
            }
            parts.push(`address=${cleanAddrs.join(',')}`);
        }
        commands.push(parts.join(' '));
    }

    return ok(true);
}

function emitManagementAaa(item, commands) {
    const { node, path } = item;
    if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
        commands.push('/user/aaa set use-radius=no');
        return ok(true);
    }

    if (typeof node.value === 'boolean') {
        commands.push(`/user/aaa set use-radius=${toRouterOsBool(node.value)}`);
        return ok(true);
    }

    const val = node.value;
    const keyCheck = assertAllowedObjectKeys(val, AAA_ALLOWED_KEYS, path);
    if (isErr(keyCheck)) return keyCheck;
    if (typeof val.useRadius !== 'boolean') {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `"${path}" requiere booleano o { useRadius, accounting?, interimUpdate?, defaultGroup?, excludeGroups? }.`,
                path
            })
        );
    }

    const parts = [`/user/aaa set use-radius=${toRouterOsBool(val.useRadius)}`];
    if (val.accounting !== undefined && val.accounting !== null) {
        if (typeof val.accounting !== 'boolean') {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `"${path}.accounting" debe ser booleano.`,
                    path: `${path}.accounting`
                })
            );
        }
        parts.push(`accounting=${toRouterOsBool(val.accounting)}`);
    }
    if (val.interimUpdate !== undefined && val.interimUpdate !== null) {
        const durCheck = validateDurationToken(val.interimUpdate, `${path}.interimUpdate`);
        if (isErr(durCheck)) return durCheck;
        parts.push(`interim-update=${durCheck.value}`);
    }
    if (val.defaultGroup !== undefined && val.defaultGroup !== null) {
        const grpCheck = validateSafeCliToken(val.defaultGroup, `${path}.defaultGroup`);
        if (isErr(grpCheck)) return grpCheck;
        parts.push(`default-group=${grpCheck.value}`);
    }
    if (val.excludeGroups !== undefined && val.excludeGroups !== null) {
        const list = Array.isArray(val.excludeGroups) ? val.excludeGroups : [val.excludeGroups];
        const cleanGrps = [];
        for (let i = 0; i < list.length; i += 1) {
            const gCheck = validateSafeCliToken(list[i], `${path}.excludeGroups[${i}]`);
            if (isErr(gCheck)) return gCheck;
            cleanGrps.push(gCheck.value);
        }
        parts.push(`exclude-groups=${cleanGrps.join(',')}`);
    }

    commands.push(parts.join(' '));
    return ok(true);
}

function emitLoggingRules(item, commands) {
    const { node, path } = item;
    if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `No se admite negación genérica de "${path}" sin destino explícito.`,
                path
            })
        );
    }
    const val = node.value;
    const keyCheck = assertAllowedObjectKeys(val, LOGGING_ALLOWED_KEYS, path);
    if (isErr(keyCheck)) return keyCheck;

    let emitted = false;
    if (val.remoteAddress !== undefined && val.remoteAddress !== null) {
        const ipCheck = validateStrictIpv4(val.remoteAddress, `${path}.remoteAddress`);
        if (isErr(ipCheck)) return ipCheck;
        commands.push(`/system/logging/action set remote remote=${ipCheck.value}`);
        emitted = true;
    }

    if (Array.isArray(val.rules)) {
        for (let i = 0; i < val.rules.length; i += 1) {
            const rule = val.rules[i];
            const rPath = `${path}.rules[${i}]`;
            const ruleKeys = assertAllowedObjectKeys(rule, LOGGING_RULE_ALLOWED_KEYS, rPath);
            if (isErr(ruleKeys)) return ruleKeys;
            if (!Array.isArray(rule.topics) || rule.topics.length === 0) {
                return err(
                    createDomainError({
                        code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                        category: ERROR_CATEGORIES.INPUT_FORMAT,
                        message: `Regla de logging inválida en "${rPath}".`,
                        path: rPath
                    })
                );
            }
            const cleanTopics = [];
            for (let t = 0; t < rule.topics.length; t += 1) {
                const rawTopic = typeof rule.topics[t] === 'string' ? rule.topics[t].trim() : '';
                if (!/^!?[a-z0-9-]+$/i.test(rawTopic)) {
                    return err(
                        createDomainError({
                            code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                            category: ERROR_CATEGORIES.INPUT_FORMAT,
                            message: `Tópico de logging inválido: "${String(rule.topics[t])}".`,
                            path: `${rPath}.topics[${t}]`
                        })
                    );
                }
                cleanTopics.push(rawTopic);
            }
            const actCheck = validateSafeCliToken(rule.action, `${rPath}.action`);
            if (isErr(actCheck)) return actCheck;
            commands.push(`/system/logging add topics=${cleanTopics.join(',')} action=${actCheck.value}`);
            emitted = true;
        }
    }

    if (!emitted) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `"${path}" no contiene remoteAddress ni reglas de logging.`,
                path
            })
        );
    }

    return ok(true);
}

function emitNtpClient(item, commands) {
    const { node, path } = item;
    if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
        commands.push('/system/ntp/client set enabled=no');
        return ok(true);
    }

    const val = node.value;
    const keyCheck = assertAllowedObjectKeys(val, NTP_ALLOWED_KEYS, path);
    if (isErr(keyCheck)) return keyCheck;
    if (typeof val.enabled !== 'boolean') {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `"${path}" requiere objeto { enabled, mode?, servers?, vrf? }.`,
                path
            })
        );
    }

    const parts = [`/system/ntp/client set enabled=${toRouterOsBool(val.enabled)}`];
    if (val.mode !== undefined && val.mode !== null) {
        const mode = typeof val.mode === 'string' ? val.mode.trim().toLowerCase() : '';
        if (!MIKROTIK_NTP_MODES.has(mode)) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `Modo NTP inválido en "${path}.mode".`,
                    path: `${path}.mode`
                })
            );
        }
        parts.push(`mode=${mode}`);
    }

    if (val.servers !== undefined && val.servers !== null) {
        const list = Array.isArray(val.servers) ? val.servers : [val.servers];
        if (list.length === 0) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `"${path}.servers" no puede estar vacío si se declara.`,
                    path: `${path}.servers`
                })
            );
        }
        const cleanServers = [];
        for (let i = 0; i < list.length; i += 1) {
            const hostCheck = validateHostOrIp(list[i], `${path}.servers[${i}]`);
            if (isErr(hostCheck)) return hostCheck;
            if (!cleanServers.includes(hostCheck.value)) {
                cleanServers.push(hostCheck.value);
            }
        }
        parts.push(`servers=${cleanServers.join(',')}`);
    }

    if (val.vrf !== undefined && val.vrf !== null) {
        const vrfCheck = validateSafeCliToken(val.vrf, `${path}.vrf`);
        if (isErr(vrfCheck)) return vrfCheck;
        parts.push(`vrf=${vrfCheck.value}`);
    }

    commands.push(parts.join(' '));
    return ok(true);
}

function emitBridgeVlanFiltering(item, commands) {
    const { node, path } = item;
    if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
        const metaBridge = node.nonSensitiveMetadata && node.nonSensitiveMetadata.bridgeName;
        const bCheck = validateInterfaceName(metaBridge, `${path}.nonSensitiveMetadata.bridgeName`);
        if (isErr(bCheck)) return bCheck;
        commands.push(`/interface/bridge add name=${bCheck.value} protocol-mode=rstp vlan-filtering=no`);
        return ok(true);
    }

    const val = node.value;
    const keyCheck = assertAllowedObjectKeys(val, BRIDGE_ALLOWED_KEYS, path);
    if (isErr(keyCheck)) return keyCheck;

    const bridgeCheck = validateInterfaceName(val.bridgeName, `${path}.bridgeName`);
    if (isErr(bridgeCheck)) return bridgeCheck;

    const vlanFiltering = val.vlanFiltering;
    if (typeof vlanFiltering !== 'boolean') {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `"${path}.vlanFiltering" debe ser booleano.`,
                path: `${path}.vlanFiltering`
            })
        );
    }

    commands.push(
        `/interface/bridge add name=${bridgeCheck.value} protocol-mode=rstp vlan-filtering=${toRouterOsBool(vlanFiltering)}`
    );

    if (Array.isArray(val.ports)) {
        const seenPorts = new Set();
        for (let i = 0; i < val.ports.length; i += 1) {
            const ifCheck = validateInterfaceName(val.ports[i], `${path}.ports[${i}]`);
            if (isErr(ifCheck)) return ifCheck;
            if (seenPorts.has(ifCheck.value)) {
                return err(
                    createDomainError({
                        code: GENERATOR_ERROR_CODES.DUPLICATE_COMMAND,
                        category: ERROR_CATEGORIES.GENERATION_GATE,
                        message: `Puerto duplicado "${ifCheck.value}" en bridge "${bridgeCheck.value}".`,
                        path: `${path}.ports[${i}]`
                    })
                );
            }
            seenPorts.add(ifCheck.value);
            commands.push(`/interface/bridge/port add bridge=${bridgeCheck.value} interface=${ifCheck.value}`);
        }
    }

    if (Array.isArray(val.vlans)) {
        const seenVlans = new Set();
        for (let i = 0; i < val.vlans.length; i += 1) {
            const vEntry = val.vlans[i];
            const vPath = `${path}.vlans[${i}]`;
            const vlanKeys = assertAllowedObjectKeys(vEntry, BRIDGE_VLAN_ALLOWED_KEYS, vPath);
            if (isErr(vlanKeys)) return vlanKeys;
            const vlanCheck = validateIntRange(vEntry.vlanId, 1, 4094, `${vPath}.vlanId`);
            if (isErr(vlanCheck)) return vlanCheck;
            if (seenVlans.has(vlanCheck.value)) {
                return err(
                    createDomainError({
                        code: GENERATOR_ERROR_CODES.DUPLICATE_COMMAND,
                        category: ERROR_CATEGORIES.GENERATION_GATE,
                        message: `VLAN ID duplicado (${vlanCheck.value}) en "${vPath}".`,
                        path: `${vPath}.vlanId`
                    })
                );
            }
            seenVlans.add(vlanCheck.value);

            const parts = [`/interface/bridge/vlan add bridge=${bridgeCheck.value}`];
            const taggedSet = new Set();
            if (Array.isArray(vEntry.tagged) && vEntry.tagged.length > 0) {
                const cleanTagged = [];
                for (let t = 0; t < vEntry.tagged.length; t += 1) {
                    const tCheck = validateInterfaceName(vEntry.tagged[t], `${vPath}.tagged[${t}]`);
                    if (isErr(tCheck)) return tCheck;
                    if (!taggedSet.has(tCheck.value)) {
                        taggedSet.add(tCheck.value);
                        cleanTagged.push(tCheck.value);
                    }
                }
                parts.push(`tagged=${cleanTagged.join(',')}`);
            }
            if (Array.isArray(vEntry.untagged) && vEntry.untagged.length > 0) {
                const cleanUntagged = [];
                for (let u = 0; u < vEntry.untagged.length; u += 1) {
                    const uCheck = validateInterfaceName(vEntry.untagged[u], `${vPath}.untagged[${u}]`);
                    if (isErr(uCheck)) return uCheck;
                    if (taggedSet.has(uCheck.value)) {
                        return err(
                            createDomainError({
                                code: GENERATOR_ERROR_CODES.CONTRADICTION_DETECTED,
                                category: ERROR_CATEGORIES.GENERATION_GATE,
                                message: `La interfaz "${uCheck.value}" no puede ser tagged y untagged en la misma VLAN ${vlanCheck.value}.`,
                                path: `${vPath}.untagged[${u}]`
                            })
                        );
                    }
                    if (!cleanUntagged.includes(uCheck.value)) {
                        cleanUntagged.push(uCheck.value);
                    }
                }
                parts.push(`untagged=${cleanUntagged.join(',')}`);
            }
            parts.push(`vlan-ids=${vlanCheck.value}`);
            commands.push(parts.join(' '));
        }
    }

    if (Array.isArray(val.vlanInterfaces)) {
        const seenVlanIfs = new Set();
        for (let i = 0; i < val.vlanInterfaces.length; i += 1) {
            const vIf = val.vlanInterfaces[i];
            const vIfPath = `${path}.vlanInterfaces[${i}]`;
            const vIfKeys = assertAllowedObjectKeys(vIf, VLAN_IF_ALLOWED_KEYS, vIfPath);
            if (isErr(vIfKeys)) return vIfKeys;
            const nameCheck = validateInterfaceName(vIf.name, `${vIfPath}.name`);
            const idCheck = validateIntRange(vIf.vlanId, 1, 4094, `${vIfPath}.vlanId`);
            if (isErr(nameCheck)) return nameCheck;
            if (isErr(idCheck)) return idCheck;
            if (seenVlanIfs.has(nameCheck.value)) {
                return err(
                    createDomainError({
                        code: GENERATOR_ERROR_CODES.DUPLICATE_COMMAND,
                        category: ERROR_CATEGORIES.GENERATION_GATE,
                        message: `Interfaz VLAN duplicada "${nameCheck.value}" en "${vIfPath}".`,
                        path: `${vIfPath}.name`
                    })
                );
            }
            seenVlanIfs.add(nameCheck.value);
            commands.push(
                `/interface/vlan add name=${nameCheck.value} interface=${bridgeCheck.value} vlan-id=${idCheck.value}`
            );
        }
    }

    return ok(true);
}

function emitBridgeVlanHardwareOffload(item, commands) {
    const { node, path } = item;
    if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
        const meta = node.nonSensitiveMetadata;
        const keyCheck = assertAllowedObjectKeys(meta, new Set(['bridgeName', 'interface']), `${path}.nonSensitiveMetadata`);
        if (isErr(keyCheck)) return keyCheck;
        const bridgeCheck = validateInterfaceName(meta.bridgeName, `${path}.nonSensitiveMetadata.bridgeName`);
        const ifCheck = validateInterfaceName(meta.interface, `${path}.nonSensitiveMetadata.interface`);
        if (isErr(bridgeCheck)) return bridgeCheck;
        if (isErr(ifCheck)) return ifCheck;
        commands.push(`/interface/bridge/port add bridge=${bridgeCheck.value} interface=${ifCheck.value} hw=no`);
        return ok(true);
    }

    const val = node.value;
    const keyCheck = assertAllowedObjectKeys(val, HW_OFFLOAD_ALLOWED_KEYS, path);
    if (isErr(keyCheck)) return keyCheck;

    const bridgeCheck = validateInterfaceName(val.bridgeName, `${path}.bridgeName`);
    const ifCheck = validateInterfaceName(val.interface, `${path}.interface`);
    if (isErr(bridgeCheck)) return bridgeCheck;
    if (isErr(ifCheck)) return ifCheck;

    if (typeof val.hw !== 'boolean') {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `"${path}.hw" debe ser booleano.`,
                path: `${path}.hw`
            })
        );
    }

    commands.push(
        `/interface/bridge/port add bridge=${bridgeCheck.value} interface=${ifCheck.value} hw=${toRouterOsBool(val.hw)}`
    );
    return ok(true);
}

function emitFirewallFilter(item, commands) {
    const { node, path } = item;
    if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `La negación de "${path}" no está soportada sin identificador específico de regla.`,
                path
            })
        );
    }
    const rawRules = Array.isArray(node.value) ? node.value : [node.value];
    if (rawRules.length === 0) {
        return err(
            createDomainError({
                code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                category: ERROR_CATEGORIES.INPUT_FORMAT,
                message: `"${path}" requiere al menos una regla de firewall.`,
                path
            })
        );
    }

    for (let i = 0; i < rawRules.length; i += 1) {
        const rule = rawRules[i];
        const rPath = `${path}[${i}]`;
        const ruleKeys = assertAllowedObjectKeys(rule, FW_ALLOWED_KEYS, rPath);
        if (isErr(ruleKeys)) return ruleKeys;
        const chain = typeof rule.chain === 'string' ? rule.chain.trim().toLowerCase() : '';
        const action = typeof rule.action === 'string' ? rule.action.trim().toLowerCase() : '';
        if (!MIKROTIK_FW_CHAINS.has(chain) || !MIKROTIK_FW_ACTIONS.has(action)) {
            return err(
                createDomainError({
                    code: GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE,
                    category: ERROR_CATEGORIES.INPUT_FORMAT,
                    message: `chain o action de firewall no permitido en "${rPath}".`,
                    path: rPath
                })
            );
        }

        const parts = [`/ip/firewall/filter add chain=${chain} action=${action}`];
        if (rule.inInterface !== undefined && rule.inInterface !== null) {
            const inCheck = validateInterfaceName(rule.inInterface, `${rPath}.inInterface`);
            if (isErr(inCheck)) return inCheck;
            parts.push(`in-interface=${inCheck.value}`);
        }
        if (rule.outInterface !== undefined && rule.outInterface !== null) {
            const outCheck = validateInterfaceName(rule.outInterface, `${rPath}.outInterface`);
            if (isErr(outCheck)) return outCheck;
            parts.push(`out-interface=${outCheck.value}`);
        }
        if (rule.comment !== undefined && rule.comment !== null) {
            const commentCheck = validateSafeQuotedText(rule.comment, `${rPath}.comment`);
            if (isErr(commentCheck)) return commentCheck;
            parts.push(`comment="${commentCheck.value}"`);
        }
        commands.push(parts.join(' '));
    }

    return ok(true);
}

/**
 * Genera configuración determinista para MikroTik RouterOS 7.x exclusivamente a partir de un IR válido
 * y una autorización aprobada de GenerationGate. Nunca inventa comandos ni ejecuta en equipos.
 * @param {object} params
 * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
 */
export function generateMikroTikRosConfig({
    irDocument,
    authorizedGatePlan,
    capabilityRegistry = null,
    rejectUnknownFields = true
} = {}) {
    const ctxRes = validateAuthorizedGenerationContext({
        irDocument,
        authorizedGatePlan,
        capabilityRegistry,
        expectedVendor: 'mikrotik',
        expectedOsFamily: 'routeros',
        rejectUnknownFields
    });
    if (isErr(ctxRes)) {
        return ctxRes;
    }

    const { ir, profile, items } = ctxRes.value;
    const sortedItems = [...items].sort((a, b) => {
        const orderA = MIKROTIK_CAPABILITY_ORDER[a.capabilityId] ?? 999;
        const orderB = MIKROTIK_CAPABILITY_ORDER[b.capabilityId] ?? 999;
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
            case 'mgmt.ssh.strong_crypto':
                emitRes = emitSshStrongCrypto(item, commands);
                break;
            case 'mgmt.ip_services':
                emitRes = emitIpServices(item, commands);
                break;
            case 'auth.management_aaa':
                emitRes = emitManagementAaa(item, commands);
                break;
            case 'logging.rules_and_remote_actions':
                emitRes = emitLoggingRules(item, commands);
                break;
            case 'time.ntp_client':
                emitRes = emitNtpClient(item, commands);
                break;
            case 'interfaces.bridge_vlan_filtering':
                emitRes = emitBridgeVlanFiltering(item, commands);
                break;
            case 'interfaces.bridge_vlan_hardware_offload':
                emitRes = emitBridgeVlanHardwareOffload(item, commands);
                break;
            case 'filtering.ip_firewall_filter':
                emitRes = emitFirewallFilter(item, commands);
                break;
            default:
                return err(
                    createDomainError({
                        code: GENERATOR_ERROR_CODES.UNSUPPORTED_CAPABILITY,
                        category: ERROR_CATEGORIES.GENERATION_GATE,
                        message: `Capacidad "${item.capabilityId}" sin generador tipado implementado para MikroTik RouterOS 7.x.`,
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
