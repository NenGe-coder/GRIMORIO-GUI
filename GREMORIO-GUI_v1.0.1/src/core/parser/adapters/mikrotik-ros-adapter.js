import { ERROR_CATEGORIES, createDomainError } from '../../common/errors.js';
import { SUPPORTED_VENDORS } from '../../ir/ir-schema.js';
import { PARSER_ERROR_CODES } from '../parser-engine.js';

const MIKROTIK_SIGNAL_PATTERNS = Object.freeze([
    { label: 'ros-v7-header', regex: /^#\s*(?:\d{4}-\d{2}-\d{2}\s+.*)?by\s+RouterOS\s+7\./i },
    { label: 'ros-ip-ssh', regex: /^\/ip(?:\/|\s+)ssh\b/i },
    { label: 'ros-ip-service', regex: /^\/ip(?:\/|\s+)service\b/i },
    { label: 'ros-user-aaa', regex: /^\/user(?:\/|\s+)aaa\b/i },
    { label: 'ros-user', regex: /^\/user(?:\s|$)/i },
    { label: 'ros-logging', regex: /^\/system(?:\/|\s+)logging\b/i },
    { label: 'ros-ntp', regex: /^\/system(?:\/|\s+)ntp(?:\/|\s+)client\b/i },
    { label: 'ros-snmp', regex: /^\/snmp(?:\/|\s+community)?\b/i },
    { label: 'ros-bridge', regex: /^\/interface(?:\/|\s+)bridge\b/i },
    { label: 'ros-vlan', regex: /^\/interface(?:\/|\s+)vlan\b/i },
    { label: 'ros-fw-filter', regex: /^\/ip(?:\/|\s+)firewall(?:\/|\s+)filter\b/i }
]);

const CISCO_CONFLICT_REGEX = /^(?:ip\s+ssh\s+version|line\s+vty|no\s+ip\s+http\s+server|service\s+password-encryption|aaa\s+new-model|enable\s+(?:algorithm-type|secret))/i;
const ROUTEROS_VERSION_HEADER_REGEX = /\bby\s+RouterOS\s+(\d+)\.(\d+)/i;
const TRUNCATION_LINE_REGEX = /^(?:--more--|\[truncated\]|\.{3,}truncated\.{3,}|#\s*truncated.*)$/i;

const BUILTIN_SERVICES = new Set(['ssh', 'telnet', 'www', 'www-ssl', 'api', 'api-ssl', 'winbox']);
const NTP_MODES = new Set(['unicast', 'broadcast', 'multicast', 'manycast']);
const FW_CHAINS = new Set(['input', 'forward', 'output']);
const FW_ACTIONS = new Set(['accept', 'drop', 'reject', 'jump', 'log', 'passthrough', 'return']);
const SNMP_SECURITY_MODES = new Set(['none', 'authorized', 'private']);

function makeParseError(message, path, code = PARSER_ERROR_CODES.ANALYSIS_FAILED) {
    return createDomainError({
        code,
        category: ERROR_CATEGORIES.INPUT_FORMAT,
        message,
        path
    });
}

function parseRouterOsBool(rawVal) {
    if (typeof rawVal !== 'string') {
        return null;
    }
    const lower = rawVal.trim().toLowerCase();
    if (lower === 'yes' || lower === 'true') return true;
    if (lower === 'no' || lower === 'false') return false;
    return null;
}

/**
 * Tokeniza parámetros RouterOS respetando valores entrecomillados sin regex backtracking riesgoso.
 * @param {string} rest
 * @returns {{ positional: string[], attrs: Record<string, string>, malformed: boolean }}
 */
function parseRouterOsArgs(rest) {
    const positional = [];
    const attrs = {};
    let i = 0;
    const len = rest.length;

    while (i < len) {
        while (i < len && (rest[i] === ' ' || rest[i] === '\t')) {
            i += 1;
        }
        if (i >= len) {
            break;
        }

        let keyOrToken = '';
        let inQuotes = false;
        let quoteChar = '';
        while (i < len) {
            const ch = rest[i];
            if (inQuotes) {
                if (ch === quoteChar) {
                    inQuotes = false;
                } else {
                    keyOrToken += ch;
                }
                i += 1;
                continue;
            }
            if (ch === '"' || ch === "'") {
                inQuotes = true;
                quoteChar = ch;
                i += 1;
                continue;
            }
            if (ch === ' ' || ch === '\t') {
                break;
            }
            keyOrToken += ch;
            i += 1;
        }

        if (inQuotes) {
            return { positional, attrs, malformed: true };
        }

        const eqIdx = keyOrToken.indexOf('=');
        if (eqIdx > 0) {
            const key = keyOrToken.slice(0, eqIdx).trim().toLowerCase();
            const val = keyOrToken.slice(eqIdx + 1);
            attrs[key] = val;
        } else {
            positional.push(keyOrToken);
        }
    }

    return { positional, attrs, malformed: false };
}

/**
 * Une líneas continuadas con backslash "\" conservando el número de línea inicial.
 * Detecta backslash colgante al final del texto como truncamiento.
 */
function foldContinuations(rawLines) {
    const folded = [];
    let buffer = '';
    let startLine = null;
    let danglingContinuation = false;

    for (let i = 0; i < rawLines.length; i += 1) {
        const lineNumber = i + 1;
        const line = rawLines[i];
        const trimmedEnd = line.replace(/\s+$/, '');

        if (startLine === null) {
            if (trimmedEnd.endsWith('\\') && !trimmedEnd.trimStart().startsWith('#')) {
                startLine = lineNumber;
                buffer = trimmedEnd.slice(0, -1).trimEnd();
                danglingContinuation = true;
            } else {
                folded.push({ lineNumber, text: line });
            }
        } else if (trimmedEnd.endsWith('\\')) {
            buffer += ' ' + trimmedEnd.slice(0, -1).trim();
            danglingContinuation = true;
        } else {
            buffer += ' ' + line.trimStart();
            folded.push({ lineNumber: startLine, text: buffer });
            startLine = null;
            buffer = '';
            danglingContinuation = false;
        }
    }

    if (danglingContinuation && buffer.length > 0) {
        folded.push({ lineNumber: startLine, text: buffer, truncatedContinuation: true });
    }

    return { folded, danglingContinuation };
}

/**
 * Normaliza un encabezado de menú RouterOS (soporta "/ip/ssh" y "/ip ssh").
 */
function extractMenuAndCommand(trimmed) {
    if (!trimmed.startsWith('/')) {
        return null;
    }
    const tokens = [];
    let i = 0;
    const len = trimmed.length;
    while (i < len) {
        while (i < len && (trimmed[i] === ' ' || trimmed[i] === '\t')) i += 1;
        if (i >= len) break;
        const start = i;
        while (i < len && trimmed[i] !== ' ' && trimmed[i] !== '\t') {
            if (trimmed[i] === '=' || trimmed[i] === '"') {
                break;
            }
            i += 1;
        }
        tokens.push(trimmed.slice(start, i));
        if (i < len && (trimmed[i] === '=' || trimmed[i] === '"')) {
            // El token actual tenía =; retroceder hasta antes de él
            tokens.pop();
            i = start;
            break;
        }
    }

    const actionIdx = tokens.findIndex((t) => {
        const low = t.toLowerCase();
        return low === 'set' || low === 'add' || low === 'print' || low === 'remove' || low === 'enable' || low === 'disable' || low === 'expire-password';
    });

    if (actionIdx === -1) {
        const menuPath = '/' + tokens.join('/').replace(/^\/+/, '').replace(/\/+/g, '/').toLowerCase();
        const consumedPrefix = trimmed.split(/\s+/).slice(0, tokens.length).join(' ');
        const rest = trimmed.slice(consumedPrefix.length).trim();
        return { menuPath, action: null, rest };
    }

    const menuTokens = tokens.slice(0, actionIdx);
    const menuPath = '/' + menuTokens.join('/').replace(/^\/+/, '').replace(/\/+/g, '/').toLowerCase();
    const action = tokens[actionIdx].toLowerCase();
    const actionRegex = new RegExp(`\\b${action}\\b`, 'i');
    const match = actionRegex.exec(trimmed);
    const rest = match ? trimmed.slice(match.index + action.length).trim() : '';
    return { menuPath, action, rest };
}

/**
 * Adaptador controlado y determinista para MikroTik RouterOS 7.x.
 * Reconoce exclusivamente sintaxis respaldada por la matriz mikrotik-ros-7.json.
 */
export const mikroTikRosParserAdapter = Object.freeze({
    adapterId: 'mikrotik-ros-7-adapter',
    vendor: SUPPORTED_VENDORS.MIKROTIK,
    osFamily: 'routeros',
    osVersionScope: '7.x',

    detect(lines) {
        const signals = [];
        const truncationIndicators = [];
        let hasCiscoMarkers = false;
        let outOfScopeVersion = null;

        for (let i = 0; i < lines.length; i += 1) {
            const trimmed = lines[i].trim();
            if (trimmed.length === 0) {
                continue;
            }
            if (TRUNCATION_LINE_REGEX.test(trimmed)) {
                truncationIndicators.push(`L${i + 1}:truncation-marker`);
                continue;
            }
            if (CISCO_CONFLICT_REGEX.test(trimmed)) {
                hasCiscoMarkers = true;
            }
            const verMatch = ROUTEROS_VERSION_HEADER_REGEX.exec(trimmed);
            if (verMatch) {
                const major = Number.parseInt(verMatch[1], 10);
                if (major !== 7) {
                    outOfScopeVersion = `${verMatch[1]}.${verMatch[2]}`;
                }
            }
            for (const sig of MIKROTIK_SIGNAL_PATTERNS) {
                if (sig.regex.test(trimmed) && !signals.includes(sig.label)) {
                    signals.push(sig.label);
                }
            }
        }

        if (outOfScopeVersion) {
            return {
                matched: false,
                signals,
                truncationIndicators,
                reason: `La cabecera "RouterOS ${outOfScopeVersion}" está fuera del alcance soportado MikroTik RouterOS 7.x.`
            };
        }

        if (hasCiscoMarkers && signals.length === 0) {
            return {
                matched: false,
                signals,
                truncationIndicators,
                reason: 'La entrada contiene sintaxis tipo Cisco IOS y no coincide con MikroTik RouterOS 7.x.'
            };
        }

        if (signals.length === 0) {
            return {
                matched: false,
                signals,
                truncationIndicators,
                reason: 'No se identificaron menús o comandos RouterOS 7.x reconocibles.'
            };
        }

        return {
            matched: true,
            signals,
            truncationIndicators,
            reason: null
        };
    },

    parse(lines) {
        const { folded, danglingContinuation } = foldContinuations(lines);
        const statements = [];
        const unrecognizedLines = [];
        const errors = [];
        let truncationDetected = danglingContinuation;

        let activeMenu = null;
        const servicesByName = new Map();
        let servicesFirstLine = null;

        const loggingState = { remoteAddress: null, rules: [], firstLine: null };
        const snmpMetaList = [];
        let snmpFirstLine = null;
        let snmpDisabledLine = null;

        let bridgeState = null;
        const hwOffloadEntries = [];
        const firewallRules = [];
        let firewallFirstLine = null;

        for (const item of folded) {
            const { lineNumber, text, truncatedContinuation } = item;
            const trimmed = text.trim();
            if (truncatedContinuation) {
                truncationDetected = true;
                if (trimmed.length > 0) {
                    unrecognizedLines.push({ lineNumber, redactedText: text });
                }
                continue;
            }
            if (trimmed.length === 0 || trimmed.startsWith('#')) {
                if (TRUNCATION_LINE_REGEX.test(trimmed)) {
                    truncationDetected = true;
                }
                continue;
            }
            if (TRUNCATION_LINE_REGEX.test(trimmed)) {
                truncationDetected = true;
                continue;
            }

            let menu = activeMenu;
            let action = null;
            let rest = trimmed;

            if (trimmed.startsWith('/')) {
                const parsedHeader = extractMenuAndCommand(trimmed);
                if (!parsedHeader) {
                    unrecognizedLines.push({ lineNumber, redactedText: text });
                    continue;
                }
                menu = parsedHeader.menuPath;
                activeMenu = parsedHeader.menuPath;
                action = parsedHeader.action;
                rest = parsedHeader.rest;
                if (!action) {
                    // Solo cambio de contexto de menú en /export
                    continue;
                }
            } else {
                const verbMatch = /^(set|add|expire-password)\b\s*(.*)$/i.exec(trimmed);
                if (verbMatch && activeMenu) {
                    action = verbMatch[1].toLowerCase();
                    rest = verbMatch[2].trim();
                } else {
                    unrecognizedLines.push({ lineNumber, redactedText: text });
                    continue;
                }
            }

            const args = parseRouterOsArgs(rest);
            if (args.malformed) {
                errors.push(makeParseError(`Comillas sin cerrar o argumentos malformados en línea ${lineNumber}.`, `L${lineNumber}`));
                continue;
            }

            if (menu === '/ip/ssh' && action === 'set') {
                const sc = parseRouterOsBool(args.attrs['strong-crypto']);
                if (sc === null) {
                    errors.push(makeParseError('"/ip/ssh set" requiere strong-crypto=yes|no explícito.', `L${lineNumber}`));
                    continue;
                }
                statements.push({
                    domain: 'managementAccess',
                    field: 'sshStrongCrypto',
                    value: sc,
                    valueType: 'boolean',
                    lineNumber,
                    parserRuleId: 'mt-ros7-ssh-strong-crypto'
                });
                continue;
            }

            if (menu === '/ip/service' && action === 'set') {
                const svcNameRaw = args.positional[0] || args.attrs.name || '';
                const svcName = svcNameRaw.trim().toLowerCase();
                if (!BUILTIN_SERVICES.has(svcName)) {
                    errors.push(makeParseError(`Servicio no reconocido en /ip/service: "${svcNameRaw}".`, `L${lineNumber}`));
                    continue;
                }
                if (servicesFirstLine === null) {
                    servicesFirstLine = lineNumber;
                }
                let disabled = null;
                if (args.attrs.disabled !== undefined) {
                    disabled = parseRouterOsBool(args.attrs.disabled);
                    if (disabled === null) {
                        errors.push(makeParseError(`Valor inválido para disabled en /ip/service "${svcName}".`, `L${lineNumber}`));
                        continue;
                    }
                }
                const svcObj = { name: svcName, disabled };
                if (args.attrs.port !== undefined) {
                    if (!/^\d+$/.test(args.attrs.port)) {
                        errors.push(makeParseError(`Puerto inválido en /ip/service "${svcName}".`, `L${lineNumber}`));
                        continue;
                    }
                    svcObj.port = Number.parseInt(args.attrs.port, 10);
                }
                if (args.attrs.address !== undefined) {
                    svcObj.address = args.attrs.address.split(',').map((a) => a.trim()).filter(Boolean);
                }

                if (servicesByName.has(svcName)) {
                    const prev = servicesByName.get(svcName);
                    if (JSON.stringify(prev) !== JSON.stringify(svcObj)) {
                        errors.push(
                            makeParseError(
                                `Definición contradictoria o duplicada para servicio "${svcName}" en /ip/service.`,
                                `L${lineNumber}`
                            )
                        );
                    }
                } else {
                    servicesByName.set(svcName, svcObj);
                }
                continue;
            }

            if (menu === '/user/aaa' && action === 'set') {
                const useRadius = args.attrs['use-radius'] !== undefined ? parseRouterOsBool(args.attrs['use-radius']) : null;
                const accounting = args.attrs.accounting !== undefined ? parseRouterOsBool(args.attrs.accounting) : null;
                if (args.attrs['use-radius'] !== undefined && useRadius === null) {
                    errors.push(makeParseError('Valor inválido en use-radius en /user/aaa.', `L${lineNumber}`));
                    continue;
                }
                if (useRadius === null) {
                    errors.push(makeParseError('/user/aaa set requiere use-radius=yes|no explícito.', `L${lineNumber}`));
                    continue;
                }
                const aaaVal = { useRadius };
                if (accounting !== null) aaaVal.accounting = accounting;
                if (args.attrs['interim-update']) aaaVal.interimUpdate = args.attrs['interim-update'];
                if (args.attrs['default-group']) aaaVal.defaultGroup = args.attrs['default-group'];
                if (args.attrs['exclude-groups']) {
                    aaaVal.excludeGroups = args.attrs['exclude-groups'].split(',').map((g) => g.trim()).filter(Boolean);
                }
                statements.push({
                    domain: 'localAuthAndAaa',
                    field: 'managementAaa',
                    value: aaaVal,
                    valueType: 'raw',
                    lineNumber,
                    parserRuleId: 'mt-ros7-user-aaa'
                });
                continue;
            }

            if (menu === '/user' && (action === 'add' || action === 'set')) {
                statements.push({
                    domain: 'localAuthAndAaa',
                    field: 'localUsers',
                    isRedacted: true,
                    nonSensitiveMetadata: {
                        groupSpecified: Boolean(args.attrs.group),
                        hasAddressRestriction: Boolean(args.attrs.address)
                    },
                    lineNumber,
                    parserRuleId: 'mt-ros7-user'
                });
                continue;
            }

            if (menu === '/system/logging/action' && action === 'set') {
                if (args.positional[0] === 'remote' && args.attrs.remote) {
                    if (loggingState.firstLine === null) loggingState.firstLine = lineNumber;
                    loggingState.remoteAddress = args.attrs.remote;
                    continue;
                }
                unrecognizedLines.push({ lineNumber, redactedText: text });
                continue;
            }

            if (menu === '/system/logging' && action === 'add') {
                if (!args.attrs.topics || !args.attrs.action) {
                    errors.push(makeParseError('/system/logging add requiere topics y action.', `L${lineNumber}`));
                    continue;
                }
                if (loggingState.firstLine === null) loggingState.firstLine = lineNumber;
                loggingState.rules.push({
                    topics: args.attrs.topics.split(',').map((t) => t.trim()).filter(Boolean),
                    action: args.attrs.action.trim()
                });
                continue;
            }

            if (menu === '/system/ntp/client' && action === 'set') {
                const enabled = parseRouterOsBool(args.attrs.enabled);
                if (enabled === null) {
                    errors.push(makeParseError('/system/ntp/client set requiere enabled=yes|no.', `L${lineNumber}`));
                    continue;
                }
                const ntpVal = { enabled };
                if (args.attrs.mode !== undefined) {
                    const mode = args.attrs.mode.trim().toLowerCase();
                    if (!NTP_MODES.has(mode)) {
                        errors.push(makeParseError(`Modo NTP inválido "${mode}" en /system/ntp/client.`, `L${lineNumber}`));
                        continue;
                    }
                    ntpVal.mode = mode;
                }
                if (args.attrs.servers !== undefined) {
                    ntpVal.servers = args.attrs.servers.split(',').map((s) => s.trim()).filter(Boolean);
                }
                if (args.attrs.vrf !== undefined) {
                    ntpVal.vrf = args.attrs.vrf.trim();
                }
                statements.push({
                    domain: 'loggingAndNtp',
                    field: 'ntpClient',
                    value: ntpVal,
                    valueType: 'raw',
                    lineNumber,
                    parserRuleId: 'mt-ros7-ntp-client'
                });
                continue;
            }

            if (menu === '/snmp' && action === 'set') {
                const enabled = parseRouterOsBool(args.attrs.enabled);
                if (enabled === false) {
                    snmpDisabledLine = lineNumber;
                } else if (enabled === true) {
                    if (snmpFirstLine === null) snmpFirstLine = lineNumber;
                    snmpMetaList.push({ serviceEnabled: true });
                }
                continue;
            }

            if (menu === '/snmp/community' && (action === 'add' || action === 'set')) {
                if (snmpFirstLine === null) snmpFirstLine = lineNumber;
                const security = args.attrs.security ? args.attrs.security.trim().toLowerCase() : null;
                if (security && !SNMP_SECURITY_MODES.has(security)) {
                    errors.push(makeParseError(`Modo security inválido "${security}" en /snmp/community.`, `L${lineNumber}`));
                    continue;
                }
                const writeAccess = args.attrs['write-access'] !== undefined ? parseRouterOsBool(args.attrs['write-access']) : null;
                snmpMetaList.push({
                    security: security || 'none',
                    writeAccess: writeAccess === true,
                    authenticationProtocol: args.attrs['authentication-protocol'] || null,
                    encryptionProtocol: args.attrs['encryption-protocol'] || null,
                    addresses: args.attrs.addresses || null,
                    isDefaultPublic: args.attrs.name === 'public'
                });
                continue;
            }

            if (menu === '/interface/bridge' && (action === 'add' || action === 'set')) {
                const bName = args.attrs.name || args.positional[0] || '';
                const vf = args.attrs['vlan-filtering'] !== undefined ? parseRouterOsBool(args.attrs['vlan-filtering']) : null;
                if (!bName || vf === null) {
                    errors.push(makeParseError('/interface/bridge requiere name y vlan-filtering=yes|no.', `L${lineNumber}`));
                    continue;
                }
                if (!bridgeState) {
                    bridgeState = { bridgeName: bName, vlanFiltering: vf, ports: [], vlans: [], vlanInterfaces: [], firstLine: lineNumber };
                } else {
                    bridgeState.vlanFiltering = vf;
                }
                continue;
            }

            if (menu === '/interface/bridge/port' && (action === 'add' || action === 'set')) {
                const bName = args.attrs.bridge;
                const ifName = args.attrs.interface;
                if (!bName || !ifName) {
                    errors.push(makeParseError('/interface/bridge/port requiere bridge e interface.', `L${lineNumber}`));
                    continue;
                }
                if (bridgeState && bridgeState.bridgeName === bName && !bridgeState.ports.includes(ifName)) {
                    bridgeState.ports.push(ifName);
                }
                if (args.attrs.hw !== undefined) {
                    const hwBool = parseRouterOsBool(args.attrs.hw);
                    if (hwBool === null) {
                        errors.push(makeParseError('Valor inválido para hw=yes|no en /interface/bridge/port.', `L${lineNumber}`));
                        continue;
                    }
                    hwOffloadEntries.push({
                        bridgeName: bName,
                        interface: ifName,
                        hw: hwBool,
                        lineNumber
                    });
                }
                continue;
            }

            if (menu === '/interface/bridge/vlan' && action === 'add') {
                const bName = args.attrs.bridge;
                const vIds = args.attrs['vlan-ids'];
                if (!bName || !vIds || !/^\d+$/.test(vIds)) {
                    errors.push(makeParseError('/interface/bridge/vlan add requiere bridge y vlan-ids entero.', `L${lineNumber}`));
                    continue;
                }
                if (bridgeState && bridgeState.bridgeName === bName) {
                    bridgeState.vlans.push({
                        vlanId: Number.parseInt(vIds, 10),
                        tagged: args.attrs.tagged ? args.attrs.tagged.split(',').map((s) => s.trim()).filter(Boolean) : [],
                        untagged: args.attrs.untagged ? args.attrs.untagged.split(',').map((s) => s.trim()).filter(Boolean) : []
                    });
                }
                continue;
            }

            if (menu === '/interface/vlan' && action === 'add') {
                const vName = args.attrs.name;
                const bName = args.attrs.interface;
                const vId = args.attrs['vlan-id'];
                if (!vName || !bName || !vId || !/^\d+$/.test(vId)) {
                    errors.push(makeParseError('/interface/vlan add requiere name, interface y vlan-id entero.', `L${lineNumber}`));
                    continue;
                }
                if (bridgeState && bridgeState.bridgeName === bName) {
                    bridgeState.vlanInterfaces.push({
                        name: vName,
                        vlanId: Number.parseInt(vId, 10)
                    });
                }
                continue;
            }

            if (menu === '/ip/firewall/filter' && action === 'add') {
                const chain = args.attrs.chain ? args.attrs.chain.trim().toLowerCase() : '';
                const fwAction = args.attrs.action ? args.attrs.action.trim().toLowerCase() : '';
                if (!FW_CHAINS.has(chain) || !FW_ACTIONS.has(fwAction)) {
                    errors.push(makeParseError('chain o action no soportado en /ip/firewall/filter.', `L${lineNumber}`));
                    continue;
                }
                if (firewallFirstLine === null) firewallFirstLine = lineNumber;
                const ruleObj = { chain, action: fwAction };
                if (args.attrs['in-interface']) ruleObj.inInterface = args.attrs['in-interface'];
                if (args.attrs['out-interface']) ruleObj.outInterface = args.attrs['out-interface'];
                if (args.attrs.comment) ruleObj.comment = args.attrs.comment;
                firewallRules.push(ruleObj);
                continue;
            }

            unrecognizedLines.push({ lineNumber, redactedText: text });
        }

        if (servicesByName.size > 0) {
            const list = Array.from(servicesByName.values()).sort((a, b) => a.name.localeCompare(b.name));
            statements.push({
                domain: 'managementAccess',
                field: 'ipServices',
                value: list,
                valueType: 'raw',
                lineNumber: servicesFirstLine,
                parserRuleId: 'mt-ros7-ip-services'
            });
        }

        if (loggingState.remoteAddress || loggingState.rules.length > 0) {
            const logVal = {};
            if (loggingState.remoteAddress) logVal.remoteAddress = loggingState.remoteAddress;
            if (loggingState.rules.length > 0) logVal.rules = loggingState.rules;
            statements.push({
                domain: 'loggingAndNtp',
                field: 'loggingRules',
                value: logVal,
                valueType: 'raw',
                lineNumber: loggingState.firstLine,
                parserRuleId: 'mt-ros7-logging-rules'
            });
        }

        if (snmpDisabledLine !== null && snmpMetaList.filter((m) => m.security).length === 0) {
            statements.push({
                domain: 'snmp',
                field: 'communities',
                negated: true,
                lineNumber: snmpDisabledLine,
                parserRuleId: 'mt-ros7-snmp-disabled'
            });
        } else if (snmpMetaList.some((m) => m.security)) {
            const communitiesOnly = snmpMetaList.filter((m) => m.security);
            const hasWrite = communitiesOnly.some((c) => c.writeAccess);
            const hasNone = communitiesOnly.some((c) => c.security === 'none' || c.isDefaultPublic);
            const hasAuthOnly = communitiesOnly.some((c) => c.security === 'authorized');
            const worstSecurity = hasNone ? 'none' : (hasAuthOnly ? 'authorized' : 'private');
            const weakAuth = communitiesOnly.find((c) => /^(?:md5|sha1)$/i.test(String(c.authenticationProtocol || '')));
            const weakEnc = communitiesOnly.find((c) => /^des$/i.test(String(c.encryptionProtocol || '')));
            const unrestricted = communitiesOnly.find((c) => !c.addresses || c.addresses === '0.0.0.0/0' || c.addresses === '::/0');
            statements.push({
                domain: 'snmp',
                field: 'communities',
                isRedacted: true,
                nonSensitiveMetadata: {
                    count: communitiesOnly.length,
                    security: worstSecurity,
                    writeAccess: hasWrite,
                    authenticationProtocol: weakAuth
                        ? weakAuth.authenticationProtocol
                        : (communitiesOnly[0].authenticationProtocol || null),
                    encryptionProtocol: weakEnc
                        ? weakEnc.encryptionProtocol
                        : (communitiesOnly[0].encryptionProtocol || null),
                    addresses: unrestricted ? (unrestricted.addresses || '0.0.0.0/0') : communitiesOnly[0].addresses,
                    addressFamily: unrestricted && !unrestricted.addresses ? 'ipv4' : null
                },
                lineNumber: snmpFirstLine,
                parserRuleId: 'mt-ros7-snmp-community'
            });
        }

        if (bridgeState) {
            statements.push({
                domain: 'interfacesAndSegmentation',
                field: 'bridgeVlanFiltering',
                value: {
                    bridgeName: bridgeState.bridgeName,
                    vlanFiltering: bridgeState.vlanFiltering,
                    ports: bridgeState.ports,
                    vlans: bridgeState.vlans,
                    vlanInterfaces: bridgeState.vlanInterfaces
                },
                valueType: 'raw',
                lineNumber: bridgeState.firstLine,
                parserRuleId: 'mt-ros7-bridge-vlan-filtering'
            });
        }

        if (hwOffloadEntries.length > 0) {
            const firstHw = hwOffloadEntries[0];
            statements.push({
                domain: 'interfacesAndSegmentation',
                field: 'bridgeVlanHardwareOffload',
                value: {
                    bridgeName: firstHw.bridgeName,
                    interface: firstHw.interface,
                    hw: hwOffloadEntries.every((e) => e.hw === true)
                },
                valueType: 'raw',
                lineNumber: firstHw.lineNumber,
                parserRuleId: 'mt-ros7-bridge-hw-offload'
            });
        }

        if (firewallRules.length > 0) {
            statements.push({
                domain: 'l3Filtering',
                field: 'firewallFilter',
                value: firewallRules,
                valueType: 'raw',
                lineNumber: firewallFirstLine,
                parserRuleId: 'mt-ros7-firewall-filter'
            });
        }

        return {
            statements,
            unrecognizedLines,
            truncationDetected,
            errors
        };
    }
});
