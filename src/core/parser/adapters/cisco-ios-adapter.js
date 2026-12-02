import { ERROR_CATEGORIES, createDomainError } from '../../common/errors.js';
import { SUPPORTED_VENDORS } from '../../ir/ir-schema.js';
import { PARSER_ERROR_CODES } from '../parser-engine.js';

const CISCO_SIGNAL_PATTERNS = Object.freeze([
    { label: 'cisco-version-header', regex: /^version\s+15\.\d+/i },
    { label: 'cisco-hostname', regex: /^hostname\s+\S+$/i },
    { label: 'cisco-ip-ssh', regex: /^(?:no\s+)?ip\s+ssh\s+version(?:\s+\d+)?$/i },
    { label: 'cisco-line-vty', regex: /^line\s+vty\s+\d+(?:\s+\d+)?$/i },
    { label: 'cisco-ip-http', regex: /^(?:no\s+)?ip\s+http\s+(?:secure-server|server)$/i },
    { label: 'cisco-aaa-new-model', regex: /^(?:no\s+)?aaa\s+new-model$/i },
    { label: 'cisco-service-pw-enc', regex: /^(?:no\s+)?service\s+password-encryption$/i },
    { label: 'cisco-enable-secret', regex: /^(?:no\s+)?enable\s+(?:algorithm-type\s+\S+(?:\s+secret\s+.+)?|secret\s+.+|password\s+.+)$/i },
    { label: 'cisco-username', regex: /^(?:no\s+)?username\s+\S+/i },
    { label: 'cisco-logging', regex: /^(?:no\s+)?logging\s+(?:host|buffered)\b/i },
    { label: 'cisco-timestamps', regex: /^(?:no\s+)?service\s+timestamps\s+(?:log|debug)\b/i },
    { label: 'cisco-ntp', regex: /^(?:no\s+)?ntp\s+server\s+\S+/i },
    { label: 'cisco-snmp', regex: /^(?:no\s+)?snmp-server\s+(?:community|user)\s+\S+/i },
    { label: 'cisco-std-acl', regex: /^(?:no\s+)?ip\s+access-list\s+standard\s+\S+$/i },
    { label: 'cisco-interface', regex: /^interface\s+\S+$/i }
]);

const ROUTEROS_CONFLICT_REGEX = /^\/(?:ip|system|user|interface|snmp|radius)(?:\/|\s+)[a-z-]+/i;
const TRUNCATION_LINE_REGEX = /^(?:--more--|\[truncated\]|\.{3,}truncated\.{3,}|%\s*incomplete command.*)$/i;
const CISCO_VERSION_REGEX = /^version\s+(\d+)\.(\d+)/i;

const VTY_PROTOCOLS_ALLOWED = new Set(['all', 'none', 'ssh', 'telnet']);
const ENABLE_ALGS = new Set(['md5', 'scrypt', 'sha256']);
const SYSLOG_SEVERITIES = new Set([
    'emergencies',
    'alerts',
    'critical',
    'errors',
    'warnings',
    'notifications',
    'informational',
    'debugging'
]);

function makeParseError(message, path, code = PARSER_ERROR_CODES.ANALYSIS_FAILED) {
    return createDomainError({
        code,
        category: ERROR_CATEGORIES.INPUT_FORMAT,
        message,
        path
    });
}

function isCommentOrBlank(trimmedLine) {
    return trimmedLine.length === 0 || trimmedLine === '!' || trimmedLine.startsWith('!');
}

function tokenizeWords(line) {
    return line.trim().split(/\s+/).filter(Boolean);
}

function isSafeToken(token) {
    return typeof token === 'string' && /^[a-z0-9._:/-]+$/i.test(token);
}

/**
 * Adaptador controlado y determinista para Cisco IOS 15.x.
 * Reconoce exclusivamente sintaxis respaldada por la matriz cisco-ios-15.json;
 * cualquier otra línea se preserva en unrecognizedLines sin descartarse.
 */
export const ciscoIosParserAdapter = Object.freeze({
    adapterId: 'cisco-ios-15-adapter',
    vendor: SUPPORTED_VENDORS.CISCO,
    osFamily: 'ios',
    osVersionScope: '15.x',

    detect(lines) {
        const signals = [];
        const truncationIndicators = [];
        let hasRouterOsMarkers = false;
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
            if (ROUTEROS_CONFLICT_REGEX.test(trimmed)) {
                hasRouterOsMarkers = true;
            }
            const verMatch = CISCO_VERSION_REGEX.exec(trimmed);
            if (verMatch) {
                const major = Number.parseInt(verMatch[1], 10);
                if (major !== 15) {
                    outOfScopeVersion = `${verMatch[1]}.${verMatch[2]}`;
                }
            }
            for (const sig of CISCO_SIGNAL_PATTERNS) {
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
                reason: `La cabecera "version ${outOfScopeVersion}" está fuera del alcance soportado Cisco IOS 15.x.`
            };
        }

        if (hasRouterOsMarkers && signals.length === 0) {
            return {
                matched: false,
                signals,
                truncationIndicators,
                reason: 'La entrada contiene sintaxis tipo MikroTik RouterOS y no coincide con Cisco IOS 15.x.'
            };
        }

        if (signals.length === 0) {
            return {
                matched: false,
                signals,
                truncationIndicators,
                reason: 'No se identificaron directivas Cisco IOS 15.x reconocibles.'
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
        const statements = [];
        const unrecognizedLines = [];
        const errors = [];
        let truncationDetected = false;

        let activeMode = 'global';
        let currentVty = null;
        let currentAcl = null;
        let currentInterface = null;

        const ntpEntries = [];
        let ntpFirstLine = null;
        let ntpNegatedLine = null;

        const loggingHosts = [];
        let loggingFirstLine = null;

        const timestampsState = { log: false, debug: false, showTimezone: false, firstLine: null };
        let timestampsNegatedLine = null;

        const snmpCommunityMeta = [];
        let snmpFirstLine = null;
        let snmpNegatedLine = null;

        const snmpV3Meta = [];
        let snmpV3FirstLine = null;

        const switchportModes = [];
        let switchportFirstLine = null;

        function flushAcl() {
            if (!currentAcl) {
                return;
            }
            if (currentAcl.entries.length === 0) {
                errors.push(
                    makeParseError(
                        `ACL estándar "${currentAcl.nameOrNumber}" sin reglas explícitas.`,
                        `L${currentAcl.lineNumber}`
                    )
                );
            } else {
                statements.push({
                    domain: 'l3Filtering',
                    field: 'standardAccessList',
                    value: {
                        nameOrNumber: currentAcl.nameOrNumber,
                        entries: currentAcl.entries
                    },
                    valueType: 'raw',
                    lineNumber: currentAcl.lineNumber,
                    parserRuleId: 'cisco-ios-std-acl'
                });
            }
            currentAcl = null;
        }

        function closeSubmode() {
            if (activeMode === 'std-nacl') {
                flushAcl();
            }
            currentVty = null;
            currentInterface = null;
            activeMode = 'global';
        }

        for (let i = 0; i < lines.length; i += 1) {
            const lineNumber = i + 1;
            const rawLine = lines[i];
            const trimmed = rawLine.trim();
            const isIndented = rawLine.length > 0 && (rawLine[0] === ' ' || rawLine[0] === '\t');

            if (TRUNCATION_LINE_REGEX.test(trimmed)) {
                truncationDetected = true;
                continue;
            }

            if (isCommentOrBlank(trimmed)) {
                if (trimmed === '!') {
                    closeSubmode();
                }
                continue;
            }

            if (activeMode === 'global' && CISCO_VERSION_REGEX.test(trimmed)) {
                continue;
            }

            if (activeMode !== 'global' && (trimmed.toLowerCase() === 'exit' || trimmed.toLowerCase() === 'end' || !isIndented)) {
                closeSubmode();
                if (trimmed.toLowerCase() === 'exit' || trimmed.toLowerCase() === 'end') {
                    continue;
                }
            }

            if (activeMode === 'line-vty' && currentVty) {
                if (/^no\s+transport\s+input$/i.test(trimmed)) {
                    statements.push({
                        domain: 'managementAccess',
                        field: 'vtyTransportInput',
                        negated: true,
                        nonSensitiveMetadata: {
                            firstLine: currentVty.firstLine,
                            lastLine: currentVty.lastLine
                        },
                        lineNumber,
                        parserRuleId: 'cisco-ios-vty-no-transport-input'
                    });
                    continue;
                }
                const trMatch = /^transport\s+input\s+(.+)$/i.exec(trimmed);
                if (trMatch) {
                    const protos = tokenizeWords(trMatch[1].toLowerCase());
                    const invalid = protos.find((p) => !VTY_PROTOCOLS_ALLOWED.has(p));
                    if (protos.length === 0 || invalid) {
                        errors.push(
                            makeParseError(
                                `Protocolo transport input no reconocido o no soportado: "${invalid || ''}".`,
                                `L${lineNumber}`
                            )
                        );
                        continue;
                    }
                    if ((protos.includes('all') || protos.includes('none')) && protos.length > 1) {
                        errors.push(
                            makeParseError(
                                'Combinación contradictoria en "transport input" junto a "all" o "none".',
                                `L${lineNumber}`
                            )
                        );
                        continue;
                    }
                    const uniqueSorted = Array.from(new Set(protos)).sort();
                    statements.push({
                        domain: 'managementAccess',
                        field: 'vtyTransportInput',
                        value: {
                            firstLine: currentVty.firstLine,
                            lastLine: currentVty.lastLine,
                            protocols: uniqueSorted
                        },
                        valueType: 'raw',
                        lineNumber,
                        parserRuleId: 'cisco-ios-vty-transport-input'
                    });
                    continue;
                }
                unrecognizedLines.push({ lineNumber, redactedText: rawLine });
                continue;
            }

            if (activeMode === 'std-nacl' && currentAcl) {
                const aclMatch = /^(?:(\d+)\s+)?(permit|deny)\s+(.+)$/i.exec(trimmed);
                if (aclMatch) {
                    const action = aclMatch[2].toLowerCase();
                    const restWords = tokenizeWords(aclMatch[3]);
                    let hasLog = false;
                    if (restWords.length > 0 && restWords[restWords.length - 1].toLowerCase() === 'log') {
                        hasLog = true;
                        restWords.pop();
                    }
                    let source = null;
                    if (restWords.length === 1 && restWords[0].toLowerCase() === 'any') {
                        source = 'any';
                    } else if (restWords.length === 2 && restWords[0].toLowerCase() === 'host' && isSafeToken(restWords[1])) {
                        source = { host: restWords[1] };
                    } else if (restWords.length === 2 && isSafeToken(restWords[0]) && isSafeToken(restWords[1])) {
                        source = { ip: restWords[0], wildcard: restWords[1] };
                    }
                    if (!source) {
                        errors.push(
                            makeParseError(
                                `Entrada ACL estándar malformada en línea ${lineNumber}.`,
                                `L${lineNumber}`
                            )
                        );
                        continue;
                    }
                    currentAcl.entries.push({ action, source, log: hasLog });
                    continue;
                }
                unrecognizedLines.push({ lineNumber, redactedText: rawLine });
                continue;
            }

            if (activeMode === 'interface' && currentInterface) {
                const swMatch = /^switchport\s+mode\s+(access|trunk)$/i.exec(trimmed);
                if (swMatch) {
                    if (switchportFirstLine === null) {
                        switchportFirstLine = lineNumber;
                    }
                    switchportModes.push({
                        interfaceName: currentInterface,
                        mode: swMatch[1].toLowerCase()
                    });
                    continue;
                }
                unrecognizedLines.push({ lineNumber, redactedText: rawLine });
                continue;
            }

            // Modos de bloque en modo global
            const vtyHeader = /^line\s+vty\s+(\d+)(?:\s+(\d+))?$/i.exec(trimmed);
            if (vtyHeader) {
                const firstLine = Number.parseInt(vtyHeader[1], 10);
                const lastLine = vtyHeader[2] !== undefined ? Number.parseInt(vtyHeader[2], 10) : null;
                if (lastLine !== null && lastLine < firstLine) {
                    errors.push(makeParseError('Rango de líneas VTY invertido.', `L${lineNumber}`));
                    continue;
                }
                activeMode = 'line-vty';
                currentVty = { firstLine, lastLine };
                continue;
            }

            const stdAclHeader = /^ip\s+access-list\s+standard\s+(\S+)$/i.exec(trimmed);
            if (stdAclHeader) {
                const idToken = stdAclHeader[1];
                if (!isSafeToken(idToken)) {
                    errors.push(makeParseError('Nombre/número de ACL estándar inválido.', `L${lineNumber}`));
                    continue;
                }
                const numVal = /^\d+$/.test(idToken) ? Number.parseInt(idToken, 10) : idToken;
                activeMode = 'std-nacl';
                currentAcl = { nameOrNumber: numVal, entries: [], lineNumber };
                continue;
            }

            const noStdAcl = /^no\s+ip\s+access-list\s+standard\s+(\S+)$/i.exec(trimmed);
            if (noStdAcl) {
                const idToken = noStdAcl[1];
                const numVal = /^\d+$/.test(idToken) ? Number.parseInt(idToken, 10) : idToken;
                statements.push({
                    domain: 'l3Filtering',
                    field: 'standardAccessList',
                    negated: true,
                    nonSensitiveMetadata: { nameOrNumber: numVal },
                    lineNumber,
                    parserRuleId: 'cisco-ios-no-std-acl'
                });
                continue;
            }

            const ifHeader = /^interface\s+(\S+)$/i.exec(trimmed);
            if (ifHeader) {
                activeMode = 'interface';
                currentInterface = ifHeader[1];
                continue;
            }

            // Directivas globales documentadas
            const hostMatch = /^hostname\s+(\S+)$/i.exec(trimmed);
            if (hostMatch) {
                statements.push({
                    domain: 'managementAccess',
                    field: 'hostname',
                    value: hostMatch[1],
                    valueType: 'string',
                    lineNumber,
                    parserRuleId: 'cisco-ios-hostname'
                });
                continue;
            }

            const domMatch = /^ip\s+domain[- ]name\s+(\S+)$/i.exec(trimmed);
            if (domMatch) {
                statements.push({
                    domain: 'managementAccess',
                    field: 'domainName',
                    value: domMatch[1],
                    valueType: 'string',
                    lineNumber,
                    parserRuleId: 'cisco-ios-domain-name'
                });
                continue;
            }

            if (/^no\s+ip\s+ssh\s+version$/i.test(trimmed)) {
                statements.push({
                    domain: 'managementAccess',
                    field: 'sshVersion',
                    negated: true,
                    lineNumber,
                    parserRuleId: 'cisco-ios-no-ssh-version'
                });
                continue;
            }

            const sshMatch = /^ip\s+ssh\s+version\s+(\d+)$/i.exec(trimmed);
            if (sshMatch) {
                const ver = Number.parseInt(sshMatch[1], 10);
                if (ver !== 1 && ver !== 2) {
                    errors.push(makeParseError(`Versión SSH no soportada en Cisco IOS: "${ver}".`, `L${lineNumber}`));
                    continue;
                }
                statements.push({
                    domain: 'managementAccess',
                    field: 'sshVersion',
                    value: ver,
                    valueType: 'integer',
                    lineNumber,
                    parserRuleId: 'cisco-ios-ssh-version'
                });
                continue;
            }

            if (/^ip\s+http\s+server$/i.test(trimmed) || /^no\s+ip\s+http\s+server$/i.test(trimmed)) {
                const isNo = /^no\s+/i.test(trimmed);
                statements.push(
                    isNo
                        ? {
                            domain: 'managementAccess',
                            field: 'httpEnabled',
                            negated: true,
                            lineNumber,
                            parserRuleId: 'cisco-ios-no-http-server'
                        }
                        : {
                            domain: 'managementAccess',
                            field: 'httpEnabled',
                            value: true,
                            valueType: 'boolean',
                            lineNumber,
                            parserRuleId: 'cisco-ios-http-server'
                        }
                );
                continue;
            }

            if (/^ip\s+http\s+secure-server$/i.test(trimmed) || /^no\s+ip\s+http\s+secure-server$/i.test(trimmed)) {
                const isNo = /^no\s+/i.test(trimmed);
                statements.push(
                    isNo
                        ? {
                            domain: 'managementAccess',
                            field: 'httpsEnabled',
                            negated: true,
                            lineNumber,
                            parserRuleId: 'cisco-ios-no-https-server'
                        }
                        : {
                            domain: 'managementAccess',
                            field: 'httpsEnabled',
                            value: true,
                            valueType: 'boolean',
                            lineNumber,
                            parserRuleId: 'cisco-ios-https-server'
                        }
                );
                continue;
            }

            if (/^(?:no\s+)?service\s+password-encryption$/i.test(trimmed)) {
                const isNo = /^no\s+/i.test(trimmed);
                statements.push(
                    isNo
                        ? {
                            domain: 'localAuthAndAaa',
                            field: 'servicePasswordEncryption',
                            negated: true,
                            lineNumber,
                            parserRuleId: 'cisco-ios-no-service-pw-enc'
                        }
                        : {
                            domain: 'localAuthAndAaa',
                            field: 'servicePasswordEncryption',
                            value: true,
                            valueType: 'boolean',
                            lineNumber,
                            parserRuleId: 'cisco-ios-service-pw-enc'
                        }
                );
                continue;
            }

            if (/^(?:no\s+)?aaa\s+new-model$/i.test(trimmed)) {
                const isNo = /^no\s+/i.test(trimmed);
                statements.push(
                    isNo
                        ? {
                            domain: 'localAuthAndAaa',
                            field: 'aaaNewModel',
                            negated: true,
                            lineNumber,
                            parserRuleId: 'cisco-ios-no-aaa-new-model'
                        }
                        : {
                            domain: 'localAuthAndAaa',
                            field: 'aaaNewModel',
                            value: true,
                            valueType: 'boolean',
                            lineNumber,
                            parserRuleId: 'cisco-ios-aaa-new-model'
                        }
                );
                continue;
            }

            const noEnableAlg = /^no\s+enable\s+algorithm-type\s+([a-z0-9-]+)$/i.exec(trimmed);
            if (noEnableAlg) {
                const alg = noEnableAlg[1].toLowerCase();
                if (!ENABLE_ALGS.has(alg)) {
                    errors.push(makeParseError(`Algoritmo enable no soportado: "${alg}".`, `L${lineNumber}`));
                    continue;
                }
                statements.push({
                    domain: 'localAuthAndAaa',
                    field: 'enableSecret',
                    negated: true,
                    nonSensitiveMetadata: { algorithm: alg },
                    lineNumber,
                    parserRuleId: 'cisco-ios-no-enable-alg'
                });
                continue;
            }

            const enableAlg = /^enable\s+algorithm-type\s+([a-z0-9-]+)\s+secret\s+.+$/i.exec(trimmed);
            if (enableAlg) {
                const alg = enableAlg[1].toLowerCase();
                if (!ENABLE_ALGS.has(alg)) {
                    errors.push(makeParseError(`Algoritmo enable no soportado: "${alg}".`, `L${lineNumber}`));
                    continue;
                }
                statements.push({
                    domain: 'localAuthAndAaa',
                    field: 'enableSecret',
                    isRedacted: true,
                    nonSensitiveMetadata: { algorithm: alg },
                    lineNumber,
                    parserRuleId: 'cisco-ios-enable-algorithm-type'
                });
                continue;
            }

            const legacyEnable = /^enable\s+(secret|password)(?:\s+level\s+\d+)?(?:\s+(\d+))?\s+.+$/i.exec(trimmed);
            if (legacyEnable) {
                const kind = legacyEnable[1].toLowerCase();
                const typeNum = legacyEnable[2] || null;
                let alg = kind === 'password' ? 'plaintext' : 'md5';
                if (typeNum === '9') alg = 'scrypt';
                else if (typeNum === '8') alg = 'sha256';
                else if (typeNum === '7') alg = 'type-7';
                else if (typeNum === '0') alg = 'plaintext';
                statements.push({
                    domain: 'localAuthAndAaa',
                    field: 'enableSecret',
                    isRedacted: true,
                    nonSensitiveMetadata: { algorithm: alg, legacyType: typeNum },
                    lineNumber,
                    parserRuleId: 'cisco-ios-enable-legacy'
                });
                continue;
            }

            const userAlgMatch = /^username\s+\S+(?:\s+privilege\s+\d+)?\s+algorithm-type\s+([a-z0-9-]+)\s+(?:secret|password)\s+.+$/i.exec(trimmed);
            if (userAlgMatch) {
                const alg = userAlgMatch[1].toLowerCase();
                if (!ENABLE_ALGS.has(alg)) {
                    errors.push(makeParseError(`Algoritmo username no soportado: "${alg}".`, `L${lineNumber}`));
                    continue;
                }
                statements.push({
                    domain: 'localAuthAndAaa',
                    field: 'usernameAlgorithmType',
                    isRedacted: true,
                    nonSensitiveMetadata: { algorithm: alg },
                    lineNumber,
                    parserRuleId: 'cisco-ios-username-algorithm-type'
                });
                continue;
            }

            const noLogHost = /^no\s+logging\s+host\s+(\S+)$/i.exec(trimmed);
            if (noLogHost) {
                statements.push({
                    domain: 'loggingAndNtp',
                    field: 'loggingHost',
                    negated: true,
                    nonSensitiveMetadata: { host: noLogHost[1] },
                    lineNumber,
                    parserRuleId: 'cisco-ios-no-logging-host'
                });
                continue;
            }

            const logHostMatch = /^logging\s+host\s+(\S+)(.*)$/i.exec(trimmed);
            if (logHostMatch) {
                if (loggingFirstLine === null) {
                    loggingFirstLine = lineNumber;
                }
                const entry = { host: logHostMatch[1] };
                const opts = tokenizeWords(logHostMatch[2]);
                for (let j = 0; j < opts.length; j += 2) {
                    const k = opts[j].toLowerCase();
                    const v = opts[j + 1];
                    if (!v) {
                        errors.push(makeParseError('Parámetro incompleto en "logging host".', `L${lineNumber}`));
                        break;
                    }
                    if (k === 'port' && /^\d+$/.test(v)) {
                        entry.port = Number.parseInt(v, 10);
                    } else if (k === 'facility' || k === 'vrf') {
                        entry[k] = v;
                    } else if (k === 'severity' && SYSLOG_SEVERITIES.has(v.toLowerCase())) {
                        entry.severity = v.toLowerCase();
                    }
                }
                loggingHosts.push(entry);
                continue;
            }

            if (/^no\s+logging\s+buffered$/i.test(trimmed)) {
                statements.push({
                    domain: 'loggingAndNtp',
                    field: 'loggingBuffered',
                    negated: true,
                    lineNumber,
                    parserRuleId: 'cisco-ios-no-logging-buffered'
                });
                continue;
            }

            const logBufMatch = /^logging\s+buffered(?:\s+(\d+))?(?:\s+([a-z]+))?$/i.exec(trimmed);
            if (logBufMatch) {
                const bufVal = {};
                if (logBufMatch[1] !== undefined) {
                    bufVal.size = Number.parseInt(logBufMatch[1], 10);
                }
                if (logBufMatch[2] !== undefined) {
                    const sev = logBufMatch[2].toLowerCase();
                    if (!SYSLOG_SEVERITIES.has(sev)) {
                        errors.push(makeParseError(`Severidad syslog inválida "${sev}" en logging buffered.`, `L${lineNumber}`));
                        continue;
                    }
                    bufVal.severity = sev;
                }
                statements.push({
                    domain: 'loggingAndNtp',
                    field: 'loggingBuffered',
                    value: bufVal,
                    valueType: 'raw',
                    lineNumber,
                    parserRuleId: 'cisco-ios-logging-buffered'
                });
                continue;
            }

            if (/^no\s+service\s+timestamps(?:\s+(?:log|debug))?$/i.test(trimmed)) {
                timestampsNegatedLine = lineNumber;
                continue;
            }

            const tsMatch = /^service\s+timestamps\s+(log|debug)\s+datetime\b(.*)$/i.exec(trimmed);
            if (tsMatch) {
                if (timestampsState.firstLine === null) {
                    timestampsState.firstLine = lineNumber;
                }
                timestampsState[tsMatch[1].toLowerCase()] = true;
                if (/\bshow-timezone\b/i.test(tsMatch[2])) {
                    timestampsState.showTimezone = true;
                }
                continue;
            }

            const noNtp = /^no\s+ntp\s+server\s+(\S+)$/i.exec(trimmed);
            if (noNtp) {
                ntpNegatedLine = { lineNumber, server: noNtp[1] };
                continue;
            }

            const ntpMatch = /^ntp\s+server\s+(\S+)(.*)$/i.exec(trimmed);
            if (ntpMatch) {
                if (ntpFirstLine === null) {
                    ntpFirstLine = lineNumber;
                }
                const ntpObj = { server: ntpMatch[1] };
                const words = tokenizeWords(ntpMatch[2]);
                for (let j = 0; j < words.length; j += 1) {
                    const w = words[j].toLowerCase();
                    if (w === 'prefer') {
                        ntpObj.prefer = true;
                    } else if ((w === 'version' || w === 'key') && words[j + 1] && /^\d+$/.test(words[j + 1])) {
                        ntpObj[w] = Number.parseInt(words[j + 1], 10);
                        j += 1;
                    } else if (w === 'source' && words[j + 1]) {
                        ntpObj.source = words[j + 1];
                        j += 1;
                    }
                }
                ntpEntries.push(ntpObj);
                continue;
            }

            if (/^no\s+snmp-server\s+community\b/i.test(trimmed)) {
                snmpNegatedLine = lineNumber;
                continue;
            }

            const snmpCommMatch = /^snmp-server\s+community\s+\S+(.*)$/i.exec(trimmed);
            if (snmpCommMatch) {
                if (snmpFirstLine === null) {
                    snmpFirstLine = lineNumber;
                }
                const tokens = tokenizeWords(snmpCommMatch[1]);
                let accessMode = null;
                let hasAcl = false;
                for (let j = 0; j < tokens.length; j += 1) {
                    const upper = tokens[j].toUpperCase();
                    if (upper === 'RO') {
                        accessMode = 'ro';
                    } else if (upper === 'RW') {
                        accessMode = 'rw';
                    } else if (upper === 'VIEW' || upper === 'IPV6') {
                        if (upper === 'IPV6') {
                            hasAcl = true;
                        }
                        j += 1;
                    } else {
                        hasAcl = true;
                    }
                }
                snmpCommunityMeta.push({ accessMode, hasAcl });
                continue;
            }

            const snmpUserMatch = /^snmp-server\s+user\s+\S+\s+(\S+)\s+v3(.*)$/i.exec(trimmed);
            if (snmpUserMatch) {
                if (snmpV3FirstLine === null) {
                    snmpV3FirstLine = lineNumber;
                }
                const rest = snmpUserMatch[2];
                const hasAuth = /\bauth\s+(?:md5|sha)\b/i.test(rest);
                const hasPriv = /\bpriv\s+(?:des|3des|aes\s+(?:128|192|256))\b/i.test(rest);
                snmpV3Meta.push({ group: snmpUserMatch[1], hasAuth, hasPriv });
                continue;
            }

            unrecognizedLines.push({ lineNumber, redactedText: rawLine });
        }

        // Cerrar bloque pendiente al final del archivo
        closeSubmode();

        if (loggingHosts.length > 0) {
            statements.push({
                domain: 'loggingAndNtp',
                field: 'loggingHost',
                value: loggingHosts.length === 1 ? loggingHosts[0] : loggingHosts,
                valueType: 'raw',
                lineNumber: loggingFirstLine,
                parserRuleId: 'cisco-ios-logging-host'
            });
        }

        if (timestampsNegatedLine !== null) {
            statements.push({
                domain: 'loggingAndNtp',
                field: 'serviceTimestamps',
                negated: true,
                lineNumber: timestampsNegatedLine,
                parserRuleId: 'cisco-ios-no-service-timestamps'
            });
        }
        if (timestampsState.log || timestampsState.debug) {
            statements.push({
                domain: 'loggingAndNtp',
                field: 'serviceTimestamps',
                value: {
                    log: timestampsState.log,
                    debug: timestampsState.debug,
                    showTimezone: timestampsState.showTimezone
                },
                valueType: 'raw',
                lineNumber: timestampsState.firstLine,
                parserRuleId: 'cisco-ios-service-timestamps'
            });
        }

        if (ntpNegatedLine !== null) {
            statements.push({
                domain: 'loggingAndNtp',
                field: 'ntpServer',
                negated: true,
                nonSensitiveMetadata: { server: ntpNegatedLine.server },
                lineNumber: ntpNegatedLine.lineNumber,
                parserRuleId: 'cisco-ios-no-ntp-server'
            });
        }
        if (ntpEntries.length > 0) {
            statements.push({
                domain: 'loggingAndNtp',
                field: 'ntpServer',
                value: ntpEntries,
                valueType: 'raw',
                lineNumber: ntpFirstLine,
                parserRuleId: 'cisco-ios-ntp-server'
            });
        }

        if (snmpNegatedLine !== null) {
            statements.push({
                domain: 'snmp',
                field: 'communities',
                negated: true,
                lineNumber: snmpNegatedLine,
                parserRuleId: 'cisco-ios-no-snmp-community'
            });
        }
        if (snmpCommunityMeta.length > 0) {
            const hasRw = snmpCommunityMeta.some((c) => c.accessMode === 'rw');
            const hasRoOnly = snmpCommunityMeta.every((c) => c.accessMode === 'ro');
            const allHaveAcl = snmpCommunityMeta.every((c) => c.hasAcl);
            statements.push({
                domain: 'snmp',
                field: 'communities',
                isRedacted: true,
                nonSensitiveMetadata: {
                    count: snmpCommunityMeta.length,
                    accessMode: hasRw ? 'rw' : (hasRoOnly ? 'ro' : null),
                    hasAcl: allHaveAcl
                },
                lineNumber: snmpFirstLine,
                parserRuleId: 'cisco-ios-snmp-community'
            });
        }

        if (snmpV3Meta.length > 0) {
            statements.push({
                domain: 'snmp',
                field: 'v3Users',
                isRedacted: true,
                nonSensitiveMetadata: {
                    count: snmpV3Meta.length,
                    allAuth: snmpV3Meta.every((u) => u.hasAuth),
                    allPriv: snmpV3Meta.every((u) => u.hasPriv)
                },
                lineNumber: snmpV3FirstLine,
                parserRuleId: 'cisco-ios-snmp-v3-user'
            });
        }

        if (switchportModes.length > 0) {
            statements.push({
                domain: 'interfacesAndSegmentation',
                field: 'switchportMode',
                value: switchportModes.length === 1 ? switchportModes[0] : switchportModes,
                valueType: 'raw',
                lineNumber: switchportFirstLine,
                parserRuleId: 'cisco-ios-switchport-mode'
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
