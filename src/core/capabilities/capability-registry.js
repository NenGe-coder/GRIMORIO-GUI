import { ERROR_CATEGORIES, createDomainError } from '../../core/common/errors.js';
import { ok, err, isErr } from '../../core/common/result.js';
import { validateScalarString } from '../../core/validators/input-validators.js';
import { deepFreeze } from '../../core/ir/ir-value.js';
import {
    validateCapabilityMatrix,
    CAPABILITY_VERIFICATION_STATES
} from './capability-loader.js';

export const CAPABILITY_REGISTRY_ERROR_CODES = Object.freeze({
    DUPLICATE_MATRIX: 'NCA_CAP_DUPLICATE_MATRIX',
    UNSUPPORTED_PLATFORM: 'NCA_CAP_UNSUPPORTED_PLATFORM',
    UNSUPPORTED_VERSION: 'NCA_CAP_UNSUPPORTED_VERSION',
    AMBIGUOUS_CAPABILITY: 'NCA_CAP_AMBIGUOUS',
    INVALID_QUERY: 'NCA_CAP_INVALID_QUERY'
});

const SUPPORTED_MIKROTIK_OFFLOAD_CHIPS = Object.freeze([
    '88E6393X',
    '88E6191X',
    '88E6190',
    'EN7523',
    'MT7621',
    'MT7531',
    'RTL8367',
    'MARVELL PRESTERA',
    'PRESTERA'
]);

const LEGACY_NON_OFFLOAD_CHIPS = Object.freeze([
    'CRS1XX',
    'CRS2XX',
    'ATHEROS',
    'AR8227',
    'AR8327',
    'QCA8337'
]);

/**
 * Mapeo determinista inicial entre rutas de campos IR (domain.field) y capabilityId.
 */
export const DEFAULT_FIELD_CAPABILITY_MAP = deepFreeze({
    'cisco::ios': {
        'managementAccess.sshVersion': 'mgmt.ssh.version_enforcement',
        'managementAccess.vtyTransportInput': 'mgmt.vty.transport_input',
        'managementAccess.transportInput': 'mgmt.vty.transport_input',
        'managementAccess.httpEnabled': 'mgmt.http_https_services',
        'managementAccess.httpServer': 'mgmt.http_https_services',
        'managementAccess.httpsEnabled': 'mgmt.http_https_services',
        'localAuthAndAaa.usernameAlgorithmType': 'auth.username_algorithm_type',
        'localAuthAndAaa.localUsers': 'auth.username_algorithm_type',
        'localAuthAndAaa.enableSecret': 'auth.enable_algorithm_type',
        'localAuthAndAaa.enableAlgorithmType': 'auth.enable_algorithm_type',
        'localAuthAndAaa.servicePasswordEncryption': 'auth.service_password_encryption',
        'localAuthAndAaa.aaaNewModel': 'auth.aaa_new_model',
        'loggingAndNtp.loggingHost': 'logging.timestamps_buffered_and_remote',
        'loggingAndNtp.loggingBuffered': 'logging.timestamps_buffered_and_remote',
        'loggingAndNtp.serviceTimestamps': 'logging.timestamps_buffered_and_remote',
        'loggingAndNtp.ntpServer': 'time.ntp_client',
        'snmp.communities': 'snmp.communities_and_v3_users',
        'snmp.v3Users': 'snmp.communities_and_v3_users',
        'snmp.snmpCommunity': 'snmp.communities_and_v3_users',
        'interfacesAndSegmentation.switchportMode': 'interfaces.l2_switchport_mode',
        'interfacesAndSegmentation.l2SwitchportMode': 'interfaces.l2_switchport_mode',
        'l3Filtering.standardAccessList': 'filtering.ip_access_list_standard',
        'l3Filtering.ipAccessListStandard': 'filtering.ip_access_list_standard'
    },
    'mikrotik::routeros': {
        'managementAccess.sshStrongCrypto': 'mgmt.ssh.strong_crypto',
        'managementAccess.strongCrypto': 'mgmt.ssh.strong_crypto',
        'managementAccess.ipServices': 'mgmt.ip_services',
        'managementAccess.services': 'mgmt.ip_services',
        'localAuthAndAaa.localUsers': 'auth.local_users_and_groups',
        'localAuthAndAaa.managementAaa': 'auth.management_aaa',
        'localAuthAndAaa.useRadius': 'auth.management_aaa',
        'loggingAndNtp.loggingRules': 'logging.rules_and_remote_actions',
        'loggingAndNtp.loggingHost': 'logging.rules_and_remote_actions',
        'loggingAndNtp.ntpClient': 'time.ntp_client',
        'loggingAndNtp.ntpServer': 'time.ntp_client',
        'loggingAndNtp.ntpServers': 'time.ntp_client',
        'snmp.communities': 'snmp.service_and_v3_communities',
        'snmp.snmpService': 'snmp.service_and_v3_communities',
        'snmp.v3Only': 'snmp.service_and_v3_communities',
        'interfacesAndSegmentation.bridgeVlanFiltering': 'interfaces.bridge_vlan_filtering',
        'interfacesAndSegmentation.bridgeVlanHardwareOffload': 'interfaces.bridge_vlan_hardware_offload',
        'l3Filtering.firewallFilter': 'filtering.ip_firewall_filter',
        'l3Filtering.ipFirewallFilter': 'filtering.ip_firewall_filter'
    }
});

function makePlatformKey(vendor, osFamily) {
    return `${String(vendor).trim().toLowerCase()}::${String(osFamily).trim().toLowerCase()}`;
}

/**
 * Parsea versiones de Cisco IOS 15.x sin generalizar trenes ni subversiones.
 * @param {string} rawVersion
 * @returns {object | null}
 */
export function parseCiscoIosVersion(rawVersion) {
    if (typeof rawVersion !== 'string') {
        return null;
    }
    const clean = rawVersion.trim();
    if (/^15\.x$/i.test(clean)) {
        return { major: 15, isWildcard: true, raw: clean };
    }
    const match = /^(\d+)\.(\d+)(?:\((\d+)\))?([A-Za-z]+)?(\d+)?$/.exec(clean);
    if (!match) {
        return null;
    }
    return {
        major: Number.parseInt(match[1], 10),
        minor: Number.parseInt(match[2], 10),
        maint: match[3] !== undefined ? Number.parseInt(match[3], 10) : 0,
        train: (match[4] || '').toUpperCase(),
        rebuild: match[5] !== undefined ? Number.parseInt(match[5], 10) : 0,
        isWildcard: false,
        raw: clean
    };
}

/**
 * Parsea versiones de MikroTik RouterOS sin extrapolar v6 ni v8.
 * @param {string} rawVersion
 * @returns {object | null}
 */
export function parseMikroTikVersion(rawVersion) {
    if (typeof rawVersion !== 'string') {
        return null;
    }
    const clean = rawVersion.trim();
    if (/^7\.x$/i.test(clean)) {
        return { major: 7, isWildcard: true, raw: clean };
    }
    const match = /^(\d+)\.(\d+)(?:\.(\d+))?(?:(?:rc|beta|alpha)\d+)?$/i.exec(clean);
    if (!match) {
        return null;
    }
    return {
        major: Number.parseInt(match[1], 10),
        minor: Number.parseInt(match[2], 10),
        patch: match[3] !== undefined ? Number.parseInt(match[3], 10) : 0,
        isWildcard: false,
        raw: clean
    };
}

function compareCiscoReleaseFloor(parsed, minMinor, minMaint, minTrainRebuild) {
    if (parsed.minor !== minMinor) {
        return parsed.minor > minMinor;
    }
    if (parsed.maint !== minMaint) {
        return parsed.maint > minMaint;
    }
    if (parsed.train === 'S' || parsed.train === 'T') {
        return minTrainRebuild === 0;
    }
    return parsed.rebuild >= minTrainRebuild;
}

/**
 * Evalúa compatibilidad de versión objetivo, paquete criptográfico y hardware para una capacidad.
 * @param {object} params
 * @returns {Readonly<object>}
 */
export function evaluateCapabilityCompatibility({
    vendor,
    osFamily,
    osVersion,
    hardwareFamily = null,
    licenseTier = null,
    capability
}) {
    const v = String(vendor).trim().toLowerCase();
    const os = String(osFamily).trim().toLowerCase();
    const ver = String(osVersion).trim();
    const reasons = [];
    let versionStatus = 'compatible';
    let hardwareStatus = 'compatible';
    let cryptoStatus = 'compatible';

    if (v === 'cisco' && os === 'ios') {
        const parsed = parseCiscoIosVersion(ver);
        if (!parsed || parsed.major !== 15) {
            return deepFreeze({
                compatible: false,
                versionStatus: 'incompatible-version',
                hardwareStatus: 'not-evaluated',
                cryptoStatus: 'not-evaluated',
                validatedForTargetVersion: false,
                reasons: [`Versión "${ver}" fuera del alcance objetivo Cisco IOS 15.x.`]
            });
        }

        if (capability.capabilityId === 'auth.username_algorithm_type') {
            if (parsed.isWildcard) {
                versionStatus = 'ambiguous-version';
                reasons.push('username algorithm-type requiere >= 15.3(3)M; "15.x" es ambiguo.');
            } else if (!compareCiscoReleaseFloor(parsed, 3, 3, 0)) {
                versionStatus = 'incompatible-version';
                reasons.push(`"${ver}" es anterior a Cisco IOS 15.3(3)M.`);
            }
        } else if (capability.capabilityId === 'auth.enable_algorithm_type') {
            if (parsed.isWildcard) {
                versionStatus = 'ambiguous-version';
                reasons.push('enable algorithm-type requiere >= 15.3(3)M3; "15.x" es ambiguo.');
            } else if (!compareCiscoReleaseFloor(parsed, 3, 3, 3)) {
                versionStatus = 'incompatible-version';
                reasons.push(`"${ver}" no cumple el requisito >= 15.3(3)M3.`);
            }
        }

        const requiresK9 = Array.isArray(capability.cryptoPackageRequirements) &&
            capability.cryptoPackageRequirements.some((r) => /-k9\b/i.test(r) && /requiere|exige/i.test(r));
        if (requiresK9) {
            if (typeof licenseTier === 'string' && /(npe|no-k9|non-crypto)/i.test(licenseTier)) {
                cryptoStatus = 'incompatible-crypto-package';
                reasons.push(`La capacidad requiere paquete -k9 incompatible con licenseTier "${licenseTier}".`);
            } else if (!licenseTier || typeof licenseTier !== 'string' || !/-k9|k9|crypto/i.test(licenseTier)) {
                cryptoStatus = 'unconfirmed-crypto-package';
                reasons.push('Requiere confirmación explícita de paquete criptográfico (-k9) en targetProfile.licenseTier.');
            }
        }

        if (capability.capabilityId === 'interfaces.l2_switchport_mode') {
            if (typeof hardwareFamily === 'string' && /(l3-only|router-l3|isr-native-l3)/i.test(hardwareFamily)) {
                hardwareStatus = 'incompatible-hardware';
                reasons.push('switchport mode no es aplicable a interfaces L3 nativas de router.');
            } else if (!hardwareFamily) {
                hardwareStatus = 'ambiguous-hardware';
                reasons.push('Requiere hardware L2 Catalyst/switchport explícito y evidencia IOS 15.x.');
            }
        }
    } else if (v === 'mikrotik' && os === 'routeros') {
        const parsed = parseMikroTikVersion(ver);
        if (!parsed || parsed.major !== 7) {
            return deepFreeze({
                compatible: false,
                versionStatus: 'incompatible-version',
                hardwareStatus: 'not-evaluated',
                cryptoStatus: 'not-evaluated',
                validatedForTargetVersion: false,
                reasons: [`Versión "${ver}" fuera del alcance objetivo MikroTik RouterOS 7.x.`]
            });
        }

        if (capability.capabilityId === 'interfaces.bridge_vlan_hardware_offload') {
            if (typeof hardwareFamily !== 'string' || hardwareFamily.trim().length === 0) {
                hardwareStatus = 'ambiguous-hardware';
                reasons.push('Hardware Offload requiere switch chip concreto en targetProfile.hardwareFamily.');
            } else {
                const upperHw = hardwareFamily.trim().toUpperCase();
                const isLegacy = LEGACY_NON_OFFLOAD_CHIPS.some((c) => upperHw.includes(c));
                const isSupportedChip = SUPPORTED_MIKROTIK_OFFLOAD_CHIPS.some((c) => upperHw.includes(c));
                if (isLegacy) {
                    hardwareStatus = 'incompatible-hardware';
                    reasons.push('Chip heredado/CRS1xx-2xx no soporta HW Offload simultáneo con bridge vlan-filtering=yes.');
                } else if (!isSupportedChip) {
                    hardwareStatus = 'ambiguous-hardware';
                    reasons.push(`Switch chip "${hardwareFamily}" sin compatibilidad confirmada para Bridge VLAN HW Offload.`);
                }
            }
        }
    }

    const validatedForTargetVersion = Boolean(
        capability.normalizedStatus === CAPABILITY_VERIFICATION_STATES.VERIFIED &&
        capability.hasValidEvidence &&
        typeof capability.validatedVersion === 'string' &&
        (
            capability.validatedVersion.trim().toLowerCase() === ver.toLowerCase() ||
            capability.validatedVersion.trim().toLowerCase() === `${ver.split('.')[0].toLowerCase()}.x`
        )
    );

    const compatible =
        versionStatus === 'compatible' &&
        hardwareStatus === 'compatible' &&
        cryptoStatus !== 'incompatible-crypto-package';

    return deepFreeze({
        compatible,
        versionStatus,
        hardwareStatus,
        cryptoStatus,
        validatedForTargetVersion,
        reasons
    });
}

/**
 * Valida que la versión objetivo pertenezca al alcance mayor permitido del fabricante/SO.
 * @param {string} vendor
 * @param {string} osFamily
 * @param {string} osVersion
 * @returns {boolean}
 */
export function isTargetVersionInPlatformScope(vendor, osFamily, osVersion) {
    const v = String(vendor).trim().toLowerCase();
    const os = String(osFamily).trim().toLowerCase();
    if (v === 'cisco' && os === 'ios') {
        const parsed = parseCiscoIosVersion(osVersion);
        return Boolean(parsed && parsed.major === 15);
    }
    if (v === 'mikrotik' && os === 'routeros') {
        const parsed = parseMikroTikVersion(osVersion);
        return Boolean(parsed && parsed.major === 7);
    }
    return false;
}

/**
 * Crea un registro determinista de capacidades validadas por plataforma.
 */
export function createCapabilityRegistry() {
    const matricesByPlatform = new Map();

    return Object.freeze({
        /**
         * Registra una matriz validada por CapabilityLoader sin promover estados no verificados.
         * @param {unknown} rawOrValidatedMatrix
         * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
         */
        registerMatrix(rawOrValidatedMatrix) {
            const validRes = validateCapabilityMatrix(rawOrValidatedMatrix, {
                sourceLabel: rawOrValidatedMatrix && rawOrValidatedMatrix.sourceLabel
                    ? rawOrValidatedMatrix.sourceLabel
                    : 'registryMatrix'
            });
            if (isErr(validRes)) {
                return validRes;
            }

            const matrix = validRes.value;
            const platformKey = makePlatformKey(matrix.vendor, matrix.osFamily);
            if (matricesByPlatform.has(platformKey)) {
                return err(
                    createDomainError({
                        code: CAPABILITY_REGISTRY_ERROR_CODES.DUPLICATE_MATRIX,
                        category: ERROR_CATEGORIES.CAPABILITY,
                        message: `Ya existe una matriz registrada para ${matrix.vendor}/${matrix.osFamily}.`,
                        path: platformKey
                    })
                );
            }

            const byId = new Map();
            for (const cap of matrix.capabilities) {
                byId.set(cap.capabilityId, cap);
            }

            matricesByPlatform.set(platformKey, { matrix, byId });
            return ok(
                deepFreeze({
                    platformKey,
                    vendor: matrix.vendor,
                    osFamily: matrix.osFamily,
                    totalCapabilities: matrix.stats.total,
                    verifiedCount: matrix.stats.verifiedCount
                })
            );
        },

        /**
         * Lista los perfiles de fabricante/SO registrados.
         * @returns {readonly object[]}
         */
        listVendorProfiles() {
            return deepFreeze(
                Array.from(matricesByPlatform.entries()).map(([platformKey, entry]) => ({
                    platformKey,
                    vendor: entry.matrix.vendor,
                    osFamily: entry.matrix.osFamily,
                    targetVersionScope: entry.matrix.targetVersionScope,
                    profileStatus: entry.matrix.profileStatus,
                    stats: entry.matrix.stats
                }))
            );
        },

        /**
         * Obtiene una capacidad exacta por plataforma e identificador.
         * @param {object} params
         * @returns {{ ok: true, value: object | null } | { ok: false, errors: readonly object[] }}
         */
        getCapabilityById({ vendor, osFamily, capabilityId } = {}) {
            const vCheck = validateScalarString(vendor, { path: 'query.vendor' });
            const osCheck = validateScalarString(osFamily, { path: 'query.osFamily' });
            const idCheck = validateScalarString(capabilityId, { path: 'query.capabilityId' });
            if (isErr(vCheck) || isErr(osCheck) || isErr(idCheck)) {
                return err(
                    createDomainError({
                        code: CAPABILITY_REGISTRY_ERROR_CODES.INVALID_QUERY,
                        category: ERROR_CATEGORIES.CAPABILITY,
                        message: 'vendor, osFamily y capabilityId son obligatorios para consultar.',
                        path: 'query'
                    })
                );
            }

            const platformKey = makePlatformKey(vendor, osFamily);
            const entry = matricesByPlatform.get(platformKey);
            if (!entry) {
                return err(
                    createDomainError({
                        code: CAPABILITY_REGISTRY_ERROR_CODES.UNSUPPORTED_PLATFORM,
                        category: ERROR_CATEGORIES.CAPABILITY,
                        message: `No existe matriz registrada para ${vendor}/${osFamily}.`,
                        path: 'targetProfile'
                    })
                );
            }

            return ok(entry.byId.get(capabilityId.trim()) || null);
        },

        /**
         * Consulta capacidades por fabricante, SO, versión, dominio o campo.
         * @param {object} query
         * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
         */
        queryCapabilities(query = {}) {
            if (!query || typeof query !== 'object' || Array.isArray(query)) {
                return err(
                    createDomainError({
                        code: CAPABILITY_REGISTRY_ERROR_CODES.INVALID_QUERY,
                        category: ERROR_CATEGORIES.CAPABILITY,
                        message: 'La consulta al registro de capacidades debe ser un objeto válido.',
                        path: 'query'
                    })
                );
            }

            const vCheck = validateScalarString(query.vendor, { path: 'query.vendor' });
            const osCheck = validateScalarString(query.osFamily, { path: 'query.osFamily' });
            const verCheck = validateScalarString(query.osVersion, { path: 'query.osVersion' });
            if (isErr(vCheck) || isErr(osCheck) || isErr(verCheck)) {
                const errs = [];
                if (isErr(vCheck)) errs.push(...vCheck.errors);
                if (isErr(osCheck)) errs.push(...osCheck.errors);
                if (isErr(verCheck)) errs.push(...verCheck.errors);
                return err(errs);
            }

            const platformKey = makePlatformKey(query.vendor, query.osFamily);
            const platformEntry = matricesByPlatform.get(platformKey);
            if (!platformEntry) {
                return err(
                    createDomainError({
                        code: CAPABILITY_REGISTRY_ERROR_CODES.UNSUPPORTED_PLATFORM,
                        category: ERROR_CATEGORIES.CAPABILITY,
                        message: `Plataforma no registrada: ${query.vendor}/${query.osFamily}.`,
                        path: 'query.targetProfile'
                    })
                );
            }

            if (!isTargetVersionInPlatformScope(query.vendor, query.osFamily, query.osVersion)) {
                return err(
                    createDomainError({
                        code: CAPABILITY_REGISTRY_ERROR_CODES.UNSUPPORTED_VERSION,
                        category: ERROR_CATEGORIES.CAPABILITY,
                        message: `Versión objetivo "${query.osVersion}" incompatible con ${query.vendor}/${query.osFamily}.`,
                        path: 'query.osVersion'
                    })
                );
            }

            let targetCapId = query.capabilityId ? String(query.capabilityId).trim() : null;
            if (!targetCapId && query.domain && query.field) {
                const mapSource = (query.fieldCapabilityMap && query.fieldCapabilityMap[platformKey])
                    || DEFAULT_FIELD_CAPABILITY_MAP[platformKey]
                    || {};
                const route = `${String(query.domain).trim()}.${String(query.field).trim()}`;
                const mapped = mapSource[route];
                if (Array.isArray(mapped)) {
                    return err(
                        createDomainError({
                            code: CAPABILITY_REGISTRY_ERROR_CODES.AMBIGUOUS_CAPABILITY,
                            category: ERROR_CATEGORIES.CAPABILITY,
                            message: `El campo "${route}" tiene múltiples capacidades ambiguas (${mapped.join(', ')}).`,
                            path: route
                        })
                    );
                }
                if (typeof mapped === 'string') {
                    targetCapId = mapped;
                } else {
                    return ok(
                        deepFreeze({
                            platformKey,
                            osVersion: query.osVersion.trim(),
                            matches: [],
                            summary: { total: 0, verified: 0, provisional: 0, unknown: 0 }
                        })
                    );
                }
            }

            const domainFilter = query.domain ? String(query.domain).trim() : null;
            const matches = [];
            let verified = 0;
            let provisional = 0;
            let unknown = 0;

            for (const cap of platformEntry.matrix.capabilities) {
                if (domainFilter && cap.domain !== domainFilter) {
                    continue;
                }
                if (targetCapId && cap.capabilityId !== targetCapId) {
                    continue;
                }

                const compat = evaluateCapabilityCompatibility({
                    vendor: query.vendor,
                    osFamily: query.osFamily,
                    osVersion: query.osVersion,
                    hardwareFamily: query.hardwareFamily ?? null,
                    licenseTier: query.licenseTier ?? null,
                    capability: cap
                });

                if (cap.normalizedStatus === CAPABILITY_VERIFICATION_STATES.VERIFIED) {
                    verified += 1;
                } else if (cap.normalizedStatus === CAPABILITY_VERIFICATION_STATES.PROVISIONAL) {
                    provisional += 1;
                } else {
                    unknown += 1;
                }

                matches.push({
                    capability: cap,
                    compatibility: compat
                });
            }

            return ok(
                deepFreeze({
                    platformKey,
                    osVersion: query.osVersion.trim(),
                    matches,
                    summary: {
                        total: matches.length,
                        verified,
                        provisional,
                        unknown
                    }
                })
            );
        },

        /**
         * Resuelve la capacidad aplicable a un campo concreto del IR, detectando ambigüedad o ausencia.
         * @param {object} params
         * @returns {{ ok: true, value: Readonly<object> } | { ok: false, errors: readonly object[] }}
         */
        resolveFieldCapability({
            vendor,
            osFamily,
            osVersion,
            domain,
            field,
            hardwareFamily = null,
            licenseTier = null,
            fieldCapabilityMap = null
        } = {}) {
            const domainCheck = validateScalarString(domain, { path: 'domain' });
            const fieldCheck = validateScalarString(field, { path: 'field' });
            if (isErr(domainCheck) || isErr(fieldCheck)) {
                return err(
                    createDomainError({
                        code: CAPABILITY_REGISTRY_ERROR_CODES.INVALID_QUERY,
                        category: ERROR_CATEGORIES.CAPABILITY,
                        message: 'domain y field válidos son obligatorios para resolver capacidad.',
                        path: 'fieldLookup'
                    })
                );
            }

            const queryRes = this.queryCapabilities({
                vendor,
                osFamily,
                osVersion,
                domain,
                field,
                hardwareFamily,
                licenseTier,
                fieldCapabilityMap
            });
            if (isErr(queryRes)) {
                return queryRes;
            }

            if (queryRes.value.matches.length > 1) {
                return err(
                    createDomainError({
                        code: CAPABILITY_REGISTRY_ERROR_CODES.AMBIGUOUS_CAPABILITY,
                        category: ERROR_CATEGORIES.CAPABILITY,
                        message: `Resolución ambigua para "${domain}.${field}".`,
                        path: `${domain}.${field}`
                    })
                );
            }

            if (queryRes.value.matches.length === 0) {
                return ok(
                    deepFreeze({
                        found: false,
                        reason: 'unmapped-or-missing-capability',
                        capability: null,
                        compatibility: null
                    })
                );
            }

            const matched = queryRes.value.matches[0];
            return ok(
                deepFreeze({
                    found: true,
                    reason: null,
                    capability: matched.capability,
                    compatibility: matched.compatibility
                })
            );
        }
    });
}
