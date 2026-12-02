import { KNOWLEDGE_STATES } from '../../../core/ir/ir-schema.js';
import { deepFreeze, isRedactedTrackedValue } from '../../../core/ir/ir-value.js';
import { AUDIT_OBSERVED_STATES, AUDIT_SEVERITIES, AUDIT_STATUSES } from '../rule-registry.js';

const INSECURE_CLEARTEXT_SERVICES = new Set(['telnet', 'www', 'api']);
const WEAK_SNMP_AUTH = new Set(['md5', 'sha1']);
const STRONG_SNMP_AUTH = new Set(['sha256', 'sha384', 'sha512']);
const WEAK_SNMP_ENC = new Set(['des']);

/**
 * Conjunto inicial de reglas deterministas para MikroTik RouterOS 7.x,
 * basadas exclusivamente en capacidades documentadas en data/capabilities/mikrotik-ros-7.json.
 */
export const MIKROTIK_ROS_AUDIT_RULES = deepFreeze([
    {
        ruleId: 'MT-ROS7-MGMT-001',
        vendor: 'mikrotik',
        osFamily: 'routeros',
        domain: 'managementAccess',
        affectedField: 'managementAccess.sshStrongCrypto',
        fieldAliases: ['managementAccess.strongCrypto'],
        capabilityId: 'mgmt.ssh.strong_crypto',
        severity: AUDIT_SEVERITIES.HIGH,
        title: 'Habilitación de strong-crypto en servicio SSH',
        description: 'Verifica que "/ip/ssh set strong-crypto=yes" esté activado explícitamente, dado que el valor por defecto documentado es "no".',
        recommendation: 'Configurar "/ip/ssh set strong-crypto=yes" para exigir cifrado 192/256-bit, SHA-256 y DH 2048-bit (validando firmas heredadas según subrelease 7.x).',
        evaluate({ node }) {
            if (node.knowledgeState === KNOWLEDGE_STATES.NULL || node.value === false) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.HIGH,
                    justification: 'strong-crypto está deshabilitado ("no" o negado); permite cifrados de 128-bit, HMAC MD5/SHA-1 y grupos DH de 1024-bit.'
                };
            }
            if (node.value === true) {
                return {
                    status: AUDIT_STATUSES.PASS,
                    observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'strong-crypto=yes configurado explícitamente en /ip/ssh (detalles de firmas concretas dependen de la subrelease 7.x).'
                };
            }
            return {
                status: AUDIT_STATUSES.NOT_EVALUABLE,
                observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: 'Valor no booleano para strong-crypto en /ip/ssh.'
            };
        }
    },
    {
        ruleId: 'MT-ROS7-MGMT-002',
        vendor: 'mikrotik',
        osFamily: 'routeros',
        domain: 'managementAccess',
        affectedField: 'managementAccess.ipServices',
        fieldAliases: ['managementAccess.services'],
        capabilityId: 'mgmt.ip_services',
        severity: AUDIT_SEVERITIES.CRITICAL,
        title: 'Deshabilitación de servicios sin cifrar y restricción de origen en /ip/service',
        description: 'Detecta servicios administrativos en texto claro habilitados (telnet, www, api) o servicios activos sin prefijos IP en "address".',
        recommendation: 'Deshabilitar telnet/www/api en /ip/service y restringir los servicios necesarios (ssh, winbox, www-ssl) mediante el parámetro "address".',
        evaluate({ node }) {
            if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
                const svcs = node.nonSensitiveMetadata && Array.isArray(node.nonSensitiveMetadata.services)
                    ? node.nonSensitiveMetadata.services.map((s) => String(s).trim().toLowerCase())
                    : [];
                if (svcs.length === 0) {
                    return {
                        status: AUDIT_STATUSES.NOT_EVALUABLE,
                        observedState: AUDIT_OBSERVED_STATES.NOT_VERIFIABLE,
                        severity: AUDIT_SEVERITIES.INFORMATIONAL,
                        justification: 'Negación en /ip/service sin especificar en metadatos qué servicios fueron deshabilitados.'
                    };
                }
                const coversInsecure = ['telnet', 'www'].every((req) => svcs.includes(req));
                if (coversInsecure) {
                    return {
                        status: AUDIT_STATUSES.PASS,
                        observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                        severity: AUDIT_SEVERITIES.INFORMATIONAL,
                        justification: `Servicios inseguros en texto claro explícitamente deshabilitados (${svcs.join(', ')}).`
                    };
                }
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: `Solo consta deshabilitación parcial (${svcs.join(', ')}); el estado del resto de servicios integrados es desconocido.`
                };
            }

            const list = Array.isArray(node.value) ? node.value : [node.value];
            if (list.length === 0) {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Lista vacía en /ip/service; no se asumen estados predeterminados sin evidencia.'
                };
            }

            const insecureActive = [];
            const unrestrictedActive = [];
            let hasUnknownDisabledState = false;

            for (const svc of list) {
                if (!svc || typeof svc !== 'object' || typeof svc.name !== 'string') {
                    return {
                        status: AUDIT_STATUSES.NOT_EVALUABLE,
                        observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                        severity: AUDIT_SEVERITIES.INFORMATIONAL,
                        justification: 'Entrada malformada en /ip/service impide evaluar con certeza.'
                    };
                }
                const name = svc.name.trim().toLowerCase();
                if (typeof svc.disabled !== 'boolean') {
                    hasUnknownDisabledState = true;
                    continue;
                }
                if (svc.disabled === false) {
                    if (INSECURE_CLEARTEXT_SERVICES.has(name)) {
                        insecureActive.push(name);
                    }
                    const addrs = Array.isArray(svc.address)
                        ? svc.address
                        : (typeof svc.address === 'string' && svc.address.trim() ? [svc.address.trim()] : []);
                    const isWildcard = addrs.some((a) => a === '0.0.0.0/0' || a === '::/0');
                    if (addrs.length === 0 || isWildcard) {
                        unrestrictedActive.push(name);
                    }
                }
            }

            if (insecureActive.length > 0) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.CRITICAL,
                    justification: `Servicios administrativos sin cifrado habilitados en /ip/service: ${insecureActive.join(', ')}.`
                };
            }

            if (unrestrictedActive.length > 0) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.HIGH,
                    justification: `Servicios activos sin restricción de prefijo IP en "address": ${unrestrictedActive.join(', ')}.`
                };
            }

            if (hasUnknownDisabledState) {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Uno o más servicios de /ip/service omiten "disabled=yes|no"; no se asumen estados por defecto sin evidencia.'
                };
            }

            return {
                status: AUDIT_STATUSES.PASS,
                observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: 'Servicios evaluados sin exposición en texto claro y con prefijos "address" acotados o deshabilitados.'
            };
        }
    },
    {
        ruleId: 'MT-ROS7-AUTH-001',
        vendor: 'mikrotik',
        osFamily: 'routeros',
        domain: 'localAuthAndAaa',
        affectedField: 'localAuthAndAaa.managementAaa',
        fieldAliases: ['localAuthAndAaa.useRadius'],
        capabilityId: 'auth.management_aaa',
        severity: AUDIT_SEVERITIES.MEDIUM,
        title: 'Controles de accounting y privilegio por defecto en /user/aaa',
        description: 'Evalúa accounting AAA y evita "default-group=full" cuando RADIUS administrativo está habilitado en /user/aaa.',
        recommendation: 'Si use-radius=yes, habilitar "accounting=yes" y asignar un grupo restringido (ej. "read") en default-group.',
        evaluate({ node }) {
            if (node.knowledgeState === KNOWLEDGE_STATES.NULL || node.value === false) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.LOW,
                    justification: 'AAA centralizado (use-radius) deshabilitado; la auditoría y autenticación dependen únicamente de cuentas locales.'
                };
            }

            if (node.value === true) {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.NOT_VERIFIABLE,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'use-radius=yes sin especificar accounting ni default-group en /user/aaa.'
                };
            }

            const val = node.value;
            if (!val || typeof val !== 'object' || typeof val.useRadius !== 'boolean') {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Objeto /user/aaa incompleto o sin campo booleano useRadius.'
                };
            }

            if (!val.useRadius) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.LOW,
                    justification: 'use-radius=no en /user/aaa; autenticación administrativa centralizada desactivada.'
                };
            }

            if (typeof val.defaultGroup === 'string' && val.defaultGroup.trim().toLowerCase() === 'full') {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.HIGH,
                    justification: 'RADIUS habilitado con default-group=full; asignaría privilegios máximos por defecto ante omisión del atributo Mikrotik-Group.'
                };
            }

            if (val.accounting === false) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.MEDIUM,
                    justification: 'RADIUS habilitado en /user/aaa con accounting=no.'
                };
            }

            if (val.accounting === undefined || val.accounting === null) {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.NOT_VERIFIABLE,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'use-radius=yes sin confirmación explícita del estado de accounting.'
                };
            }

            return {
                status: AUDIT_STATUSES.PASS,
                observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: 'AAA RADIUS configurado con accounting=yes y sin default-group=full.'
            };
        }
    },
    {
        ruleId: 'MT-ROS7-LOG-001',
        vendor: 'mikrotik',
        osFamily: 'routeros',
        domain: 'loggingAndNtp',
        affectedField: 'loggingAndNtp.loggingRules',
        fieldAliases: ['loggingAndNtp.loggingHost'],
        capabilityId: 'logging.rules_and_remote_actions',
        severity: AUDIT_SEVERITIES.MEDIUM,
        title: 'Acción y reglas de logging hacia colector Syslog remoto',
        description: 'Verifica la definición desacoplada de remoteAddress en /system/logging/action y reglas activas en /system/logging.',
        recommendation: 'Configurar "/system/logging/action set remote remote=<ip>" y reglas "/system/logging add topics=... action=remote".',
        evaluate({ node }) {
            if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.MEDIUM,
                    justification: 'Logging remoto negado explícitamente.'
                };
            }

            const val = node.value;
            if (typeof val === 'string' && val.trim().length > 0) {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.NOT_VERIFIABLE,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Solo se declaró dirección remota sin evidencia de reglas /system/logging asociadas.'
                };
            }

            if (!val || typeof val !== 'object') {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Estructura de logging no reconocible para auditoría.'
                };
            }

            const hasRemote = typeof val.remoteAddress === 'string' && val.remoteAddress.trim().length > 0;
            const hasRules = Array.isArray(val.rules) && val.rules.length > 0;
            if (!hasRemote || !hasRules) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.MEDIUM,
                    justification: 'Configuración incompleta de syslog: requiere tanto remoteAddress como reglas explícitas de tópicos.'
                };
            }

            return {
                status: AUDIT_STATUSES.PASS,
                observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: 'Colector syslog remoto y reglas de tópicos configurados en /system/logging.'
            };
        }
    },
    {
        ruleId: 'MT-ROS7-TIME-001',
        vendor: 'mikrotik',
        osFamily: 'routeros',
        domain: 'loggingAndNtp',
        affectedField: 'loggingAndNtp.ntpClient',
        fieldAliases: ['loggingAndNtp.ntpServers'],
        capabilityId: 'time.ntp_client',
        severity: AUDIT_SEVERITIES.MEDIUM,
        title: 'Cliente NTP unificado de RouterOS v7 habilitado con servidores',
        description: 'Verifica que /system/ntp/client esté habilitado con al menos un servidor NTP explícito.',
        recommendation: 'Configurar "/system/ntp/client set enabled=yes mode=unicast servers=<ips>".',
        evaluate({ node }) {
            if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.MEDIUM,
                    justification: 'Cliente NTP deshabilitado explícitamente en RouterOS v7.'
                };
            }

            const val = node.value;
            if (Array.isArray(val)) {
                return val.length > 0
                    ? {
                        status: AUDIT_STATUSES.NOT_EVALUABLE,
                        observedState: AUDIT_OBSERVED_STATES.NOT_VERIFIABLE,
                        severity: AUDIT_SEVERITIES.INFORMATIONAL,
                        justification: 'Servidores NTP declarados sin confirmar si /system/ntp/client está enabled=yes.'
                    }
                    : {
                        status: AUDIT_STATUSES.FAIL,
                        observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                        severity: AUDIT_SEVERITIES.MEDIUM,
                        justification: 'Lista vacía de servidores NTP.'
                    };
            }

            if (!val || typeof val !== 'object' || typeof val.enabled !== 'boolean') {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Falta estado booleano "enabled" para /system/ntp/client.'
                };
            }

            if (!val.enabled) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.MEDIUM,
                    justification: '/system/ntp/client tiene enabled=no.'
                };
            }

            const servers = Array.isArray(val.servers) ? val.servers : (val.servers ? [val.servers] : []);
            if (servers.length === 0) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.MEDIUM,
                    justification: '/system/ntp/client habilitado sin servidores definidos.'
                };
            }

            return {
                status: AUDIT_STATUSES.PASS,
                observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: 'Cliente NTP RouterOS v7 habilitado con servidores explícitos.'
            };
        }
    },
    {
        ruleId: 'MT-ROS7-SNMP-001',
        vendor: 'mikrotik',
        osFamily: 'routeros',
        domain: 'snmp',
        affectedField: 'snmp.communities',
        fieldAliases: ['snmp.snmpService'],
        capabilityId: 'snmp.service_and_v3_communities',
        severity: AUDIT_SEVERITIES.CRITICAL,
        title: 'Seguridad SNMPv3, algoritmos y restricción de origen en /snmp/community',
        description: 'Evalúa metadatos SNMP sin exponer contraseñas redactadas, diferenciando el default IPv4 documentado (0.0.0.0/0) del comportamiento IPv6 unknown.',
        recommendation: 'Deshabilitar SNMP si no se usa o emplear security=private con SHA256+, AES, write-access=no y prefijos "addresses" acotados.',
        evaluate({ node }) {
            if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
                return {
                    status: AUDIT_STATUSES.PASS,
                    observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Servicio/comunidad SNMP explícitamente deshabilitado o negado.'
                };
            }

            const meta = node.nonSensitiveMetadata;
            if (!meta || typeof meta !== 'object') {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: isRedactedTrackedValue(node) ? AUDIT_OBSERVED_STATES.NOT_VERIFIABLE : AUDIT_OBSERVED_STATES.UNKNOWN,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Credencial/comunidad SNMP redactada sin metadatos de seguridad (security/addresses/algoritmos).'
                };
            }

            if (meta.writeAccess === true) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.CRITICAL,
                    justification: 'Comunidad SNMP configurada con write-access=yes.'
                };
            }

            const security = typeof meta.security === 'string' ? meta.security.trim().toLowerCase() : null;
            if (security === 'none' || meta.isDefaultPublic === true) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.CRITICAL,
                    justification: 'Comunidad SNMP insegura ("security=none" o comunidad predeterminada "public" sin cifrado ni autenticación).'
                };
            }

            const authAlg = typeof meta.authenticationProtocol === 'string'
                ? meta.authenticationProtocol.trim().toLowerCase()
                : null;
            const encAlg = typeof meta.encryptionProtocol === 'string'
                ? meta.encryptionProtocol.trim().toLowerCase()
                : null;

            if ((authAlg && WEAK_SNMP_AUTH.has(authAlg)) || (encAlg && WEAK_SNMP_ENC.has(encAlg))) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.HIGH,
                    justification: `Algoritmos SNMPv3 débiles declarados (auth=${authAlg || 'n/a'}, enc=${encAlg || 'n/a'}); preferir SHA256+ y AES.`
                };
            }

            const addresses = typeof meta.addresses === 'string' ? meta.addresses.trim() : null;
            const addressFamily = typeof meta.addressFamily === 'string' ? meta.addressFamily.trim().toLowerCase() : null;

            if (addresses === '0.0.0.0/0' || addresses === '::/0' || (!addresses && addressFamily === 'ipv4')) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.HIGH,
                    justification: 'Comunidad SNMP sin restricción de origen IP (0.0.0.0/0 documentado por defecto IPv4 en /snmp community).'
                };
            }

            if (!addresses && addressFamily === 'ipv6') {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Sin parámetro explícito "addresses" para IPv6; el comportamiento predeterminado IPv6 de /snmp community está marcado como "unknown" sin evidencia oficial unívoca.'
                };
            }

            if (security === 'private' && addresses && (!authAlg || STRONG_SNMP_AUTH.has(authAlg)) && encAlg === 'aes') {
                return {
                    status: AUDIT_STATUSES.PASS,
                    observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'SNMPv3 con security=private, AES, hash fuerte y prefijo "addresses" restringido.'
                };
            }

            return {
                status: AUDIT_STATUSES.NOT_EVALUABLE,
                observedState: AUDIT_OBSERVED_STATES.NOT_VERIFIABLE,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: 'Metadatos SNMP insuficientes para verificar cumplimiento completo.'
            };
        }
    },
    {
        ruleId: 'MT-ROS7-IF-001',
        vendor: 'mikrotik',
        osFamily: 'routeros',
        domain: 'interfacesAndSegmentation',
        affectedField: 'interfacesAndSegmentation.bridgeVlanFiltering',
        capabilityId: 'interfaces.bridge_vlan_filtering',
        severity: AUDIT_SEVERITIES.MEDIUM,
        title: 'Segmentación Bridge VLAN Filtering en RouterOS v7',
        description: 'Verifica que el bridge tenga vlan-filtering=yes con puertos y tabla /interface/bridge/vlan explícita.',
        recommendation: 'Configurar /interface/bridge/port y /interface/bridge/vlan antes de activar vlan-filtering=yes para evitar pérdida de acceso.',
        evaluate({ node }) {
            if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.MEDIUM,
                    justification: 'Bridge configurado con vlan-filtering=no; sin aislamiento L2 basado en tabla VLAN de bridge.'
                };
            }
            const val = node.value;
            if (!val || typeof val !== 'object' || typeof val.vlanFiltering !== 'boolean') {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Falta estado booleano explícito vlanFiltering en el bridge.'
                };
            }
            if (!val.vlanFiltering) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.MEDIUM,
                    justification: 'Bridge con vlan-filtering=no.'
                };
            }
            return {
                status: AUDIT_STATUSES.PASS,
                observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: 'Bridge VLAN Filtering habilitado (soporte funcional lógico por software en RouterOS v7; reglas dinámicas switch-CPU desde v7.16+).'
            };
        }
    },
    {
        ruleId: 'MT-ROS7-IF-002',
        vendor: 'mikrotik',
        osFamily: 'routeros',
        domain: 'interfacesAndSegmentation',
        affectedField: 'interfacesAndSegmentation.bridgeVlanHardwareOffload',
        capabilityId: 'interfaces.bridge_vlan_hardware_offload',
        severity: AUDIT_SEVERITIES.MEDIUM,
        title: 'Compatibilidad de Hardware Offload por switch chip concreto',
        description: 'Verifica que el parámetro hw=yes/no en /interface/bridge/port sea coherente con el switch chip documentado sin generalizar por familia comercial.',
        recommendation: 'Confirmar el switch chip en targetProfile.hardwareFamily; usar /interface/ethernet/switch en CRS1xx/CRS2xx/Atheros heredados en lugar de esperar HW offload simultáneo.',
        evaluate({ node, capInfo }) {
            const hwStatus = capInfo.compatibility && capInfo.compatibility.hardwareStatus;
            if (hwStatus === 'ambiguous-hardware') {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.NOT_VERIFIABLE,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'No se puede evaluar Bridge VLAN HW Offload sin identificar un switch chip concreto confirmado en targetProfile.hardwareFamily.'
                };
            }

            if (hwStatus === 'incompatible-hardware') {
                const wantsHw = node.knowledgeState === KNOWLEDGE_STATES.PRESENT && node.value && node.value.hw === true;
                if (wantsHw) {
                    return {
                        status: AUDIT_STATUSES.FAIL,
                        observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                        severity: AUDIT_SEVERITIES.HIGH,
                        justification: 'Se configuró hw=yes para Bridge VLAN Filtering en chip heredado/CRS1xx-2xx incompatible con HW offload simultáneo (debe usar /interface/ethernet/switch o filtrar en CPU).'
                    };
                }
                return {
                    status: AUDIT_STATUSES.NOT_APPLICABLE,
                    observedState: AUDIT_OBSERVED_STATES.NOT_APPLICABLE,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Hardware Offload simultáneo con Bridge VLAN Filtering no aplicable al switch chip heredado/CRS1xx-2xx declarado (conserva soporte funcional por CPU).'
                };
            }

            if (node.knowledgeState === KNOWLEDGE_STATES.NULL || (node.value && node.value.hw === false)) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.LOW,
                    justification: 'hw=no en switch chip compatible con Bridge VLAN Hardware Offload; el tráfico conmutado recaerá en la CPU.'
                };
            }

            if (node.value && node.value.hw === true) {
                return {
                    status: AUDIT_STATUSES.PASS,
                    observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Bridge VLAN Hardware Offload (hw=yes) alineado con switch chip compatible (verificar flag "H" en ejecución real).'
                };
            }

            return {
                status: AUDIT_STATUSES.NOT_EVALUABLE,
                observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: 'Estado del parámetro hw no booleano en bridge/port.'
            };
        }
    },
    {
        ruleId: 'MT-ROS7-FW-001',
        vendor: 'mikrotik',
        osFamily: 'routeros',
        domain: 'l3Filtering',
        affectedField: 'l3Filtering.firewallFilter',
        fieldAliases: ['l3Filtering.ipFirewallFilter'],
        capabilityId: 'filtering.ip_firewall_filter',
        severity: AUDIT_SEVERITIES.HIGH,
        title: 'Protección explícita drop/reject en cadena input de /ip/firewall/filter',
        description: 'Verifica la existencia de al menos una regla drop/reject en cadena "input" hacia el propio router en RouterOS v7.',
        recommendation: 'Añadir reglas permitidas en cadena "input" seguidas de una regla explícita "/ip/firewall/filter add chain=input action=drop".',
        evaluate({ node }) {
            if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.HIGH,
                    justification: 'Reglas de firewall negadas o ausentes en /ip/firewall/filter.'
                };
            }
            const list = Array.isArray(node.value) ? node.value : [node.value];
            if (list.length === 0) {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Lista vacía en /ip/firewall/filter.'
                };
            }
            const hasInputDrop = list.some((r) => {
                if (!r || typeof r !== 'object') return false;
                const chain = typeof r.chain === 'string' ? r.chain.trim().toLowerCase() : '';
                const action = typeof r.action === 'string' ? r.action.trim().toLowerCase() : '';
                return chain === 'input' && (action === 'drop' || action === 'reject');
            });

            if (!hasInputDrop) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.HIGH,
                    justification: 'No se observó ninguna regla "drop" o "reject" en la cadena "input" de /ip/firewall/filter hacia el router.'
                };
            }

            return {
                status: AUDIT_STATUSES.PASS,
                observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: 'Existe regla explícita "drop"/"reject" protegiendo la cadena "input" del router.'
            };
        }
    }
]);
