import { KNOWLEDGE_STATES } from '../../../core/ir/ir-schema.js';
import { deepFreeze, isRedactedTrackedValue } from '../../../core/ir/ir-value.js';
import { AUDIT_OBSERVED_STATES, AUDIT_SEVERITIES, AUDIT_STATUSES } from '../rule-registry.js';

const WEAK_HASH_ALGS = new Set(['md5', 'type-7', 'type7', 'plaintext', 'clear', 'none']);
const STRONG_ENABLE_ALGS = new Set(['scrypt', 'sha256']);

/**
 * Conjunto inicial de reglas deterministas para Cisco IOS 15.x,
 * basadas exclusivamente en capacidades documentadas en data/capabilities/cisco-ios-15.json.
 */
export const CISCO_IOS_AUDIT_RULES = deepFreeze([
    {
        ruleId: 'CISCO-IOS-MGMT-001',
        vendor: 'cisco',
        osFamily: 'ios',
        domain: 'managementAccess',
        affectedField: 'managementAccess.sshVersion',
        capabilityId: 'mgmt.ssh.version_enforcement',
        severity: AUDIT_SEVERITIES.HIGH,
        title: 'Restricción estricta a SSH versión 2',
        description: 'Verifica que el servidor SSH esté restringido explícitamente a versión 2 sin modo compatibilidad heredado ni negación.',
        recommendation: 'Configurar "ip domain-name <dominio>", claves RSA y "ip ssh version 2" en plataformas Cisco IOS 15.x con paquete -k9.',
        evaluate({ node, capInfo }) {
            if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.HIGH,
                    justification: 'Se observó "no ip ssh version"; el equipo puede quedar en modo compatibilidad SSH 1.99 según la subrelease 15.x.'
                };
            }

            const raw = node.value;
            const version = raw && typeof raw === 'object' ? raw.version : raw;

            if (version === 1) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.CRITICAL,
                    justification: 'Se observó "ip ssh version 1", protocolo criptográfico obsoleto e inseguro.'
                };
            }

            if (version !== 2) {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'El valor de versión SSH no coincide con un entero/objeto determinista reconocible (1 o 2).'
                };
            }

            if (capInfo.compatibility && capInfo.compatibility.cryptoStatus === 'incompatible-crypto-package') {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.HIGH,
                    justification: 'SSH v2 requiere imagen Cisco IOS con paquete criptográfico (-k9), incompatible con el licenseTier declarado.'
                };
            }

            if (capInfo.compatibility && capInfo.compatibility.cryptoStatus === 'unconfirmed-crypto-package') {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.NOT_VERIFIABLE,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Se declaró SSH v2, pero targetProfile.licenseTier no confirma explícitamente imagen con paquete criptográfico (-k9).'
                };
            }

            return {
                status: AUDIT_STATUSES.PASS,
                observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: 'Configuración explícita de "ip ssh version 2" en plataforma con paquete criptográfico confirmado.'
            };
        }
    },
    {
        ruleId: 'CISCO-IOS-MGMT-002',
        vendor: 'cisco',
        osFamily: 'ios',
        domain: 'managementAccess',
        affectedField: 'managementAccess.vtyTransportInput',
        fieldAliases: ['managementAccess.transportInput'],
        capabilityId: 'mgmt.vty.transport_input',
        severity: AUDIT_SEVERITIES.CRITICAL,
        title: 'Bloqueo de Telnet/All en líneas VTY (solo SSH o None)',
        description: 'Verifica que las líneas VTY prohíban Telnet y "all", limitando el acceso remoto administrativo a SSH o "none".',
        recommendation: 'Configurar "transport input ssh" (o "transport input none" en líneas VTY no utilizadas) dentro de "line vty".',
        evaluate({ node, capInfo }) {
            if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.HIGH,
                    justification: 'Se observó "no transport input" en VTY; los protocolos permitidos por defecto dependen de plataforma e imagen sin garantizar SSH exclusivo.'
                };
            }

            const raw = node.value;
            const list = Array.isArray(raw)
                ? raw
                : (raw && typeof raw === 'object' && Array.isArray(raw.protocols) ? raw.protocols : null);

            if (!list || list.length === 0) {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'No se dispone de lista explícita de protocolos VTY para verificar transporte administrativo.'
                };
            }

            const protos = list.map((p) => String(p).trim().toLowerCase());
            if (protos.includes('telnet') || protos.includes('all')) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.CRITICAL,
                    justification: `Las líneas VTY permiten protocolos inseguros en texto claro ("${protos.join(', ')}").`
                };
            }

            const onlySafe = protos.every((p) => p === 'ssh' || p === 'none');
            if (!onlySafe) {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.NOT_VERIFIABLE,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: `Protocolos VTY no cubiertos por evidencia documentada mínima: "${protos.join(', ')}".`
                };
            }

            if (protos.includes('ssh') && capInfo.compatibility && capInfo.compatibility.cryptoStatus === 'incompatible-crypto-package') {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.HIGH,
                    justification: 'Permitir "transport input ssh" exige paquete criptográfico (-k9), incompatible con el licenseTier declarado.'
                };
            }

            if (protos.includes('ssh') && capInfo.compatibility && capInfo.compatibility.cryptoStatus === 'unconfirmed-crypto-package') {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.NOT_VERIFIABLE,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'VTY restringido a SSH, pero falta confirmar el paquete criptográfico (-k9) en targetProfile.licenseTier.'
                };
            }

            return {
                status: AUDIT_STATUSES.PASS,
                observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: `Líneas VTY restringidas exclusivamente a "${protos.join(', ')}".`
            };
        }
    },
    {
        ruleId: 'CISCO-IOS-MGMT-003',
        vendor: 'cisco',
        osFamily: 'ios',
        domain: 'managementAccess',
        affectedField: 'managementAccess.httpEnabled',
        fieldAliases: ['managementAccess.httpServer'],
        capabilityId: 'mgmt.http_https_services',
        severity: AUDIT_SEVERITIES.CRITICAL,
        title: 'Deshabilitación de servidor HTTP en texto claro',
        description: 'Verifica que "ip http server" esté explícitamente deshabilitado para evitar administración web sin cifrado.',
        recommendation: 'Ejecutar "no ip http server" y, si se requiere gestión web, habilitar únicamente "ip http secure-server" en imagen -k9 con PKI.',
        evaluate({ node }) {
            if (node.knowledgeState === KNOWLEDGE_STATES.NULL || node.value === false) {
                return {
                    status: AUDIT_STATUSES.PASS,
                    observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Servidor HTTP administrativo sin cifrado explícitamente deshabilitado.'
                };
            }

            if (node.value === true) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.CRITICAL,
                    justification: 'Se observó "ip http server" activo; expone credenciales y sesión de administración en HTTP sin cifrar.'
                };
            }

            return {
                status: AUDIT_STATUSES.NOT_EVALUABLE,
                observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: 'Estado de "ip http server" no booleano o indeterminado.'
            };
        }
    },
    {
        ruleId: 'CISCO-IOS-AUTH-001',
        vendor: 'cisco',
        osFamily: 'ios',
        domain: 'localAuthAndAaa',
        affectedField: 'localAuthAndAaa.enableSecret',
        fieldAliases: ['localAuthAndAaa.enableAlgorithmType'],
        capabilityId: 'auth.enable_algorithm_type',
        severity: AUDIT_SEVERITIES.HIGH,
        title: 'Algoritmo criptográfico fuerte para secreto enable (>= 15.3(3)M3)',
        description: 'Evalúa metadatos no sensibles de algoritmo en "enable algorithm-type" y valida el piso mínimo de release Cisco IOS 15.3(3)M3 sin exponer secretos.',
        recommendation: 'Usar "enable algorithm-type scrypt secret <...>" (Tipo 9) o "sha256" (Tipo 8) únicamente en Cisco IOS >= 15.3(3)M3.',
        evaluate({ node, capInfo, profile }) {
            if (capInfo.compatibility && capInfo.compatibility.versionStatus === 'incompatible-version') {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.HIGH,
                    justification: `La versión objetivo "${profile.osVersion}" es anterior a Cisco IOS 15.3(3)M3; "enable algorithm-type" no está soportado en esa release.`
                };
            }

            if (capInfo.compatibility && capInfo.compatibility.versionStatus === 'ambiguous-version') {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.NOT_VERIFIABLE,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: `La versión "${profile.osVersion}" es genérica; no permite verificar el requisito específico >= 15.3(3)M3.`
                };
            }

            if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.HIGH,
                    justification: 'Se observó negación explícita ("no enable algorithm-type"); el acceso privilegiado queda sin protección verificada.'
                };
            }

            const metaAlg = node.nonSensitiveMetadata && typeof node.nonSensitiveMetadata.algorithm === 'string'
                ? node.nonSensitiveMetadata.algorithm.trim().toLowerCase()
                : (node.value && typeof node.value === 'object' && typeof node.value.algorithm === 'string'
                    ? node.value.algorithm.trim().toLowerCase()
                    : null);

            if (!metaAlg) {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: isRedactedTrackedValue(node) ? AUDIT_OBSERVED_STATES.NOT_VERIFIABLE : AUDIT_OBSERVED_STATES.UNKNOWN,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'El secreto enable está redactado o carece de metadato no sensible "algorithm" para evaluar su fortaleza criptográfica.'
                };
            }

            if (WEAK_HASH_ALGS.has(metaAlg)) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.HIGH,
                    justification: `El secreto enable declara algoritmo débil o heredado ("${metaAlg}") en lugar de scrypt/sha256.`
                };
            }

            if (STRONG_ENABLE_ALGS.has(metaAlg)) {
                return {
                    status: AUDIT_STATUSES.PASS,
                    observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: `El secreto enable utiliza algoritmo "${metaAlg}" documentado para >= 15.3(3)M3 (no reversible tras downgrade).`
                };
            }

            return {
                status: AUDIT_STATUSES.NOT_EVALUABLE,
                observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: `Algoritmo enable "${metaAlg}" no documentado en la matriz de capacidades.`
            };
        }
    },
    {
        ruleId: 'CISCO-IOS-AUTH-002',
        vendor: 'cisco',
        osFamily: 'ios',
        domain: 'localAuthAndAaa',
        affectedField: 'localAuthAndAaa.servicePasswordEncryption',
        capabilityId: 'auth.service_password_encryption',
        severity: AUDIT_SEVERITIES.LOW,
        title: 'Ofuscación de contraseñas Tipo 0 (service password-encryption)',
        description: 'Verifica la activación de "service password-encryption" como medida básica de ofuscación en configuración, reconociendo que Tipo 7 es reversible.',
        recommendation: 'Habilitar "service password-encryption" y migrar credenciales críticas a "secret" Tipo 8/9 (scrypt/sha256).',
        evaluate({ node }) {
            if (node.knowledgeState === KNOWLEDGE_STATES.NULL || node.value === false) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.LOW,
                    justification: '"service password-encryption" deshabilitado; posibles contraseñas Tipo 0 quedarían visibles en claro en la configuración.'
                };
            }
            if (node.value === true) {
                return {
                    status: AUDIT_STATUSES.PASS,
                    observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: '"service password-encryption" habilitado (ofuscación Tipo 7 reversible; no sustituye hash secret Tipo 8/9).'
                };
            }
            return {
                status: AUDIT_STATUSES.NOT_EVALUABLE,
                observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: 'Estado de "service password-encryption" indeterminado.'
            };
        }
    },
    {
        ruleId: 'CISCO-IOS-AUTH-003',
        vendor: 'cisco',
        osFamily: 'ios',
        domain: 'localAuthAndAaa',
        affectedField: 'localAuthAndAaa.aaaNewModel',
        capabilityId: 'auth.aaa_new_model',
        severity: AUDIT_SEVERITIES.MEDIUM,
        title: 'Habilitación del marco global AAA (aaa new-model)',
        description: 'Verifica si el marco AAA está habilitado explícitamente en Cisco IOS 15.x.',
        recommendation: 'Habilitar "aaa new-model" únicamente acompañado de listas de métodos AAA validadas en consola y VTY para evitar bloqueo de acceso.',
        evaluate({ node }) {
            if (node.knowledgeState === KNOWLEDGE_STATES.NULL || node.value === false) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.MEDIUM,
                    justification: '"aaa new-model" deshabilitado o negado; la política AAA centralizada no está activa.'
                };
            }
            if (node.value === true) {
                return {
                    status: AUDIT_STATUSES.PASS,
                    observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: '"aaa new-model" habilitado (requiere verificación en laboratorio de listas de métodos para prevenir bloqueos).'
                };
            }
            return {
                status: AUDIT_STATUSES.NOT_EVALUABLE,
                observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: 'Valor no booleano para "aaa new-model".'
            };
        }
    },
    {
        ruleId: 'CISCO-IOS-LOG-001',
        vendor: 'cisco',
        osFamily: 'ios',
        domain: 'loggingAndNtp',
        affectedField: 'loggingAndNtp.loggingHost',
        capabilityId: 'logging.timestamps_buffered_and_remote',
        severity: AUDIT_SEVERITIES.MEDIUM,
        title: 'Registro remoto de eventos hacia colector Syslog',
        description: 'Verifica que exista un destino explícito de syslog remoto en Cisco IOS 15.x.',
        recommendation: 'Configurar "logging host <ip|host>" junto con "service timestamps log datetime msec localtime" y "logging buffered".',
        evaluate({ node }) {
            if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.MEDIUM,
                    justification: 'Se observó "no logging host"; los eventos no se envían a un servidor Syslog remoto.'
                };
            }
            const host = typeof node.value === 'string'
                ? node.value.trim()
                : (node.value && typeof node.value === 'object' && typeof node.value.host === 'string'
                    ? node.value.host.trim()
                    : '');
            if (host.length > 0) {
                return {
                    status: AUDIT_STATUSES.PASS,
                    observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Servidor destino de syslog remoto declarado explícitamente.'
                };
            }
            return {
                status: AUDIT_STATUSES.FAIL,
                observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                severity: AUDIT_SEVERITIES.MEDIUM,
                justification: 'Destino de syslog remoto vacío o malformado.'
            };
        }
    },
    {
        ruleId: 'CISCO-IOS-TIME-001',
        vendor: 'cisco',
        osFamily: 'ios',
        domain: 'loggingAndNtp',
        affectedField: 'loggingAndNtp.ntpServer',
        capabilityId: 'time.ntp_client',
        severity: AUDIT_SEVERITIES.MEDIUM,
        title: 'Sincronización horaria mediante servidor NTP explícito',
        description: 'Verifica que exista al menos un servidor NTP configurado para correlación forense de logs y certificados.',
        recommendation: 'Configurar al menos un servidor mediante "ntp server <ip|hostname>".',
        evaluate({ node }) {
            if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.MEDIUM,
                    justification: 'Se observó "no ntp server"; sincronización NTP deshabilitada explícitamente.'
                };
            }
            const list = Array.isArray(node.value) ? node.value : [node.value];
            const valid = list.some((entry) => {
                if (typeof entry === 'string') return entry.trim().length > 0;
                if (entry && typeof entry === 'object' && typeof entry.server === 'string') {
                    return entry.server.trim().length > 0;
                }
                return false;
            });
            if (!valid) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.MEDIUM,
                    justification: 'No se definió ningún servidor NTP válido en el campo.'
                };
            }
            return {
                status: AUDIT_STATUSES.PASS,
                observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: 'Al menos un servidor NTP cliente configurado explícitamente.'
            };
        }
    },
    {
        ruleId: 'CISCO-IOS-SNMP-001',
        vendor: 'cisco',
        osFamily: 'ios',
        domain: 'snmp',
        affectedField: 'snmp.communities',
        fieldAliases: ['snmp.snmpCommunity'],
        capabilityId: 'snmp.communities_and_v3_users',
        severity: AUDIT_SEVERITIES.HIGH,
        title: 'Restricción de acceso y modo en comunidades SNMP',
        description: 'Audita metadatos no sensibles de comunidades SNMP (modo ro/rw y ACL asociada) sin exponer cadenas secretas redactadas.',
        recommendation: 'Evitar comunidades SNMPv1/v2c con permiso "rw" o sin ACL, y migrar a SNMPv3 con auth SHA y privacidad AES (-k9).',
        evaluate({ node }) {
            if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
                return {
                    status: AUDIT_STATUSES.PASS,
                    observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Comunidad SNMP explícitamente negada/eliminada.'
                };
            }

            const meta = node.nonSensitiveMetadata;
            if (!meta || typeof meta !== 'object') {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: isRedactedTrackedValue(node) ? AUDIT_OBSERVED_STATES.NOT_VERIFIABLE : AUDIT_OBSERVED_STATES.UNKNOWN,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Comunidad SNMP redactada o sin metadatos no sensibles (accessMode/hasAcl); imposible confirmar permisos ni ACL sin suposiciones.'
                };
            }

            const accessMode = typeof meta.accessMode === 'string' ? meta.accessMode.trim().toLowerCase() : null;
            if (accessMode === 'rw') {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.CRITICAL,
                    justification: 'Comunidad SNMPv1/v2c configurada con privilegio de lectura-escritura ("rw").'
                };
            }

            if (meta.hasAcl === false) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.HIGH,
                    justification: 'Comunidad SNMP configurada sin ACL restrictiva de origen.'
                };
            }

            if (accessMode === 'ro' && meta.hasAcl === true) {
                return {
                    status: AUDIT_STATUSES.PASS,
                    observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'Comunidad SNMP en modo solo lectura ("ro") con ACL asociada (se recomienda migrar a SNMPv3 authPriv).'
                };
            }

            return {
                status: AUDIT_STATUSES.NOT_EVALUABLE,
                observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: 'Metadatos SNMP insuficientes para confirmar modo de acceso y presencia de ACL.'
            };
        }
    },
    {
        ruleId: 'CISCO-IOS-IF-001',
        vendor: 'cisco',
        osFamily: 'ios',
        domain: 'interfacesAndSegmentation',
        affectedField: 'interfacesAndSegmentation.switchportMode',
        fieldAliases: ['interfacesAndSegmentation.l2SwitchportMode'],
        capabilityId: 'interfaces.l2_switchport_mode',
        severity: AUDIT_SEVERITIES.MEDIUM,
        title: 'Verificación de modo L2 switchport en interfaces aplicables',
        description: 'Evalúa la capacidad interfaces.l2_switchport_mode considerando compatibilidad física L2 y estado desconocido en IOS 15.x.',
        recommendation: 'Verificar manualmente documentación Catalyst IOS 15.x exacta antes de aplicar comandos switchport en interfaces L2.',
        evaluate() {
            return {
                status: AUDIT_STATUSES.NOT_EVALUABLE,
                observedState: AUDIT_OBSERVED_STATES.NOT_VERIFIABLE,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: 'Capacidad switchport mode marcada como desconocida para IOS 15.x en la matriz actual.'
            };
        }
    },
    {
        ruleId: 'CISCO-IOS-ACL-001',
        vendor: 'cisco',
        osFamily: 'ios',
        domain: 'l3Filtering',
        affectedField: 'l3Filtering.standardAccessList',
        fieldAliases: ['l3Filtering.ipAccessListStandard'],
        capabilityId: 'filtering.ip_access_list_standard',
        severity: AUDIT_SEVERITIES.HIGH,
        title: 'Ausencia de reglas permisivas "permit any" en ACL estándar',
        description: 'Detecta entradas "permit any" en listas de control de acceso estándar que anulan el filtrado por origen.',
        recommendation: 'Restringir las reglas "permit" únicamente a prefijos o hosts de gestión autorizados.',
        evaluate({ node }) {
            if (node.knowledgeState === KNOWLEDGE_STATES.NULL) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.MEDIUM,
                    justification: 'La ACL estándar fue negada/eliminada explícitamente ("no ip access-list standard").'
                };
            }
            const val = node.value;
            if (!val || typeof val !== 'object' || !Array.isArray(val.entries) || val.entries.length === 0) {
                return {
                    status: AUDIT_STATUSES.NOT_EVALUABLE,
                    observedState: AUDIT_OBSERVED_STATES.UNKNOWN,
                    severity: AUDIT_SEVERITIES.INFORMATIONAL,
                    justification: 'La ACL no contiene lista explícita de entradas para evaluar.'
                };
            }

            const hasPermitAny = val.entries.some((e) => e && e.action === 'permit' && e.source === 'any');
            if (hasPermitAny) {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.HIGH,
                    justification: 'La ACL estándar contiene "permit any", permitiendo cualquier dirección IP origen.'
                };
            }

            return {
                status: AUDIT_STATUSES.PASS,
                observedState: AUDIT_OBSERVED_STATES.COMPLIANT,
                severity: AUDIT_SEVERITIES.INFORMATIONAL,
                justification: 'La ACL estándar define reglas acotadas sin "permit any".'
            };
        }
    }
]);
