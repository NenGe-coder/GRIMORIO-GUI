import { describe, it, assert, assertEqual } from '../test-harness.js';
import {
    APPLICABILITY_STATES,
    COMPLETENESS_STATES,
    SUPPORTED_VENDORS
} from '../../src/core/ir/ir-schema.js';
import {
    createProvenance,
    createPresentValue,
    createNullValue,
    createUnknownValue,
    createRedactedValue,
    createIrDocument
} from '../../src/core/ir/ir-value.js';
import { createCapabilityRegistry } from '../../src/core/capabilities/capability-registry.js';
import {
    AUDIT_DIAGNOSTIC_KINDS,
    AUDIT_OBSERVED_STATES,
    AUDIT_SEVERITIES,
    AUDIT_STATUSES,
    RULE_REGISTRY_ERROR_CODES,
    createRuleRegistry,
    validateAuditRule
} from '../../src/core/audit/rule-registry.js';
import { evaluateRulesOnIr } from '../../src/core/audit/rule-engine.js';
import { CISCO_IOS_AUDIT_RULES } from '../../src/core/audit/rules/cisco-ios-rules.js';
import { MIKROTIK_ROS_AUDIT_RULES } from '../../src/core/audit/rules/mikrotik-ros-rules.js';

function createSyntheticRegistry({ verificationStatus = 'verified', validatedVersion = '15.x' } = {}) {
    const registry = createCapabilityRegistry();
    const isVerified = verificationStatus === 'verified';

    const ciscoRef = {
        publisher: 'Cisco Systems',
        officialUrl: 'https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/s1/sec-s1-cr-book/sec-s1-cr-i3.html',
        documentTitle: 'Synthetic Audit Fixture Cisco',
        sectionOrCommand: 'test-only',
        applicableVersion: 'Cisco IOS 15.5(1)S',
        sourceVerification: 'direct-url-observed-in-search'
    };

    const mkCisco = (capabilityId, domain, extra = {}) => ({
        capabilityId,
        domain,
        featureName: capabilityId,
        introducedIn: '15.x',
        documentedVersionScope: 'Cisco IOS 15.x',
        validatedVersion: isVerified && capabilityId !== 'interfaces.l2_switchport_mode' ? validatedVersion : null,
        osVersionConstraint: '15.x',
        hardwareFamily: 'Catalyst-L2',
        releaseConstraints: ['Fixture sintético exclusivo de pruebas Fase 4'],
        cryptoPackageRequirements: capabilityId === 'mgmt.ssh.version_enforcement' || capabilityId === 'mgmt.vty.transport_input'
            ? ['Requiere paquete -k9']
            : ['Ninguna'],
        compatibility: 'test-only',
        documentedSyntax: ['synthetic'],
        commandMode: 'global (config#)',
        docReferences: [ciscoRef],
        testFixtureIds: isVerified ? ['phase4-synthetic-cisco'] : [],
        verificationStatus: capabilityId === 'interfaces.l2_switchport_mode' ? 'desconocido' : verificationStatus,
        ...extra
    });

    const ciscoRegRes = registry.registerMatrix({
        matrixSchemaVersion: '1.2.0',
        vendor: 'cisco',
        osFamily: 'ios',
        targetVersionScope: '15.x',
        profileStatus: 'provisional',
        capabilities: [
            mkCisco('mgmt.ssh.version_enforcement', 'managementAccess'),
            mkCisco('mgmt.vty.transport_input', 'managementAccess'),
            mkCisco('mgmt.http_https_services', 'managementAccess'),
            mkCisco('auth.enable_algorithm_type', 'localAuthAndAaa'),
            mkCisco('auth.service_password_encryption', 'localAuthAndAaa'),
            mkCisco('auth.aaa_new_model', 'localAuthAndAaa'),
            mkCisco('logging.timestamps_buffered_and_remote', 'loggingAndNtp'),
            mkCisco('time.ntp_client', 'loggingAndNtp'),
            mkCisco('snmp.communities_and_v3_users', 'snmp'),
            mkCisco('interfaces.l2_switchport_mode', 'interfacesAndSegmentation'),
            mkCisco('filtering.ip_access_list_standard', 'l3Filtering')
        ]
    });
    assertEqual(ciscoRegRes.ok, true, 'createSyntheticRegistry cisco');

    const mtRef = {
        publisher: 'MikroTik',
        officialUrl: 'https://help.mikrotik.com/docs/spaces/ROS/pages/3284999/SSH',
        documentTitle: 'Synthetic Audit Fixture MikroTik',
        sectionOrCommand: 'test-only',
        applicableVersion: 'RouterOS 7.16',
        sourceVerification: 'direct-url-observed-in-search'
    };

    const mkMt = (capabilityId, domain) => ({
        capabilityId,
        domain,
        featureName: capabilityId,
        introducedIn: 'RouterOS v7',
        documentedVersionScope: 'RouterOS 7.16',
        validatedVersion: isVerified ? '7.16' : null,
        osVersionConstraint: '7.x',
        hardwareFamily: '88E6393X',
        releaseConstraints: ['Fixture sintético exclusivo de pruebas Fase 4'],
        cryptoPackageRequirements: ['Ninguna'],
        compatibility: 'test-only',
        documentedSyntax: ['synthetic'],
        commandMenu: '/test',
        docReferences: [mtRef],
        testFixtureIds: isVerified ? ['phase4-synthetic-mikrotik'] : [],
        verificationStatus
    });

    const mtRegRes = registry.registerMatrix({
        matrixSchemaVersion: '1.2.0',
        vendor: 'mikrotik',
        osFamily: 'routeros',
        targetVersionScope: '7.x',
        profileStatus: isVerified ? 'verified' : 'provisional',
        capabilities: [
            mkMt('mgmt.ssh.strong_crypto', 'managementAccess'),
            mkMt('mgmt.ip_services', 'managementAccess'),
            mkMt('auth.management_aaa', 'localAuthAndAaa'),
            mkMt('logging.rules_and_remote_actions', 'loggingAndNtp'),
            mkMt('time.ntp_client', 'loggingAndNtp'),
            mkMt('snmp.service_and_v3_communities', 'snmp'),
            mkMt('interfaces.bridge_vlan_filtering', 'interfacesAndSegmentation'),
            mkMt('interfaces.bridge_vlan_hardware_offload', 'interfacesAndSegmentation'),
            mkMt('filtering.ip_firewall_filter', 'l3Filtering')
        ]
    });
    assertEqual(mtRegRes.ok, true, 'createSyntheticRegistry mikrotik');

    return registry;
}

describe('RuleRegistry y reglas iniciales Cisco/MikroTik (Fase 4)', () => {
    it('valida reglas, rechaza duplicados, severidades inválidas y plataformas sin soporte', () => {
        const invalidRes = validateAuditRule({ ruleId: '', vendor: 'juniper', severity: 'fatal' });
        assertEqual(invalidRes.ok, false);
        assertEqual(invalidRes.errors[0].code, RULE_REGISTRY_ERROR_CODES.INVALID_RULE);

        const reg = createRuleRegistry();
        assertEqual(reg.registerMany(CISCO_IOS_AUDIT_RULES).ok, true);
        assertEqual(reg.registerMany(MIKROTIK_ROS_AUDIT_RULES).ok, true);

        const dupRes = reg.register(CISCO_IOS_AUDIT_RULES[0]);
        assertEqual(dupRes.ok, false);
        assertEqual(dupRes.errors[0].code, RULE_REGISTRY_ERROR_CODES.DUPLICATE_RULE);

        const unsupRes = reg.getRulesForPlatform('arista', 'eos');
        assertEqual(unsupRes.ok, false);
        assertEqual(unsupRes.errors[0].code, RULE_REGISTRY_ERROR_CODES.UNSUPPORTED_PLATFORM);
    });

    it('evalúa reglas Cisco IOS cubriendo pass, fail (critical/high/medium/low), unknown, not-applicable y floor 15.3(3)M3', () => {
        const reg = createRuleRegistry();
        reg.registerMany(CISCO_IOS_AUDIT_RULES);
        const capReg = createSyntheticRegistry({ verificationStatus: 'verified' });
        const prov = createProvenance({ sourceType: 'builder-field', sourceRef: 'c-audit' });
        const provNull = createProvenance({ sourceType: 'builder-field', sourceRef: 'c-null', negationObserved: true });

        const irNonCompliant = createIrDocument({
            irId: 'cisco-audit-noncomp',
            createdAt: '2026-12-02T01:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.CISCO,
                osFamily: 'ios',
                osVersion: '15.3(3)M',
                hardwareFamily: 'router-l3',
                licenseTier: 'universalk9'
            },
            applicabilityByDomain: {
                l3Filtering: APPLICABILITY_STATES.NOT_APPLICABLE
            },
            sections: {
                managementAccess: {
                    sshVersion: createPresentValue(1, prov),
                    vtyTransportInput: createPresentValue({ firstLine: 0, lastLine: 4, protocols: ['telnet', 'ssh'] }, prov),
                    httpEnabled: createPresentValue(true, prov)
                },
                localAuthAndAaa: {
                    enableSecret: createRedactedValue(prov, { algorithm: 'scrypt' }),
                    servicePasswordEncryption: createNullValue(provNull),
                    aaaNewModel: createUnknownValue(prov)
                },
                loggingAndNtp: {
                    loggingHost: createPresentValue('192.0.2.10', prov),
                    ntpServer: createNullValue(provNull)
                },
                snmp: {
                    communities: createRedactedValue(prov, { accessMode: 'rw', hasAcl: false })
                },
                interfacesAndSegmentation: {
                    switchportMode: createPresentValue('access', prov)
                }
            }
        });

        const res = evaluateRulesOnIr({
            irDocument: irNonCompliant,
            ruleRegistry: reg,
            capabilityRegistry: capReg
        });
        assertEqual(res.ok, true);

        const byId = new Map(res.value.map((f) => [f.ruleId, f]));

        // SSH v1 -> CRITICAL fail
        assertEqual(byId.get('CISCO-IOS-MGMT-001').status, AUDIT_STATUSES.FAIL, 'CISCO-IOS-MGMT-001.status');
        assertEqual(byId.get('CISCO-IOS-MGMT-001').severity, AUDIT_SEVERITIES.CRITICAL, 'CISCO-IOS-MGMT-001.severity');
        assertEqual(byId.get('CISCO-IOS-MGMT-001').diagnosticKind, AUDIT_DIAGNOSTIC_KINDS.CONFIRMED_ERROR, 'CISCO-IOS-MGMT-001.diag');

        // VTY telnet -> CRITICAL fail
        assertEqual(byId.get('CISCO-IOS-MGMT-002').status, AUDIT_STATUSES.FAIL, 'CISCO-IOS-MGMT-002.status');
        assertEqual(byId.get('CISCO-IOS-MGMT-002').severity, AUDIT_SEVERITIES.CRITICAL, 'CISCO-IOS-MGMT-002.severity');

        // HTTP server enabled -> CRITICAL fail
        assertEqual(byId.get('CISCO-IOS-MGMT-003').status, AUDIT_STATUSES.FAIL, 'CISCO-IOS-MGMT-003.status');
        assertEqual(byId.get('CISCO-IOS-MGMT-003').severity, AUDIT_SEVERITIES.CRITICAL, 'CISCO-IOS-MGMT-003.severity');

        // enable algorithm-type on 15.3(3)M (< 15.3(3)M3) -> HIGH fail
        assertEqual(
            byId.get('CISCO-IOS-AUTH-001').status,
            AUDIT_STATUSES.FAIL,
            `CISCO-IOS-AUTH-001.status (${byId.get('CISCO-IOS-AUTH-001').justification})`
        );
        assertEqual(byId.get('CISCO-IOS-AUTH-001').severity, AUDIT_SEVERITIES.HIGH, 'CISCO-IOS-AUTH-001.severity');

        // service password-encryption negated -> LOW fail
        assertEqual(byId.get('CISCO-IOS-AUTH-002').status, AUDIT_STATUSES.FAIL, 'CISCO-IOS-AUTH-002.status');
        assertEqual(byId.get('CISCO-IOS-AUTH-002').severity, AUDIT_SEVERITIES.LOW, 'CISCO-IOS-AUTH-002.severity');
        assertEqual(byId.get('CISCO-IOS-AUTH-002').diagnosticKind, AUDIT_DIAGNOSTIC_KINDS.WARNING, 'CISCO-IOS-AUTH-002.diag');

        // aaaNewModel unknown -> NEVER pass, must be not-evaluable / unknown
        assertEqual(byId.get('CISCO-IOS-AUTH-003').status, AUDIT_STATUSES.NOT_EVALUABLE, 'CISCO-IOS-AUTH-003.status');
        assertEqual(byId.get('CISCO-IOS-AUTH-003').observedState, AUDIT_OBSERVED_STATES.UNKNOWN, 'CISCO-IOS-AUTH-003.obs');

        // loggingHost compliant + verified capability -> PASS (informational)
        assertEqual(byId.get('CISCO-IOS-LOG-001').status, AUDIT_STATUSES.PASS, 'CISCO-IOS-LOG-001.status');
        assertEqual(byId.get('CISCO-IOS-LOG-001').severity, AUDIT_SEVERITIES.INFORMATIONAL, 'CISCO-IOS-LOG-001.severity');
        assertEqual(byId.get('CISCO-IOS-LOG-001').capabilityVerified, true, 'CISCO-IOS-LOG-001.capVer');

        // ntpServer negated -> MEDIUM fail
        assertEqual(byId.get('CISCO-IOS-TIME-001').status, AUDIT_STATUSES.FAIL, 'CISCO-IOS-TIME-001.status');
        assertEqual(byId.get('CISCO-IOS-TIME-001').severity, AUDIT_SEVERITIES.MEDIUM, 'CISCO-IOS-TIME-001.severity');

        // SNMP rw -> CRITICAL fail
        assertEqual(byId.get('CISCO-IOS-SNMP-001').status, AUDIT_STATUSES.FAIL, 'CISCO-IOS-SNMP-001.status');
        assertEqual(byId.get('CISCO-IOS-SNMP-001').severity, AUDIT_SEVERITIES.CRITICAL, 'CISCO-IOS-SNMP-001.severity');

        // switchportMode on router-l3 with unknown capability -> NOT_APPLICABLE
        assertEqual(byId.get('CISCO-IOS-IF-001').status, AUDIT_STATUSES.NOT_APPLICABLE, 'CISCO-IOS-IF-001.status');

        // l3Filtering declared not-applicable -> NOT_APPLICABLE
        assertEqual(byId.get('CISCO-IOS-ACL-001').status, AUDIT_STATUSES.NOT_APPLICABLE, 'CISCO-IOS-ACL-001.status');
    });

    it('detecta contradicciones entre alias en IR Cisco y respeta bloqueo provisional cuando falta evidencia', () => {
        const reg = createRuleRegistry();
        reg.registerMany(CISCO_IOS_AUDIT_RULES);
        const provCapReg = createSyntheticRegistry({ verificationStatus: 'provisional' });
        const prov = createProvenance({ sourceType: 'builder-field', sourceRef: 'c-prov' });

        const irWithAliasContradiction = createIrDocument({
            irId: 'cisco-alias-contradiction',
            createdAt: '2026-12-02T01:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.CISCO,
                osFamily: 'ios',
                osVersion: '15.5(1)S',
                licenseTier: 'universalk9'
            },
            sections: {
                managementAccess: {
                    sshVersion: createPresentValue(2, prov),
                    vtyTransportInput: createPresentValue({ firstLine: 0, lastLine: 4, protocols: ['ssh'] }, prov),
                    transportInput: createPresentValue(['telnet'], prov)
                }
            }
        });

        const res = evaluateRulesOnIr({
            irDocument: irWithAliasContradiction,
            ruleRegistry: reg,
            capabilityRegistry: provCapReg
        });
        assertEqual(res.ok, true);
        const byId = new Map(res.value.map((f) => [f.ruleId, f]));

        // Provisional capability CANNOT yield pass even if sshVersion === 2
        assertEqual(byId.get('CISCO-IOS-MGMT-001').status, AUDIT_STATUSES.NOT_EVALUABLE);
        assertEqual(byId.get('CISCO-IOS-MGMT-001').observedState, AUDIT_OBSERVED_STATES.NOT_VERIFIABLE);
        assertEqual(byId.get('CISCO-IOS-MGMT-001').capabilityVerified, false);

        // Contradiction between vtyTransportInput and transportInput -> FAIL
        assertEqual(byId.get('CISCO-IOS-MGMT-002').status, AUDIT_STATUSES.FAIL);
        assert(byId.get('CISCO-IOS-MGMT-002').justification.includes('Contradicción'));
    });

    it('evalúa MikroTik RouterOS 7.x cubriendo SNMP unknown IPv6, HW Offload por switch chip y firewall input', () => {
        const reg = createRuleRegistry();
        reg.registerMany(MIKROTIK_ROS_AUDIT_RULES);
        const capReg = createSyntheticRegistry({ verificationStatus: 'verified' });
        const prov = createProvenance({ sourceType: 'builder-field', sourceRef: 'mt-1' });

        const irLegacyAndIpv6 = createIrDocument({
            irId: 'mt-audit-legacy',
            createdAt: '2026-12-02T01:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.MIKROTIK,
                osFamily: 'routeros',
                osVersion: '7.16',
                hardwareFamily: 'CRS1xx'
            },
            sections: {
                managementAccess: {
                    sshStrongCrypto: createPresentValue(false, prov),
                    ipServices: createPresentValue(
                        [
                            { name: 'telnet', disabled: false },
                            { name: 'ssh', disabled: false }
                        ],
                        prov
                    )
                },
                localAuthAndAaa: {
                    managementAaa: createPresentValue({ useRadius: true, accounting: false, defaultGroup: 'full' }, prov)
                },
                snmp: {
                    communities: createRedactedValue(prov, {
                        security: 'private',
                        authenticationProtocol: 'SHA256',
                        encryptionProtocol: 'AES',
                        addressFamily: 'ipv6'
                    })
                },
                interfacesAndSegmentation: {
                    bridgeVlanFiltering: createPresentValue({ bridgeName: 'br0', vlanFiltering: true }, prov),
                    bridgeVlanHardwareOffload: createPresentValue({ bridgeName: 'br0', interface: 'ether1', hw: true }, prov)
                },
                l3Filtering: {
                    firewallFilter: createPresentValue([{ chain: 'forward', action: 'accept' }], prov)
                }
            }
        });

        const res = evaluateRulesOnIr({
            irDocument: irLegacyAndIpv6,
            ruleRegistry: reg,
            capabilityRegistry: capReg
        });
        assertEqual(res.ok, true);
        const byId = new Map(res.value.map((f) => [f.ruleId, f]));

        assertEqual(byId.get('MT-ROS7-MGMT-001').status, AUDIT_STATUSES.FAIL);
        assertEqual(byId.get('MT-ROS7-MGMT-002').status, AUDIT_STATUSES.FAIL);
        assertEqual(byId.get('MT-ROS7-MGMT-002').severity, AUDIT_SEVERITIES.CRITICAL);
        assertEqual(byId.get('MT-ROS7-AUTH-001').status, AUDIT_STATUSES.FAIL);
        assertEqual(byId.get('MT-ROS7-AUTH-001').severity, AUDIT_SEVERITIES.HIGH);

        // SNMP IPv6 without explicit addresses -> not-evaluable / unknown
        assertEqual(byId.get('MT-ROS7-SNMP-001').status, AUDIT_STATUSES.NOT_EVALUABLE);
        assertEqual(byId.get('MT-ROS7-SNMP-001').observedState, AUDIT_OBSERVED_STATES.UNKNOWN);

        // CRS1xx + hw=true -> HIGH fail (cannot do simultaneous HW offload with bridge vlan-filtering)
        assertEqual(byId.get('MT-ROS7-IF-002').status, AUDIT_STATUSES.FAIL);
        assertEqual(byId.get('MT-ROS7-IF-002').severity, AUDIT_SEVERITIES.HIGH);

        // Missing input drop/reject -> HIGH fail
        assertEqual(byId.get('MT-ROS7-FW-001').status, AUDIT_STATUSES.FAIL);
    });
});
