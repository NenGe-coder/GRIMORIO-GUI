import { describe, it, assert, assertEqual } from '../test-harness.js';
import { ERROR_CODES } from '../../src/core/common/errors.js';
import {
    COMPLETENESS_STATES,
    APPLICABILITY_STATES,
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
import { authorizeGeneration, GATE_ERROR_CODES } from '../../src/core/generation/generation-gate.js';
import {
    GENERATOR_ERROR_CODES,
    MANDATORY_LAB_WARNING
} from '../../src/core/generators/generator-common.js';
import { generateCiscoIosConfig } from '../../src/core/generators/cisco-ios-generator.js';
import { generateMikroTikRosConfig } from '../../src/core/generators/mikrotik-ros-generator.js';
import { generateConfigurationFromAuthorizedPlan } from '../../src/core/generators/generator-engine.js';

function createSyntheticCiscoVerifiedMatrix() {
    const ref = {
        publisher: 'Cisco Systems',
        officialUrl: 'https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/s1/sec-s1-cr-book/sec-s1-cr-i3.html',
        documentTitle: 'Synthetic Test Fixture Reference',
        sectionOrCommand: 'test-only',
        applicableVersion: 'Cisco IOS 15.5(1)S',
        sourceVerification: 'direct-url-observed-in-search'
    };
    const mkCap = (capabilityId, domain) => ({
        capabilityId,
        domain,
        featureName: capabilityId,
        introducedIn: '15.x',
        documentedVersionScope: 'Cisco IOS 15.5(1)S',
        validatedVersion: '15.5(1)S',
        osVersionConstraint: '15.x',
        hardwareFamily: 'IOS 15.x',
        releaseConstraints: ['Fixture sintético exclusivo de pruebas'],
        cryptoPackageRequirements: ['Ninguna'],
        compatibility: 'test-only',
        documentedSyntax: ['synthetic'],
        commandMode: 'global (config#)',
        docReferences: [ref],
        testFixtureIds: ['test-fixture-synthetic-cisco'],
        verificationStatus: 'verified'
    });

    return {
        matrixSchemaVersion: '1.2.0',
        vendor: 'cisco',
        osFamily: 'ios',
        targetVersionScope: '15.x',
        profileStatus: 'verified',
        capabilities: [
            mkCap('mgmt.ssh.version_enforcement', 'managementAccess'),
            mkCap('mgmt.vty.transport_input', 'managementAccess'),
            mkCap('mgmt.http_https_services', 'managementAccess'),
            mkCap('auth.service_password_encryption', 'localAuthAndAaa'),
            mkCap('auth.aaa_new_model', 'localAuthAndAaa'),
            mkCap('logging.timestamps_buffered_and_remote', 'loggingAndNtp'),
            mkCap('time.ntp_client', 'loggingAndNtp'),
            mkCap('filtering.ip_access_list_standard', 'l3Filtering')
        ]
    };
}

function createSyntheticMikroTikVerifiedMatrix() {
    const ref = {
        publisher: 'MikroTik',
        officialUrl: 'https://help.mikrotik.com/docs/spaces/ROS/pages/3284999/SSH',
        documentTitle: 'Synthetic Test Fixture Reference',
        sectionOrCommand: 'test-only',
        applicableVersion: 'RouterOS 7.16',
        sourceVerification: 'direct-url-observed-in-search'
    };
    const mkCap = (capabilityId, domain) => ({
        capabilityId,
        domain,
        featureName: capabilityId,
        introducedIn: 'RouterOS v7',
        documentedVersionScope: 'RouterOS 7.16',
        validatedVersion: '7.16',
        osVersionConstraint: '7.x',
        hardwareFamily: '88E6393X',
        releaseConstraints: ['Fixture sintético exclusivo de pruebas'],
        cryptoPackageRequirements: ['Ninguna'],
        compatibility: 'test-only',
        documentedSyntax: ['synthetic'],
        commandMenu: '/test',
        docReferences: [ref],
        testFixtureIds: ['test-fixture-synthetic-mikrotik'],
        verificationStatus: 'verified'
    });

    return {
        matrixSchemaVersion: '1.2.0',
        vendor: 'mikrotik',
        osFamily: 'routeros',
        targetVersionScope: '7.x',
        profileStatus: 'verified',
        capabilities: [
            mkCap('mgmt.ssh.strong_crypto', 'managementAccess'),
            mkCap('mgmt.ip_services', 'managementAccess'),
            mkCap('auth.management_aaa', 'localAuthAndAaa'),
            mkCap('logging.rules_and_remote_actions', 'loggingAndNtp'),
            mkCap('time.ntp_client', 'loggingAndNtp'),
            mkCap('interfaces.bridge_vlan_filtering', 'interfacesAndSegmentation'),
            mkCap('interfaces.bridge_vlan_hardware_offload', 'interfacesAndSegmentation'),
            mkCap('filtering.ip_firewall_filter', 'l3Filtering')
        ]
    };
}

describe('Generadores Cisco IOS y MikroTik RouterOS (Fase 3 Etapa 3 — fixtures sintéticos)', () => {
    it('genera configuración Cisco IOS 15.x determinista y ordenada desde IR + GenerationGate', () => {
        const registry = createCapabilityRegistry();
        registry.registerMatrix(createSyntheticCiscoVerifiedMatrix());

        const prov = createProvenance({ sourceType: 'builder-field', sourceRef: 'ui-ctrl' });
        const provNull = createProvenance({ sourceType: 'builder-field', sourceRef: 'ui-null', negationObserved: true });

        const irA = createIrDocument({
            irId: 'gen-cisco-01',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.CISCO,
                osFamily: 'ios',
                osVersion: '15.5(1)S',
                licenseTier: 'universalk9'
            },
            applicabilityByDomain: {
                managementAccess: APPLICABILITY_STATES.APPLICABLE,
                localAuthAndAaa: APPLICABILITY_STATES.APPLICABLE,
                loggingAndNtp: APPLICABILITY_STATES.APPLICABLE,
                l3Filtering: APPLICABILITY_STATES.APPLICABLE
            },
            sections: {
                l3Filtering: {
                    standardAccessList: createPresentValue(
                        {
                            nameOrNumber: 'MGMT-ACL',
                            entries: [{ action: 'permit', source: { ip: '192.0.2.0', wildcard: '0.0.0.255' }, log: true }]
                        },
                        prov
                    )
                },
                loggingAndNtp: {
                    ntpServer: createPresentValue({ server: '192.0.2.10', version: 4, prefer: true }, prov),
                    serviceTimestamps: createPresentValue({ log: true, debug: true, showTimezone: true }, prov)
                },
                localAuthAndAaa: {
                    servicePasswordEncryption: createPresentValue(true, prov),
                    aaaNewModel: createPresentValue(true, prov)
                },
                managementAccess: {
                    vtyTransportInput: createPresentValue({ firstLine: 0, lastLine: 4, protocols: ['ssh'] }, prov),
                    httpEnabled: createNullValue(provNull),
                    sshVersion: createPresentValue({ version: 2, domainName: 'lab.example.local' }, prov)
                }
            }
        });

        const gateRes = authorizeGeneration(irA, registry);
        assertEqual(gateRes.ok, true);

        const out1 = generateConfigurationFromAuthorizedPlan({
            irDocument: irA,
            authorizedGatePlan: gateRes.value,
            capabilityRegistry: registry
        });
        const out2 = generateCiscoIosConfig({
            irDocument: irA,
            authorizedGatePlan: gateRes.value,
            capabilityRegistry: registry
        });

        assertEqual(out1.ok, true);
        assertEqual(out2.ok, true);
        assertEqual(out1.value.commandText, out2.value.commandText);
        assertEqual(out1.value.deviceExecutionSupported, false);
        assertEqual(out1.value.remoteExecutionAttempted, false);
        assert(out1.value.warnings[0] === MANDATORY_LAB_WARNING);

        const cmds = out1.value.commands;
        assertEqual(cmds[0], 'service password-encryption');
        assertEqual(cmds[1], 'aaa new-model');
        assert(cmds.includes('ip domain-name lab.example.local'));
        assert(cmds.includes('ip ssh version 2'));
        assert(cmds.includes('no ip http server'));
        assert(cmds.includes('ntp server 192.0.2.10 version 4 prefer'));
        assert(cmds.includes('ip access-list standard MGMT-ACL'));
        assert(cmds.indexOf('aaa new-model') < cmds.indexOf('line vty 0 4'));
    });

    it('genera configuración MikroTik RouterOS 7.x determinista respetando sintaxis documentada', () => {
        const registry = createCapabilityRegistry();
        registry.registerMatrix(createSyntheticMikroTikVerifiedMatrix());

        const prov = createProvenance({ sourceType: 'builder-field', sourceRef: 'mk-ctrl' });
        const ir = createIrDocument({
            irId: 'gen-mk-01',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.MIKROTIK,
                osFamily: 'routeros',
                osVersion: '7.16',
                hardwareFamily: '88E6393X'
            },
            sections: {
                filtering: undefined,
                managementAccess: {
                    sshStrongCrypto: createPresentValue(true, prov),
                    ipServices: createPresentValue(
                        [
                            { name: 'telnet', disabled: true },
                            { name: 'ssh', disabled: false, port: 2222, address: ['192.0.2.0/24'] }
                        ],
                        prov
                    )
                },
                loggingAndNtp: {
                    ntpClient: createPresentValue(
                        { enabled: true, mode: 'unicast', servers: ['192.0.2.123'] },
                        prov
                    )
                },
                interfacesAndSegmentation: {
                    bridgeVlanFiltering: createPresentValue(
                        {
                            bridgeName: 'bridge1',
                            vlanFiltering: true,
                            ports: ['ether1'],
                            vlans: [{ vlanId: 10, tagged: ['ether1'], untagged: ['ether2'] }]
                        },
                        prov
                    ),
                    bridgeVlanHardwareOffload: createPresentValue(
                        { bridgeName: 'bridge1', interface: 'ether1', hw: true },
                        prov
                    )
                },
                l3Filtering: {
                    firewallFilter: createPresentValue(
                        [{ chain: 'input', action: 'accept', inInterface: 'bridge1', comment: 'Allow MGMT' }],
                        prov
                    )
                }
            }
        });

        const cleanSections = { ...ir.sections };
        delete cleanSections.filtering;
        const cleanIr = { ...ir, sections: cleanSections };

        const gateRes = authorizeGeneration(cleanIr, registry);
        assertEqual(gateRes.ok, true);

        const out = generateMikroTikRosConfig({
            irDocument: cleanIr,
            authorizedGatePlan: gateRes.value,
            capabilityRegistry: registry
        });
        assertEqual(out.ok, true);
        assert(out.value.commands.includes('/ip/ssh set strong-crypto=yes'));
        assert(out.value.commands.includes('/ip/service set ssh disabled=no port=2222 address=192.0.2.0/24'));
        assert(out.value.commands.includes('/ip/service set telnet disabled=yes'));
        assert(out.value.commands.includes('/system/ntp/client set enabled=yes mode=unicast servers=192.0.2.123'));
        assert(out.value.commands.includes('/interface/bridge add name=bridge1 protocol-mode=rstp vlan-filtering=yes'));
        assert(out.value.commands.includes('/interface/bridge/port add bridge=bridge1 interface=ether1 hw=yes'));
        assert(out.value.commands.includes('/ip/firewall/filter add chain=input action=accept in-interface=bridge1 comment="Allow MGMT"'));
    });

    it('rechaza generación sin autorización, con comandos inyectados, secretos, unknown o valores inválidos', () => {
        const registry = createCapabilityRegistry();
        registry.registerMatrix(createSyntheticCiscoVerifiedMatrix());

        const prov = createProvenance({ sourceType: 'cli-line', sourceRef: 'L1' });

        const unauthIr = createIrDocument({
            irId: 'gen-bad-1',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: 'cisco', osFamily: 'ios', osVersion: '15.5(1)S' },
            sections: { managementAccess: { sshVersion: createPresentValue(2, prov) } }
        });
        const noGateRes = generateCiscoIosConfig({
            irDocument: unauthIr,
            authorizedGatePlan: { authorized: false }
        });
        assertEqual(noGateRes.ok, false);
        assertEqual(noGateRes.errors[0].code, GENERATOR_ERROR_CODES.UNAUTHORIZED_GENERATION);

        const unknownIr = createIrDocument({
            irId: 'gen-unk',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: 'cisco', osFamily: 'ios', osVersion: '15.5(1)S' },
            sections: {
                managementAccess: {
                    sshVersion: createPresentValue(2, prov),
                    bannerNotice: createUnknownValue()
                }
            }
        });
        const strictUnknownGate = authorizeGeneration(unknownIr, registry, { strictUnknown: true });
        assertEqual(strictUnknownGate.ok, false, 'El Gate en modo estricto debe bloquear IR con unknown.');
        assertEqual(strictUnknownGate.errors[0].code, GATE_ERROR_CODES.GENERATION_BLOCKED);

        const partialGate = authorizeGeneration(unknownIr, registry, { strictUnknown: false });
        assertEqual(partialGate.ok, true);
        const rejectUnknownInGen = generateCiscoIosConfig({
            irDocument: unknownIr,
            authorizedGatePlan: partialGate.value,
            rejectUnknownFields: true
        });
        assertEqual(rejectUnknownInGen.ok, false, 'El generador debe rechazar campos unknown no autorizados.');
        assertEqual(rejectUnknownInGen.errors[0].code, GENERATOR_ERROR_CODES.UNKNOWN_FIELD_REJECTED);

        const injectionIr = createIrDocument({
            irId: 'gen-inj',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: 'cisco', osFamily: 'ios', osVersion: '15.5(1)S' },
            sections: {
                loggingAndNtp: {
                    ntpServer: createPresentValue({ server: '192.0.2.1;reload' }, prov)
                }
            }
        });
        const gateInj = authorizeGeneration(injectionIr, registry);
        assertEqual(gateInj.ok, true);
        const injRes = generateCiscoIosConfig({
            irDocument: injectionIr,
            authorizedGatePlan: gateInj.value,
            capabilityRegistry: registry
        });
        assertEqual(injRes.ok, false);
        assertEqual(injRes.errors[0].code, GENERATOR_ERROR_CODES.COMMAND_INJECTION_BLOCKED);

        const crlfIr = createIrDocument({
            irId: 'gen-crlf',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: 'cisco', osFamily: 'ios', osVersion: '15.5(1)S' },
            sections: {
                loggingAndNtp: {
                    ntpServer: createPresentValue({ server: '192.0.2.1\nreload' }, prov)
                }
            }
        });
        const crlfGate = authorizeGeneration(crlfIr, registry);
        assertEqual(crlfGate.ok, false);
        assertEqual(crlfGate.errors[0].code, ERROR_CODES.FORBIDDEN_CRLF_IN_SCALAR);

        const redactedIr = createIrDocument({
            irId: 'gen-redacted',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: 'cisco', osFamily: 'ios', osVersion: '15.5(1)S' },
            sections: {
                managementAccess: {
                    sshVersion: createRedactedValue(prov)
                }
            }
        });
        const redGate = authorizeGeneration(redactedIr, registry);
        assertEqual(redGate.ok, false);
        assertEqual(redGate.errors[0].code, GATE_ERROR_CODES.GENERATION_BLOCKED);

        const forgedGate = {
            authorized: true,
            generationAllowed: true,
            status: 'authorized',
            irId: 'gen-bad-1',
            targetProfile: { vendor: 'cisco', osFamily: 'ios', osVersion: '15.5(1)S' },
            authorizedFields: [
                {
                    path: 'managementAccess.sshVersion',
                    capabilityId: 'mgmt.ssh.version_enforcement',
                    action: 'configure',
                    validatedVersion: '',
                    evidenceFixtures: []
                }
            ],
            blockedFields: [],
            redactedFields: []
        };
        const forgedRes = generateCiscoIosConfig({
            irDocument: unauthIr,
            authorizedGatePlan: forgedGate
        });
        assertEqual(forgedRes.ok, false);
        assertEqual(forgedRes.errors[0].code, GENERATOR_ERROR_CODES.UNAUTHORIZED_GENERATION);
    });
});
