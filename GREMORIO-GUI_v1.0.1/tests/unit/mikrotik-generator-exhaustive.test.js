import { describe, it, assert, assertEqual } from '../test-harness.js';
import {
    COMPLETENESS_STATES,
    SUPPORTED_VENDORS
} from '../../src/core/ir/ir-schema.js';
import {
    createProvenance,
    createPresentValue,
    createNullValue,
    createIrDocument
} from '../../src/core/ir/ir-value.js';
import { createCapabilityRegistry } from '../../src/core/capabilities/capability-registry.js';
import { authorizeGeneration } from '../../src/core/generation/generation-gate.js';
import { GENERATOR_ERROR_CODES } from '../../src/core/generators/generator-common.js';
import { generateMikroTikRosConfig } from '../../src/core/generators/mikrotik-ros-generator.js';

function createFullSyntheticMikroTikRegistry() {
    const ref = {
        publisher: 'MikroTik',
        officialUrl: 'https://help.mikrotik.com/docs/spaces/ROS/pages/3284999/SSH',
        documentTitle: 'Synthetic Stage 4 MikroTik Fixture',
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
        testFixtureIds: ['stage4-synthetic-mikrotik'],
        verificationStatus: 'verified'
    });

    const registry = createCapabilityRegistry();
    registry.registerMatrix({
        matrixSchemaVersion: '1.2.0',
        vendor: 'mikrotik',
        osFamily: 'routeros',
        targetVersionScope: '7.x',
        profileStatus: 'verified',
        capabilities: [
            mkCap('mgmt.ssh.strong_crypto', 'managementAccess'),
            mkCap('mgmt.ip_services', 'managementAccess'),
            mkCap('auth.local_users_and_groups', 'localAuthAndAaa'),
            mkCap('auth.management_aaa', 'localAuthAndAaa'),
            mkCap('logging.rules_and_remote_actions', 'loggingAndNtp'),
            mkCap('time.ntp_client', 'loggingAndNtp'),
            mkCap('interfaces.bridge_vlan_filtering', 'interfacesAndSegmentation'),
            mkCap('interfaces.bridge_vlan_hardware_offload', 'interfacesAndSegmentation'),
            mkCap('filtering.ip_firewall_filter', 'l3Filtering')
        ]
    });
    return registry;
}

function runMikroTikWithSections(registry, sections, irId = 'mk-s4') {
    const ir = createIrDocument({
        irId,
        createdAt: '2026-12-01T23:00:00Z',
        completeness: COMPLETENESS_STATES.COMPLETE,
        targetProfile: {
            vendor: SUPPORTED_VENDORS.MIKROTIK,
            osFamily: 'routeros',
            osVersion: '7.16',
            hardwareFamily: '88E6393X'
        },
        sections
    });
    const gateRes = authorizeGeneration(ir, registry);
    if (!gateRes.ok) {
        return gateRes;
    }
    return generateMikroTikRosConfig({
        irDocument: ir,
        authorizedGatePlan: gateRes.value,
        capabilityRegistry: registry
    });
}

describe('Generador MikroTik RouterOS 7.x — Validación exhaustiva por capacidad (Etapa 4)', () => {
    it('cubre SSH strong-crypto, /ip/service, /user/aaa, logging y NTP con valores válidos, null y errores', () => {
        const registry = createFullSyntheticMikroTikRegistry();
        const prov = createProvenance({ sourceType: 'builder-field', sourceRef: 'm1' });
        const provNull = createProvenance({ sourceType: 'builder-field', sourceRef: 'm2', negationObserved: true });

        const okMgmt = runMikroTikWithSections(registry, {
            managementAccess: {
                sshStrongCrypto: createPresentValue(true, prov),
                ipServices: {
                    ...createNullValue(provNull),
                    nonSensitiveMetadata: { services: ['telnet', 'www'] }
                }
            },
            localAuthAndAaa: {
                managementAaa: createPresentValue(
                    { useRadius: true, accounting: true, interimUpdate: '10m', defaultGroup: 'read', excludeGroups: ['full'] },
                    prov
                )
            },
            loggingAndNtp: {
                loggingRules: createPresentValue(
                    {
                        remoteAddress: '192.0.2.50',
                        rules: [{ topics: ['info', '!debug'], action: 'remote' }]
                    },
                    prov
                ),
                ntpClient: createNullValue(provNull)
            }
        });

        assertEqual(okMgmt.ok, true);
        assert(okMgmt.value.commands.includes('/ip/ssh set strong-crypto=yes'));
        assert(okMgmt.value.commands.includes('/ip/service set telnet disabled=yes'));
        assert(okMgmt.value.commands.includes('/ip/service set www disabled=yes'));
        assert(okMgmt.value.commands.includes('/user/aaa set use-radius=yes accounting=yes interim-update=10m default-group=read exclude-groups=full'));
        assert(okMgmt.value.commands.includes('/system/logging/action set remote remote=192.0.2.50'));
        assert(okMgmt.value.commands.includes('/system/logging add topics=info,!debug action=remote'));
        assert(okMgmt.value.commands.includes('/system/ntp/client set enabled=no'));

        const badServiceName = runMikroTikWithSections(registry, {
            managementAccess: {
                ipServices: createPresentValue([{ name: 'http-custom', disabled: false }], prov)
            }
        });
        assertEqual(badServiceName.ok, false);
        assertEqual(badServiceName.errors[0].code, GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE);

        const dupService = runMikroTikWithSections(registry, {
            managementAccess: {
                ipServices: createPresentValue(
                    [
                        { name: 'ssh', disabled: false },
                        { name: 'ssh', disabled: true }
                    ],
                    prov
                )
            }
        });
        assertEqual(dupService.ok, false);
        assertEqual(dupService.errors[0].code, GENERATOR_ERROR_CODES.DUPLICATE_COMMAND);

        const badCidr = runMikroTikWithSections(registry, {
            managementAccess: {
                ipServices: createPresentValue([{ name: 'ssh', disabled: false, address: ['192.0.2.0/33'] }], prov)
            }
        });
        assertEqual(badCidr.ok, false);
        assertEqual(badCidr.errors[0].code, GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE);

        const badNtpMode = runMikroTikWithSections(registry, {
            loggingAndNtp: {
                ntpClient: createPresentValue({ enabled: true, mode: 'anycast' }, prov)
            }
        });
        assertEqual(badNtpMode.ok, false);
        assertEqual(badNtpMode.errors[0].code, GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE);
    });

    it('cubre Bridge VLAN, HW Offload y Firewall Filter incluyendo solapamientos, rangos e inyección', () => {
        const registry = createFullSyntheticMikroTikRegistry();
        const prov = createProvenance({ sourceType: 'builder-field', sourceRef: 'm3' });
        const provNull = createProvenance({ sourceType: 'builder-field', sourceRef: 'm4', negationObserved: true });

        const okVlan = runMikroTikWithSections(registry, {
            interfacesAndSegmentation: {
                bridgeVlanFiltering: createPresentValue(
                    {
                        bridgeName: 'br-core',
                        vlanFiltering: true,
                        ports: ['ether1', 'ether2'],
                        vlans: [{ vlanId: 100, tagged: ['ether1'], untagged: ['ether2'] }],
                        vlanInterfaces: [{ name: 'vlan100', vlanId: 100 }]
                    },
                    prov
                ),
                bridgeVlanHardwareOffload: {
                    ...createNullValue(provNull),
                    nonSensitiveMetadata: { bridgeName: 'br-core', interface: 'ether2' }
                }
            }
        });
        assertEqual(okVlan.ok, true);
        assert(okVlan.value.commands.includes('/interface/bridge add name=br-core protocol-mode=rstp vlan-filtering=yes'));
        assert(okVlan.value.commands.includes('/interface/vlan add name=vlan100 interface=br-core vlan-id=100'));
        assert(okVlan.value.commands.includes('/interface/bridge/port add bridge=br-core interface=ether2 hw=no'));

        const overlapTaggedUntagged = runMikroTikWithSections(registry, {
            interfacesAndSegmentation: {
                bridgeVlanFiltering: createPresentValue(
                    {
                        bridgeName: 'br1',
                        vlanFiltering: true,
                        vlans: [{ vlanId: 10, tagged: ['ether1'], untagged: ['ether1'] }]
                    },
                    prov
                )
            }
        });
        assertEqual(overlapTaggedUntagged.ok, false);
        assertEqual(overlapTaggedUntagged.errors[0].code, GENERATOR_ERROR_CODES.CONTRADICTION_DETECTED);

        const outOfRangeVlan = runMikroTikWithSections(registry, {
            interfacesAndSegmentation: {
                bridgeVlanFiltering: createPresentValue(
                    {
                        bridgeName: 'br1',
                        vlanFiltering: true,
                        vlans: [{ vlanId: 4095, tagged: ['ether1'] }]
                    },
                    prov
                )
            }
        });
        assertEqual(outOfRangeVlan.ok, false);
        assertEqual(outOfRangeVlan.errors[0].code, GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE);

        const dupFirewallRule = runMikroTikWithSections(registry, {
            l3Filtering: {
                firewallFilter: createPresentValue(
                    [
                        { chain: 'input', action: 'drop' },
                        { chain: 'input', action: 'drop' }
                    ],
                    prov
                )
            }
        });
        assertEqual(dupFirewallRule.ok, false);
        assertEqual(dupFirewallRule.errors[0].code, GENERATOR_ERROR_CODES.DUPLICATE_COMMAND);

        const commentInjection = runMikroTikWithSections(registry, {
            l3Filtering: {
                firewallFilter: createPresentValue(
                    { chain: 'input', action: 'accept', comment: 'ok"; /system reboot' },
                    prov
                )
            }
        });
        assertEqual(commentInjection.ok, false);
        assertEqual(commentInjection.errors[0].code, GENERATOR_ERROR_CODES.COMMAND_INJECTION_BLOCKED);

        const secretInComment = runMikroTikWithSections(registry, {
            l3Filtering: {
                firewallFilter: createPresentValue(
                    { chain: 'input', action: 'accept', comment: 'Bearer LeakedTokenInComment99' },
                    prov
                )
            }
        });
        assertEqual(secretInComment.ok, false);
        assertEqual(secretInComment.errors[0].code, GENERATOR_ERROR_CODES.REDACTED_SECRET_BLOCKED);

        const unimplCap = runMikroTikWithSections(registry, {
            localAuthAndAaa: {
                localUsers: createPresentValue('admin', prov)
            }
        });
        assertEqual(unimplCap.ok, false);
        assertEqual(unimplCap.errors[0].code, GENERATOR_ERROR_CODES.UNSUPPORTED_CAPABILITY);
    });
});
