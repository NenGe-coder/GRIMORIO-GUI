import { describe, it, assert, assertEqual } from '../test-harness.js';
import { ERROR_CODES } from '../../src/core/common/errors.js';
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
import { generateCiscoIosConfig } from '../../src/core/generators/cisco-ios-generator.js';

function createFullSyntheticCiscoRegistry() {
    const ref = {
        publisher: 'Cisco Systems',
        officialUrl: 'https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/s1/sec-s1-cr-book/sec-s1-cr-i3.html',
        documentTitle: 'Synthetic Stage 4 Cisco Fixture',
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
        hardwareFamily: 'Catalyst-L2',
        releaseConstraints: ['Fixture sintético exclusivo de pruebas'],
        cryptoPackageRequirements: ['Requiere paquete -k9'],
        compatibility: 'test-only',
        documentedSyntax: ['synthetic'],
        commandMode: 'global (config#)',
        docReferences: [ref],
        testFixtureIds: ['stage4-synthetic-cisco'],
        verificationStatus: 'verified'
    });

    const registry = createCapabilityRegistry();
    registry.registerMatrix({
        matrixSchemaVersion: '1.2.0',
        vendor: 'cisco',
        osFamily: 'ios',
        targetVersionScope: '15.x',
        profileStatus: 'verified',
        capabilities: [
            mkCap('mgmt.ssh.version_enforcement', 'managementAccess'),
            mkCap('mgmt.vty.transport_input', 'managementAccess'),
            mkCap('mgmt.http_https_services', 'managementAccess'),
            mkCap('auth.enable_algorithm_type', 'localAuthAndAaa'),
            mkCap('auth.service_password_encryption', 'localAuthAndAaa'),
            mkCap('auth.aaa_new_model', 'localAuthAndAaa'),
            mkCap('logging.timestamps_buffered_and_remote', 'loggingAndNtp'),
            mkCap('time.ntp_client', 'loggingAndNtp'),
            mkCap('interfaces.l2_switchport_mode', 'interfacesAndSegmentation'),
            mkCap('filtering.ip_access_list_standard', 'l3Filtering')
        ]
    });
    return registry;
}

function runCiscoWithSections(registry, sections, irId = 'cisco-s4') {
    const ir = createIrDocument({
        irId,
        createdAt: '2026-12-01T23:00:00Z',
        completeness: COMPLETENESS_STATES.COMPLETE,
        targetProfile: {
            vendor: SUPPORTED_VENDORS.CISCO,
            osFamily: 'ios',
            osVersion: '15.5(1)S',
            hardwareFamily: 'Catalyst-L2',
            licenseTier: 'universalk9'
        },
        sections
    });
    const gateRes = authorizeGeneration(ir, registry);
    if (!gateRes.ok) {
        return gateRes;
    }
    return generateCiscoIosConfig({
        irDocument: ir,
        authorizedGatePlan: gateRes.value,
        capabilityRegistry: registry
    });
}

describe('Generador Cisco IOS 15.x — Validación exhaustiva por capacidad (Etapa 4)', () => {
    it('cubre SSH, VTY y HTTP/HTTPS con valores válidos, null, fuera de rango y contradicciones', () => {
        const registry = createFullSyntheticCiscoRegistry();
        const prov = createProvenance({ sourceType: 'builder-field', sourceRef: 'f1' });
        const provNull = createProvenance({ sourceType: 'builder-field', sourceRef: 'f2', negationObserved: true });

        const okAll = runCiscoWithSections(registry, {
            managementAccess: {
                sshVersion: createPresentValue({ version: 2, domainName: 'core.lab.local' }, prov),
                vtyTransportInput: createPresentValue({ firstLine: 0, lastLine: 15, protocols: ['telnet', 'ssh'] }, prov),
                httpEnabled: createNullValue(provNull),
                httpsEnabled: createPresentValue(true, prov)
            }
        });
        assertEqual(okAll.ok, true);
        assert(okAll.value.commands.includes('ip domain-name core.lab.local'));
        assert(okAll.value.commands.includes('ip ssh version 2'));
        assert(okAll.value.commands.includes('no ip http server'));
        assert(okAll.value.commands.includes('ip http secure-server'));
        assert(okAll.value.commands.includes(' transport input ssh telnet'));

        const sshNull = runCiscoWithSections(registry, {
            managementAccess: {
                sshVersion: createNullValue(provNull),
                vtyTransportInput: createNullValue(provNull, { firstLine: 0, lastLine: 4 })
            }
        });
        assertEqual(sshNull.ok, false);

        const vtyNullWithMeta = createNullValue({ ...provNull });
        const vtyNullCustom = {
            ...vtyNullWithMeta,
            nonSensitiveMetadata: { firstLine: 0, lastLine: 4 }
        };
        const resVtyNull = runCiscoWithSections(registry, {
            managementAccess: {
                sshVersion: createNullValue(provNull),
                vtyTransportInput: vtyNullCustom
            }
        });
        assertEqual(resVtyNull.ok, true);
        assert(resVtyNull.value.commands.includes('no ip ssh version'));
        assert(resVtyNull.value.commands.includes(' no transport input'));

        const badIpAsDomain = runCiscoWithSections(registry, {
            managementAccess: { sshVersion: createPresentValue({ version: 2, domainName: '192.0.2.1' }, prov) }
        });
        assertEqual(badIpAsDomain.ok, false);
        assertEqual(badIpAsDomain.errors[0].code, GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE);

        const badExtraKey = runCiscoWithSections(registry, {
            managementAccess: { sshVersion: createPresentValue({ version: 2, undocumentedKey: true }, prov) }
        });
        assertEqual(badExtraKey.ok, false);
        assertEqual(badExtraKey.errors[0].code, GENERATOR_ERROR_CODES.UNKNOWN_FIELD_REJECTED);

        const badVtyRange = runCiscoWithSections(registry, {
            managementAccess: { vtyTransportInput: createPresentValue({ firstLine: 5, lastLine: 2, protocols: ['ssh'] }, prov) }
        });
        assertEqual(badVtyRange.ok, false);
        assertEqual(badVtyRange.errors[0].code, GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE);

        const conflictingHttp = runCiscoWithSections(registry, {
            managementAccess: {
                httpEnabled: createPresentValue(true, prov),
                httpServer: createPresentValue(false, prov)
            }
        });
        assertEqual(conflictingHttp.ok, false);
        assertEqual(conflictingHttp.errors[0].code, GENERATOR_ERROR_CODES.CONTRADICTION_DETECTED);

        const duplicateHttp = runCiscoWithSections(registry, {
            managementAccess: {
                httpEnabled: createPresentValue(true, prov),
                httpServer: createPresentValue(true, prov)
            }
        });
        assertEqual(duplicateHttp.ok, false);
        assertEqual(duplicateHttp.errors[0].code, GENERATOR_ERROR_CODES.DUPLICATE_COMMAND);
    });

    it('cubre AAA, service password-encryption, enable algorithm-type, logging, NTP y ACL estándar', () => {
        const registry = createFullSyntheticCiscoRegistry();
        const prov = createProvenance({ sourceType: 'builder-field', sourceRef: 'f3' });
        const provNull = createProvenance({ sourceType: 'builder-field', sourceRef: 'f4', negationObserved: true });

        const okInfra = runCiscoWithSections(registry, {
            localAuthAndAaa: {
                servicePasswordEncryption: createPresentValue(true, prov),
                aaaNewModel: createPresentValue(true, prov),
                enableAlgorithmType: {
                    ...createNullValue(provNull),
                    nonSensitiveMetadata: { algorithm: 'scrypt' }
                }
            },
            loggingAndNtp: {
                serviceTimestamps: createPresentValue({ log: true, debug: false, showTimezone: true }, prov),
                loggingBuffered: createPresentValue({ size: 16384, severity: 'informational' }, prov),
                loggingHost: createPresentValue({ host: '192.0.2.50', facility: 'local7', port: 514, severity: 'warnings', vrf: 'MGMT' }, prov),
                ntpServer: createPresentValue(
                    [
                        { server: '192.0.2.20', version: 4 },
                        { server: '192.0.2.10', key: 1, source: 'Loopback0', prefer: true }
                    ],
                    prov
                )
            },
            l3Filtering: {
                standardAccessList: createPresentValue(
                    {
                        nameOrNumber: 10,
                        entries: [
                            { action: 'permit', source: { host: '192.0.2.5' } },
                            { action: 'deny', source: 'any', log: true }
                        ]
                    },
                    prov
                )
            }
        });

        assertEqual(okInfra.ok, true);
        assert(okInfra.value.commands.includes('no enable algorithm-type scrypt'));
        assert(okInfra.value.commands.includes('logging buffered 16384 informational'));
        assert(okInfra.value.commands.includes('logging host 192.0.2.50 facility local7 port 514 severity warnings vrf MGMT'));
        assert(okInfra.value.commands.includes('ntp server 192.0.2.10 key 1 source Loopback0 prefer'));
        assert(okInfra.value.commands.includes('ntp server 192.0.2.20 version 4'));
        assert(okInfra.value.commands.includes('ip access-list standard 10'));
        assert(okInfra.value.commands.includes(' permit host 192.0.2.5'));
        assert(okInfra.value.commands.includes(' deny any log'));

        const badAclNum = runCiscoWithSections(registry, {
            l3Filtering: {
                standardAccessList: createPresentValue(
                    { nameOrNumber: 100, entries: [{ action: 'permit', source: 'any' }] },
                    prov
                )
            }
        });
        assertEqual(badAclNum.ok, false);
        assertEqual(badAclNum.errors[0].code, GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE);

        const dupAclRule = runCiscoWithSections(registry, {
            l3Filtering: {
                standardAccessList: createPresentValue(
                    {
                        nameOrNumber: 'ACL-DUP',
                        entries: [
                            { action: 'permit', source: 'any' },
                            { action: 'permit', source: 'any' }
                        ]
                    },
                    prov
                )
            }
        });
        assertEqual(dupAclRule.ok, false);
        assertEqual(dupAclRule.errors[0].code, GENERATOR_ERROR_CODES.DUPLICATE_COMMAND);

        const badBufferSize = runCiscoWithSections(registry, {
            loggingAndNtp: {
                loggingBuffered: createPresentValue({ size: 1024 }, prov)
            }
        });
        assertEqual(badBufferSize.ok, false);
        assertEqual(badBufferSize.errors[0].code, GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE);

        const badNtpKey = runCiscoWithSections(registry, {
            loggingAndNtp: {
                ntpServer: createPresentValue({ server: '192.0.2.10', key: 70000 }, prov)
            }
        });
        assertEqual(badNtpKey.ok, false);
        assertEqual(badNtpKey.errors[0].code, GENERATOR_ERROR_CODES.INVALID_FIELD_VALUE);

        const unimplCap = runCiscoWithSections(registry, {
            interfacesAndSegmentation: {
                switchportMode: createPresentValue('access', prov)
            }
        });
        assertEqual(unimplCap.ok, false);
        assertEqual(unimplCap.errors[0].code, GENERATOR_ERROR_CODES.UNSUPPORTED_CAPABILITY);

        const ctrlCharInj = runCiscoWithSections(registry, {
            loggingAndNtp: {
                ntpServer: createPresentValue({ server: '192.0.2.10\x00' }, prov)
            }
        });
        assertEqual(ctrlCharInj.ok, false);
        assertEqual(ctrlCharInj.errors[0].code, ERROR_CODES.FORBIDDEN_CONTROL_CHAR);
    });
});
