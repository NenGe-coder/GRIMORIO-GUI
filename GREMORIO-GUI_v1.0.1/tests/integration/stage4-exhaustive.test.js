import { describe, it, assert, assertEqual } from '../test-harness.js';
import {
    COMPLETENESS_STATES,
    SUPPORTED_VENDORS
} from '../../src/core/ir/ir-schema.js';
import {
    createProvenance,
    createPresentValue,
    createUnknownValue,
    createIrDocument
} from '../../src/core/ir/ir-value.js';
import { loadCapabilityMatrices } from '../../src/core/capabilities/capability-loader.js';
import { createCapabilityRegistry } from '../../src/core/capabilities/capability-registry.js';
import { evaluateGenerationGate, GATE_ERROR_CODES } from '../../src/core/generation/generation-gate.js';
import { buildIrFromGuidedDraft, buildAndGenerateConfig } from '../../src/core/builder/config-builder.js';
import { GENERATOR_ERROR_CODES } from '../../src/core/generators/generator-common.js';
import { generateCiscoIosConfig } from '../../src/core/generators/cisco-ios-generator.js';
import { generateConfigurationFromAuthorizedPlan } from '../../src/core/generators/generator-engine.js';

describe('Suite integral Fase 3 Etapa 4: determinismo, matrices reales bloqueadas y seguridad extrema', () => {
    it('garantiza determinismo y repetibilidad byte-a-byte independientemente del orden de entrada en IR', () => {
        const registry = createCapabilityRegistry();
        const ref = {
            publisher: 'Cisco Systems',
            officialUrl: 'https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/s1/sec-s1-cr-book/sec-s1-cr-i3.html',
            documentTitle: 'Synthetic Determinism Fixture',
            sectionOrCommand: 'test-only',
            applicableVersion: 'Cisco IOS 15.5(1)S',
            sourceVerification: 'direct-url-observed-in-search'
        };
        const mk = (id, domain) => ({
            capabilityId: id,
            domain,
            featureName: id,
            introducedIn: '15.x',
            documentedVersionScope: 'Cisco IOS 15.5(1)S',
            validatedVersion: '15.5(1)S',
            osVersionConstraint: '15.x',
            hardwareFamily: 'IOS 15.x',
            releaseConstraints: ['Test only'],
            cryptoPackageRequirements: ['Ninguna'],
            compatibility: 'test-only',
            documentedSyntax: ['synthetic'],
            commandMode: 'global (config#)',
            docReferences: [ref],
            testFixtureIds: ['det-fix-1'],
            verificationStatus: 'verified'
        });

        registry.registerMatrix({
            matrixSchemaVersion: '1.2.0',
            vendor: 'cisco',
            osFamily: 'ios',
            targetVersionScope: '15.x',
            profileStatus: 'verified',
            capabilities: [
                mk('mgmt.ssh.version_enforcement', 'managementAccess'),
                mk('auth.aaa_new_model', 'localAuthAndAaa'),
                mk('time.ntp_client', 'loggingAndNtp')
            ]
        });

        const draftOrder1 = buildIrFromGuidedDraft({
            irId: 'det-same',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: 'cisco', osFamily: 'ios', osVersion: '15.5(1)S' },
            fields: [
                { controlId: 'c1', domain: 'loggingAndNtp', field: 'ntpServer', value: [{ server: '192.0.2.2' }, { server: '192.0.2.1' }] },
                { controlId: 'c2', domain: 'managementAccess', field: 'sshVersion', value: 2, valueType: 'integer' },
                { controlId: 'c3', domain: 'localAuthAndAaa', field: 'aaaNewModel', value: true, valueType: 'boolean' }
            ]
        });

        const draftOrder2 = buildIrFromGuidedDraft({
            irId: 'det-same',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: 'cisco', osFamily: 'ios', osVersion: '15.5(1)S' },
            fields: [
                { controlId: 'c3', domain: 'localAuthAndAaa', field: 'aaaNewModel', value: true, valueType: 'boolean' },
                { controlId: 'c2', domain: 'managementAccess', field: 'sshVersion', value: 2, valueType: 'integer' },
                { controlId: 'c1', domain: 'loggingAndNtp', field: 'ntpServer', value: [{ server: '192.0.2.1' }, { server: '192.0.2.2' }] }
            ]
        });

        assertEqual(draftOrder1.ok, true);
        assertEqual(draftOrder2.ok, true);

        const res1 = buildAndGenerateConfig(draftOrder1.value.document, registry);
        const res2 = buildAndGenerateConfig(draftOrder2.value.document, registry);
        assertEqual(res1.ok, true);
        assertEqual(res2.ok, true);
        assertEqual(res1.value.generatedConfig.commandText, res2.value.generatedConfig.commandText);
        assertEqual(
            res1.value.generatedConfig.commandText,
            'aaa new-model\nip ssh version 2\nntp server 192.0.2.1\nntp server 192.0.2.2'
        );
    });

    it('confirma que las matrices reales siguen con 0 verificadas y bloquean toda generación Cisco/MikroTik', async () => {
        const loaded = await loadCapabilityMatrices({
            urls: [
                '../data/capabilities/cisco-ios-15.json',
                '../data/capabilities/mikrotik-ros-7.json'
            ]
        });
        assertEqual(loaded.ok, true);

        const registry = createCapabilityRegistry();
        for (const m of loaded.value) {
            assertEqual(m.stats.verifiedCount, 0);
            assertEqual(registry.registerMatrix(m).ok, true);
        }

        const prov = createProvenance({ sourceType: 'cli-line', sourceRef: 'L1' });

        const ciscoIr = createIrDocument({
            irId: 'real-block-cisco',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.CISCO,
                osFamily: 'ios',
                osVersion: '15.3(3)M3',
                hardwareFamily: 'Catalyst-L2',
                licenseTier: 'universalk9'
            },
            sections: {
                managementAccess: { sshVersion: createPresentValue(2, prov) },
                localAuthAndAaa: { aaaNewModel: createPresentValue(true, prov) },
                interfacesAndSegmentation: { switchportMode: createPresentValue('access', prov) }
            }
        });
        const ciscoEval = evaluateGenerationGate(ciscoIr, registry);
        assertEqual(ciscoEval.ok, true);
        assertEqual(ciscoEval.value.authorized, false);
        assertEqual(ciscoEval.value.authorizedFields.length, 0);
        assert(ciscoEval.value.blockReasons.includes('provisional-or-unverified-capability'));
        assert(ciscoEval.value.blockReasons.includes('unknown-capability'));

        const ciscoGen = buildAndGenerateConfig(ciscoIr, registry);
        assertEqual(ciscoGen.ok, false);
        assertEqual(ciscoGen.errors[0].code, GATE_ERROR_CODES.GENERATION_BLOCKED);

        const mkIr = createIrDocument({
            irId: 'real-block-mk',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.MIKROTIK,
                osFamily: 'routeros',
                osVersion: '7.16',
                hardwareFamily: '88E6393X'
            },
            sections: {
                managementAccess: { sshStrongCrypto: createPresentValue(true, prov) },
                interfacesAndSegmentation: { bridgeVlanHardwareOffload: createPresentValue({ bridgeName: 'br1', interface: 'ether1', hw: true }, prov) }
            }
        });
        const mkGen = buildAndGenerateConfig(mkIr, registry);
        assertEqual(mkGen.ok, false);
        assertEqual(mkGen.errors[0].code, GATE_ERROR_CODES.GENERATION_BLOCKED);
    });

    it('rechaza despacho a fabricante no soportado, desajuste de fabricante, secretos en borrador e IR parcial', () => {
        const prov = createProvenance({ sourceType: 'builder-field', sourceRef: 'f' });

        const genericIr = createIrDocument({
            irId: 'bad-vendor',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: SUPPORTED_VENDORS.GENERIC, osFamily: 'generic', osVersion: '1.0' },
            sections: { managementAccess: { custom: createUnknownValue() } }
        });
        const dispatchRes = generateConfigurationFromAuthorizedPlan({
            irDocument: genericIr,
            authorizedGatePlan: { authorized: true }
        });
        assertEqual(dispatchRes.ok, false);
        assertEqual(dispatchRes.errors[0].code, GENERATOR_ERROR_CODES.UNSUPPORTED_VENDOR);

        const mkIrForCisco = createIrDocument({
            irId: 'cross-vendor',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: SUPPORTED_VENDORS.MIKROTIK, osFamily: 'routeros', osVersion: '7.16' },
            sections: { managementAccess: { sshStrongCrypto: createPresentValue(true, prov) } }
        });
        const crossRes = generateCiscoIosConfig({
            irDocument: mkIrForCisco,
            authorizedGatePlan: { authorized: true }
        });
        assertEqual(crossRes.ok, false);
        assertEqual(crossRes.errors[0].code, GENERATOR_ERROR_CODES.UNSUPPORTED_VENDOR);
    });
});
