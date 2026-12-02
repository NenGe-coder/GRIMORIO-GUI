import { describe, it, assert, assertEqual } from '../test-harness.js';
import {
    COMPLETENESS_STATES,
    SUPPORTED_VENDORS
} from '../../src/core/ir/ir-schema.js';
import {
    buildIrFromGuidedDraft,
    buildAndGenerateConfig
} from '../../src/core/builder/config-builder.js';
import { loadCapabilityMatrices } from '../../src/core/capabilities/capability-loader.js';
import { createCapabilityRegistry } from '../../src/core/capabilities/capability-registry.js';
import { GATE_ERROR_CODES } from '../../src/core/generation/generation-gate.js';

function createSyntheticVerifiedBothRegistry() {
    const registry = createCapabilityRegistry();
    const ciscoRef = {
        publisher: 'Cisco Systems',
        officialUrl: 'https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/s1/sec-s1-cr-book/sec-s1-cr-i3.html',
        documentTitle: 'Synthetic Cisco Fixture',
        sectionOrCommand: 'ip ssh version',
        applicableVersion: 'Cisco IOS 15.5(1)S',
        sourceVerification: 'direct-url-observed-in-search'
    };
    registry.registerMatrix({
        matrixSchemaVersion: '1.2.0',
        vendor: 'cisco',
        osFamily: 'ios',
        targetVersionScope: '15.x',
        profileStatus: 'verified',
        capabilities: [
            {
                capabilityId: 'mgmt.ssh.version_enforcement',
                domain: 'managementAccess',
                featureName: 'SSH v2',
                introducedIn: '15.x',
                documentedVersionScope: 'Cisco IOS 15.5(1)S',
                validatedVersion: '15.5(1)S',
                osVersionConstraint: '15.x',
                hardwareFamily: 'IOS 15.x',
                releaseConstraints: ['Fixture sintético'],
                cryptoPackageRequirements: ['Requiere paquete -k9'],
                compatibility: 'test-only',
                documentedSyntax: ['ip ssh version 2'],
                commandMode: 'global (config#)',
                docReferences: [ciscoRef],
                testFixtureIds: ['fixture-int-cisco-ssh'],
                verificationStatus: 'verified'
            }
        ]
    });
    return registry;
}

describe('Suite integral Fase 3 Etapa 3: ConfigBuilder + GenerationGate + Generadores', () => {
    it('mantiene bloqueado buildAndGenerateConfig contra las matrices reales de producción (0 verificadas)', async () => {
        const matricesRes = await loadCapabilityMatrices({
            urls: [
                '../data/capabilities/cisco-ios-15.json',
                '../data/capabilities/mikrotik-ros-7.json'
            ]
        });
        assertEqual(matricesRes.ok, true);

        const realRegistry = createCapabilityRegistry();
        matricesRes.value.forEach((m) => realRegistry.registerMatrix(m));

        const draftRes = buildIrFromGuidedDraft({
            irId: 'stage3-real-blocked',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.CISCO,
                osFamily: 'ios',
                osVersion: '15.5(1)S',
                licenseTier: 'universalk9'
            },
            fields: [
                {
                    controlId: 'ssh-ver',
                    domain: 'managementAccess',
                    field: 'sshVersion',
                    value: 2,
                    valueType: 'integer'
                }
            ]
        });
        assertEqual(draftRes.ok, true);

        const genRes = buildAndGenerateConfig(draftRes.value.document, realRegistry);
        assertEqual(genRes.ok, false);
        assertEqual(genRes.errors[0].code, GATE_ERROR_CODES.GENERATION_BLOCKED);
    });

    it('integra borrador guiado -> IR -> ConfigBuilder -> GenerationGate -> Generador con fixture sintético verificado', () => {
        const synthRegistry = createSyntheticVerifiedBothRegistry();

        const draftRes = buildIrFromGuidedDraft({
            irId: 'stage3-synth-ok',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.CISCO,
                osFamily: 'ios',
                osVersion: '15.5(1)S',
                licenseTier: 'universalk9'
            },
            fields: [
                {
                    controlId: 'ssh-ver',
                    domain: 'managementAccess',
                    field: 'sshVersion',
                    value: 2,
                    valueType: 'integer'
                }
            ]
        });
        assertEqual(draftRes.ok, true);

        const genRes = buildAndGenerateConfig(draftRes.value.document, synthRegistry);
        assertEqual(genRes.ok, true);
        assertEqual(genRes.value.commandGenerationExecuted, true);
        assertEqual(genRes.value.deviceExecutionSupported, false);
        assertEqual(genRes.value.remoteExecutionAttempted, false);
        assertEqual(genRes.value.generatedConfig.commands[0], 'ip ssh version 2');
        assert(genRes.value.generatedConfig.warnings.length === 1);
    });
});
