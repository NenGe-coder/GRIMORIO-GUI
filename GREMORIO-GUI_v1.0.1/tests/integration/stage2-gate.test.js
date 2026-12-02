import { describe, it, assert, assertEqual } from '../test-harness.js';
import {
    COMPLETENESS_STATES,
    KNOWLEDGE_STATES,
    SUPPORTED_VENDORS
} from '../../src/core/ir/ir-schema.js';
import {
    buildIrFromGuidedDraft,
    buildGenerationAuthorizedPlan
} from '../../src/core/builder/config-builder.js';
import { loadCapabilityMatrices } from '../../src/core/capabilities/capability-loader.js';
import { createCapabilityRegistry } from '../../src/core/capabilities/capability-registry.js';
import { GATE_ERROR_CODES } from '../../src/core/generation/generation-gate.js';

describe('Suite integral Fase 3 Etapa 2: ConfigBuilder + CapabilityRegistry + GenerationGate', () => {
    it('integra matrices reales con ConfigBuilder manteniendo bloqueada la generación sin inventar comandos', async () => {
        const matricesRes = await loadCapabilityMatrices({
            urls: [
                '../data/capabilities/cisco-ios-15.json',
                '../data/capabilities/mikrotik-ros-7.json'
            ]
        });
        assertEqual(matricesRes.ok, true);

        const registry = createCapabilityRegistry();
        matricesRes.value.forEach((m) => registry.registerMatrix(m));

        const draftRes = buildIrFromGuidedDraft({
            irId: 'stage2-int-01',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.MIKROTIK,
                osFamily: 'routeros',
                osVersion: '7.16',
                hardwareFamily: '88E6393X',
                licenseTier: null
            },
            fields: [
                {
                    controlId: 'mk-ssh',
                    domain: 'managementAccess',
                    field: 'sshStrongCrypto',
                    value: 'yes',
                    valueType: 'boolean'
                },
                {
                    controlId: 'mk-vlan-hw',
                    domain: 'interfacesAndSegmentation',
                    field: 'bridgeVlanHardwareOffload',
                    value: true,
                    valueType: 'boolean'
                },
                {
                    controlId: 'mk-ntp',
                    domain: 'loggingAndNtp',
                    field: 'ntpClient',
                    knowledgeState: KNOWLEDGE_STATES.UNKNOWN
                }
            ]
        });
        assertEqual(draftRes.ok, true);

        const strictPlan = buildGenerationAuthorizedPlan(draftRes.value.document, registry, {
            requireComplete: true,
            enforceGate: true
        });
        assertEqual(strictPlan.ok, false);
        assertEqual(strictPlan.errors[0].code, GATE_ERROR_CODES.GENERATION_BLOCKED);

        const inspectionPlan = buildGenerationAuthorizedPlan(draftRes.value.document, registry, {
            requireComplete: true,
            enforceGate: false
        });
        assertEqual(inspectionPlan.ok, true);
        assertEqual(inspectionPlan.value.generationAuthorized, false);
        assertEqual(inspectionPlan.value.commandGenerationExecuted, false);
        assertEqual(inspectionPlan.value.deviceExecutionSupported, false);
        assertEqual(inspectionPlan.value.generationGate.blockedFields.length, 2);
        assertEqual(inspectionPlan.value.generationGate.unknownFields.length, 1);
        assert(
            inspectionPlan.value.generationGate.blockedFields.every(
                (item) => item.reason === 'provisional-or-unverified-capability'
            )
        );
    });
});
