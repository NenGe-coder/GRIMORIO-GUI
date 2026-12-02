import { describe, it, assert, assertEqual } from '../test-harness.js';
import {
    COMPLETENESS_STATES,
    REDACTED_MARKER,
    SUPPORTED_VENDORS
} from '../../src/core/ir/ir-schema.js';
import {
    auditPlanWithConfigBuilder,
    buildAndGenerateConfig,
    buildIrFromGuidedDraft
} from '../../src/core/builder/config-builder.js';
import { loadCapabilityMatrices } from '../../src/core/capabilities/capability-loader.js';
import { createCapabilityRegistry } from '../../src/core/capabilities/capability-registry.js';
import { AUDIT_OBSERVED_STATES, AUDIT_STATUSES } from '../../src/core/audit/rule-registry.js';

describe('Suite integral Fase 4: Matrices reales + ConfigBuilder + AuditEngine + GenerationGate', () => {
    it('audita Cisco IOS 15.x contra matriz real sin promover provisionales ni desbloquear GenerationGate', async () => {
        const matricesRes = await loadCapabilityMatrices({
            urls: [
                '../data/capabilities/cisco-ios-15.json',
                '../data/capabilities/mikrotik-ros-7.json'
            ]
        });
        assertEqual(matricesRes.ok, true);

        const realRegistry = createCapabilityRegistry();
        for (const m of matricesRes.value) {
            assertEqual(m.stats.verifiedCount, 0);
            assertEqual(realRegistry.registerMatrix(m).ok, true);
        }

        const draftRes = buildIrFromGuidedDraft({
            irId: 'phase4-int-cisco',
            createdAt: '2026-12-02T01:00:00Z',
            completeness: COMPLETENESS_STATES.PARTIAL,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.CISCO,
                osFamily: 'ios',
                osVersion: '15.5(1)S',
                hardwareFamily: 'Catalyst-L2',
                licenseTier: 'universalk9'
            },
            fields: [
                {
                    controlId: 'ssh-ver',
                    domain: 'managementAccess',
                    field: 'sshVersion',
                    value: 2,
                    valueType: 'integer'
                },
                {
                    controlId: 'http-srv',
                    domain: 'managementAccess',
                    field: 'httpEnabled',
                    value: true,
                    valueType: 'boolean'
                },
                {
                    controlId: 'enable-alg',
                    domain: 'localAuthAndAaa',
                    field: 'enableSecret',
                    isRedacted: true,
                    nonSensitiveMetadata: { algorithm: 'md5' }
                }
            ]
        });
        assertEqual(draftRes.ok, true);

        const auditedRes = auditPlanWithConfigBuilder(draftRes.value.document, realRegistry);
        assertEqual(auditedRes.ok, true);

        // GenerationGate stays strictly blocked for real matrices
        assertEqual(auditedRes.value.generationAuthorized, false);
        assertEqual(auditedRes.value.deviceExecutionSupported, false);
        assertEqual(auditedRes.value.remoteExecutionAttempted, false);
        assertEqual(buildAndGenerateConfig(draftRes.value.document, realRegistry).ok, false);

        const report = auditedRes.value.auditReport;
        const byId = new Map(report.findings.map((f) => [f.ruleId, f]));

        // Compliant field on provisional capability MUST NOT yield pass
        assertEqual(byId.get('CISCO-IOS-MGMT-001').status, AUDIT_STATUSES.NOT_EVALUABLE);
        assertEqual(byId.get('CISCO-IOS-MGMT-001').observedState, AUDIT_OBSERVED_STATES.NOT_VERIFIABLE);
        assertEqual(byId.get('CISCO-IOS-MGMT-001').capabilityVerified, false);
        assert(byId.get('CISCO-IOS-MGMT-001').docReferences.length >= 1);

        // Confirmed misconfigurations still yield FAIL with documentary evidence
        assertEqual(byId.get('CISCO-IOS-MGMT-003').status, AUDIT_STATUSES.FAIL);
        assertEqual(byId.get('CISCO-IOS-AUTH-001').status, AUDIT_STATUSES.FAIL);
        assertEqual(byId.get('CISCO-IOS-AUTH-001').evidence.safeValueSummary, REDACTED_MARKER);
    });

    it('audita MikroTik RouterOS 7.x contra matriz real distinguiendo chip 88E6393X vs ausencia de hardware', async () => {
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
            irId: 'phase4-int-mikrotik',
            createdAt: '2026-12-02T01:00:00Z',
            completeness: COMPLETENESS_STATES.PARTIAL,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.MIKROTIK,
                osFamily: 'routeros',
                osVersion: '7.16'
            },
            fields: [
                {
                    controlId: 'ssh-crypto',
                    domain: 'managementAccess',
                    field: 'sshStrongCrypto',
                    value: false,
                    valueType: 'boolean'
                },
                {
                    controlId: 'hw-offload',
                    domain: 'interfacesAndSegmentation',
                    field: 'bridgeVlanHardwareOffload',
                    value: { bridgeName: 'bridge1', interface: 'ether1', hw: true },
                    valueType: 'object'
                },
                {
                    controlId: 'fw-filter',
                    domain: 'l3Filtering',
                    field: 'firewallFilter',
                    value: [{ chain: 'forward', action: 'accept' }],
                    valueType: 'array'
                }
            ]
        });
        assertEqual(draftRes.ok, true);

        const auditedRes = auditPlanWithConfigBuilder(draftRes.value.document, realRegistry);
        assertEqual(auditedRes.ok, true);
        assertEqual(auditedRes.value.generationAuthorized, false);

        const byId = new Map(auditedRes.value.auditReport.findings.map((f) => [f.ruleId, f]));
        assertEqual(byId.get('MT-ROS7-MGMT-001').status, AUDIT_STATUSES.FAIL);
        assertEqual(byId.get('MT-ROS7-FW-001').status, AUDIT_STATUSES.FAIL);

        // Without switch chip in hardwareFamily, HW offload must be not-evaluable / not-verifiable
        assertEqual(byId.get('MT-ROS7-IF-002').status, AUDIT_STATUSES.NOT_EVALUABLE);
        assertEqual(byId.get('MT-ROS7-IF-002').observedState, AUDIT_OBSERVED_STATES.NOT_VERIFIABLE);
        assertEqual(auditedRes.value.auditReport.summary.capabilityVerification.verifiedCapabilitiesCount, 0);
    });
});
