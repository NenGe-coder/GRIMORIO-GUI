import { describe, it, assert, assertEqual } from '../test-harness.js';
import {
    COMPLETENESS_STATES,
    REDACTED_MARKER,
    SUPPORTED_VENDORS
} from '../../src/core/ir/ir-schema.js';
import {
    createProvenance,
    createPresentValue,
    createIrDocument
} from '../../src/core/ir/ir-value.js';
import { createCapabilityRegistry } from '../../src/core/capabilities/capability-registry.js';
import {
    AUDIT_ENGINE_ERROR_CODES,
    auditConfigurationIr,
    createDefaultRuleRegistry
} from '../../src/core/audit/audit-engine.js';
import {
    AUDIT_OBSERVED_STATES,
    AUDIT_SEVERITIES,
    AUDIT_STATUSES,
    createRuleRegistry
} from '../../src/core/audit/rule-registry.js';

function createMikroTikAuditRegistry({ verificationStatus = 'verified' } = {}) {
    const isVerified = verificationStatus === 'verified';
    const reg = createCapabilityRegistry();
    const ref = {
        publisher: 'MikroTik',
        officialUrl: 'https://help.mikrotik.com/docs/spaces/ROS/pages/3284999/SSH',
        documentTitle: 'Synthetic MikroTik Audit Matrix',
        sectionOrCommand: 'test-only',
        applicableVersion: 'RouterOS 7.16',
        sourceVerification: 'direct-url-observed-in-search'
    };
    const mk = (capabilityId, domain) => ({
        capabilityId,
        domain,
        featureName: capabilityId,
        introducedIn: 'RouterOS v7',
        documentedVersionScope: 'RouterOS 7.16',
        validatedVersion: isVerified ? '7.16' : null,
        osVersionConstraint: '7.x',
        hardwareFamily: '88E6393X',
        releaseConstraints: ['Fixture sintético exclusivo de pruebas'],
        cryptoPackageRequirements: ['Ninguna'],
        compatibility: 'test-only',
        documentedSyntax: ['synthetic'],
        commandMenu: '/test',
        docReferences: [ref],
        testFixtureIds: isVerified ? ['audit-engine-test'] : [],
        verificationStatus
    });

    reg.registerMatrix({
        matrixSchemaVersion: '1.2.0',
        vendor: 'mikrotik',
        osFamily: 'routeros',
        targetVersionScope: '7.x',
        profileStatus: isVerified ? 'verified' : 'provisional',
        capabilities: [
            mk('mgmt.ssh.strong_crypto', 'managementAccess'),
            mk('mgmt.ip_services', 'managementAccess'),
            mk('auth.management_aaa', 'localAuthAndAaa'),
            mk('logging.rules_and_remote_actions', 'loggingAndNtp'),
            mk('time.ntp_client', 'loggingAndNtp'),
            mk('snmp.service_and_v3_communities', 'snmp'),
            mk('interfaces.bridge_vlan_filtering', 'interfacesAndSegmentation'),
            mk('interfaces.bridge_vlan_hardware_offload', 'interfacesAndSegmentation'),
            mk('filtering.ip_firewall_filter', 'l3Filtering')
        ]
    });

    return reg;
}

describe('AuditEngine — Reporte determinista, redacción y advertencias (Fase 4)', () => {
    it('rechaza versiones fuera de alcance objetivo (v6/v12) sin extrapolar reglas', () => {
        const capReg = createMikroTikAuditRegistry({ verificationStatus: 'verified' });
        const prov = createProvenance({ sourceType: 'builder-field', sourceRef: 'f1' });
        const irV6 = createIrDocument({
            irId: 'mt-v6-reject',
            createdAt: '2026-12-02T01:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.MIKROTIK,
                osFamily: 'routeros',
                osVersion: '6.49.10'
            },
            sections: {
                managementAccess: {
                    sshStrongCrypto: createPresentValue(true, prov)
                }
            }
        });

        const res = auditConfigurationIr(irV6, { capabilityRegistry: capReg });
        assertEqual(res.ok, false);
        assertEqual(res.errors[0].code, AUDIT_ENGINE_ERROR_CODES.UNSUPPORTED_VERSION);
    });

    it('emite advertencias de completitud truncated/partial y no marca campos ausentes como pass', () => {
        const capReg = createMikroTikAuditRegistry({ verificationStatus: 'verified' });
        const prov = createProvenance({ sourceType: 'builder-field', sourceRef: 'f2' });
        const irTruncated = createIrDocument({
            irId: 'mt-truncated',
            createdAt: '2026-12-02T01:00:00Z',
            completeness: COMPLETENESS_STATES.TRUNCATED,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.MIKROTIK,
                osFamily: 'routeros',
                osVersion: '7.16',
                hardwareFamily: '88E6393X'
            },
            sections: {
                managementAccess: {
                    sshStrongCrypto: createPresentValue(true, prov)
                }
            }
        });

        const res = auditConfigurationIr(irTruncated, { capabilityRegistry: capReg });
        assertEqual(res.ok, true);
        assertEqual(res.value.completeness, COMPLETENESS_STATES.TRUNCATED);
        assertEqual(res.value.summary.byStatus[AUDIT_STATUSES.PASS], 1);
        assert(res.value.summary.byStatus[AUDIT_STATUSES.NOT_EVALUABLE] >= 7);
        assert(res.value.integrityWarnings.some((w) => w.includes('truncated')));
        assertEqual(res.value.deviceExecutionSupported, false);
        assertEqual(res.value.remoteExecutionAttempted, false);
        assertEqual(res.value.commandGenerationExecuted, false);
    });

    it('redacta secretos en hallazgos, evidencia y procedencia incluso ante reglas personalizadas con fuga', () => {
        const capReg = createMikroTikAuditRegistry({ verificationStatus: 'verified' });
        const customReg = createRuleRegistry();
        customReg.register({
            ruleId: 'MT-CUSTOM-SECRET-LEAK-TEST',
            vendor: 'mikrotik',
            osFamily: 'routeros',
            domain: 'localAuthAndAaa',
            affectedField: 'localAuthAndAaa.managementAaa',
            capabilityId: 'auth.management_aaa',
            severity: AUDIT_SEVERITIES.HIGH,
            title: 'Regla de prueba de redacción',
            description: 'Verifica sanitización ante fuga en output de regla.',
            recommendation: 'No exponer radius-server key Sup3rSecretRadiusKey! en reportes.',
            evaluate() {
                return {
                    status: AUDIT_STATUSES.FAIL,
                    observedState: AUDIT_OBSERVED_STATES.NON_COMPLIANT,
                    severity: AUDIT_SEVERITIES.HIGH,
                    justification: 'Se filtró enable secret 9 $9$SecretLeak123! desde texto crudo.'
                };
            }
        });

        const provWithLeak = createProvenance({
            sourceType: 'cli-line',
            sourceRef: 'L12',
            redactedSnippet: 'snmp-server community PublicLeak99 RO'
        });

        const ir = createIrDocument({
            irId: 'mt-secret-leak-check',
            createdAt: '2026-12-02T01:00:00Z',
            completeness: COMPLETENESS_STATES.PARTIAL,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.MIKROTIK,
                osFamily: 'routeros',
                osVersion: '7.16'
            },
            sections: {
                localAuthAndAaa: {
                    managementAaa: createPresentValue({ useRadius: true, accounting: false }, provWithLeak)
                }
            }
        });

        const res = auditConfigurationIr(ir, {
            capabilityRegistry: capReg,
            ruleRegistry: customReg
        });
        assertEqual(res.ok, true);
        const serialized = JSON.stringify(res.value);
        assert(!serialized.includes('Sup3rSecretRadiusKey!'));
        assert(!serialized.includes('SecretLeak123!'));
        assert(!serialized.includes('PublicLeak99'));
        assert(serialized.includes(REDACTED_MARKER));
    });

    it('es determinista en ejecuciones repetidas y distingue estrictamente provisional vs verified', () => {
        const defReg = createDefaultRuleRegistry();
        assertEqual(defReg.ok, true);

        const provCapReg = createMikroTikAuditRegistry({ verificationStatus: 'provisional' });
        const verCapReg = createMikroTikAuditRegistry({ verificationStatus: 'verified' });
        const prov = createProvenance({ sourceType: 'builder-field', sourceRef: 'det-1' });

        const irCompliantSubset = createIrDocument({
            irId: 'mt-det',
            createdAt: '2026-12-02T01:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.MIKROTIK,
                osFamily: 'routeros',
                osVersion: '7.16',
                hardwareFamily: '88E6393X'
            },
            sections: {
                managementAccess: {
                    sshStrongCrypto: createPresentValue(true, prov),
                    ipServices: createPresentValue(
                        [{ name: 'ssh', disabled: false, address: ['192.0.2.0/24'] }],
                        prov
                    )
                }
            }
        });

        const provRun1 = auditConfigurationIr(irCompliantSubset, { capabilityRegistry: provCapReg });
        const provRun2 = auditConfigurationIr(irCompliantSubset, { capabilityRegistry: provCapReg });
        assertEqual(provRun1.ok, true);
        assertEqual(provRun2.ok, true);
        assertEqual(JSON.stringify(provRun1.value), JSON.stringify(provRun2.value));
        assertEqual(provRun1.value.summary.byStatus[AUDIT_STATUSES.PASS], 0);
        assert(provRun1.value.summary.capabilityVerification.provisionalFindingsCount > 0);

        const verRun = auditConfigurationIr(irCompliantSubset, { capabilityRegistry: verCapReg });
        assertEqual(verRun.ok, true);
        assertEqual(verRun.value.summary.byStatus[AUDIT_STATUSES.PASS], 2);
        assertEqual(verRun.value.summary.byStatus[AUDIT_STATUSES.NOT_EVALUABLE], 7);
        assertEqual(verRun.value.summary.capabilityVerification.verifiedCapabilitiesCount, 9);
    });
});
