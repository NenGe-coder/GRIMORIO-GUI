import { describe, it, assert, assertEqual } from '../test-harness.js';
import { COMPLETENESS_STATES, SUPPORTED_VENDORS } from '../../src/core/ir/ir-schema.js';
import { loadCapabilityMatrices } from '../../src/core/capabilities/capability-loader.js';
import { createCapabilityRegistry } from '../../src/core/capabilities/capability-registry.js';
import { buildAndGenerateConfig } from '../../src/core/builder/config-builder.js';
import { AUDIT_OBSERVED_STATES, AUDIT_SEVERITIES, AUDIT_STATUSES } from '../../src/core/audit/rule-registry.js';
import {
    importAndAuditConfig,
    readLocalBrowserFileControlled
} from '../../src/core/importer/config-importer.js';

describe('Suite integral Fase 5: Importación local + Redacción + IR + AuditEngine (matrices reales)', () => {
    it('importa configuración Cisco IOS 15.x desde Blob local y audita contra matriz real sin fugas ni falsa verificación', async () => {
        const matricesRes = await loadCapabilityMatrices({
            urls: [
                '../data/capabilities/cisco-ios-15.json',
                '../data/capabilities/mikrotik-ros-7.json'
            ]
        });
        assertEqual(matricesRes.ok, true);

        const realRegistry = createCapabilityRegistry();
        matricesRes.value.forEach((m) => realRegistry.registerMatrix(m));

        const localFile = new Blob(
            [
                [
                    'version 15.3(3)M',
                    'hostname CORE-BRANCH',
                    'enable algorithm-type md5 secret VerySecretEnable1!',
                    'ip ssh version 2',
                    'ip http server',
                    'line vty 0 4',
                    ' transport input telnet ssh',
                    '!',
                    'interface GigabitEthernet0/1',
                    ' switchport mode access',
                    '!',
                    'snmp-server community CommLeak55! RW',
                    'ntp source Loopback0'
                ].join('\n')
            ],
            { type: 'text/plain' }
        );

        const fileRead = await readLocalBrowserFileControlled(localFile);
        assertEqual(fileRead.ok, true);

        const res = importAndAuditConfig({
            inputKind: 'cli',
            rawText: fileRead.value.text,
            sourceMode: 'full',
            targetProfile: {
                vendor: SUPPORTED_VENDORS.CISCO,
                osFamily: 'ios',
                osVersion: '15.3(3)M',
                hardwareFamily: 'Catalyst-L2',
                licenseTier: 'universalk9'
            },
            capabilityRegistry: realRegistry
        });

        assertEqual(res.ok, true);
        assertEqual(res.value.localOnly, true);
        assertEqual(res.value.generationAuthorized, false);
        assertEqual(res.value.commandGenerationExecuted, false);
        assertEqual(res.value.deviceExecutionSupported, false);
        assertEqual(res.value.remoteExecutionAttempted, false);

        const serialized = JSON.stringify(res.value);
        assert(!serialized.includes('VerySecretEnable1!'));
        assert(!serialized.includes('CommLeak55!'));

        // Líneas desconocidas preservadas y completitud partial
        assertEqual(res.value.importResult.document.sourceMetadata.completeness, COMPLETENESS_STATES.PARTIAL);
        assertEqual(res.value.importResult.document.unrecognizedLines.length, 1);
        assert(res.value.importResult.document.unrecognizedLines[0].redactedText.includes('ntp source Loopback0'));

        const findingsById = new Map(res.value.auditReport.findings.map((f) => [f.ruleId, f]));

        // Hallazgos confirmados
        assertEqual(findingsById.get('CISCO-IOS-MGMT-002').status, AUDIT_STATUSES.FAIL);
        assertEqual(findingsById.get('CISCO-IOS-MGMT-002').severity, AUDIT_SEVERITIES.CRITICAL);
        assertEqual(findingsById.get('CISCO-IOS-MGMT-003').status, AUDIT_STATUSES.FAIL);
        assertEqual(findingsById.get('CISCO-IOS-SNMP-001').status, AUDIT_STATUSES.FAIL);
        assertEqual(findingsById.get('CISCO-IOS-AUTH-001').status, AUDIT_STATUSES.FAIL);

        // SSH v2 conforme sigue siendo no verificable porque la matriz real tiene 0 verificadas
        assertEqual(findingsById.get('CISCO-IOS-MGMT-001').status, AUDIT_STATUSES.NOT_EVALUABLE);
        assertEqual(findingsById.get('CISCO-IOS-MGMT-001').observedState, AUDIT_OBSERVED_STATES.NOT_VERIFIABLE);
        assertEqual(findingsById.get('CISCO-IOS-MGMT-001').capabilityVerified, false);

        // switchport mode permanece desconocido -> not-evaluable
        assertEqual(findingsById.get('CISCO-IOS-IF-001').status, AUDIT_STATUSES.NOT_EVALUABLE);
        assertEqual(res.value.auditReport.summary.capabilityVerification.verifiedCapabilitiesCount, 0);

        // Generación real permanece bloqueada para el IR importado
        assertEqual(buildAndGenerateConfig(res.value.importResult.document, realRegistry).ok, false);
    });

    it('importa /export MikroTik RouterOS 7.x truncado con chip CRS1xx sin asumir defaults ni generar comandos', async () => {
        const matricesRes = await loadCapabilityMatrices({
            urls: [
                '../data/capabilities/cisco-ios-15.json',
                '../data/capabilities/mikrotik-ros-7.json'
            ]
        });
        assertEqual(matricesRes.ok, true);

        const realRegistry = createCapabilityRegistry();
        matricesRes.value.forEach((m) => realRegistry.registerMatrix(m));

        const mtExport = [
            '# by RouterOS 7.16',
            '/ip ssh set strong-crypto=no',
            '/ip service set telnet disabled=no',
            '/ip service set ssh address=10.0.0.0/24',
            '/interface bridge add name=br0 vlan-filtering=yes',
            '/interface bridge port add bridge=br0 interface=ether1 hw=yes',
            '/snmp community add name=public security=none read-access=yes',
            '--more--'
        ].join('\n');

        const res = importAndAuditConfig({
            inputKind: 'cli',
            rawText: mtExport,
            sourceMode: 'full',
            targetProfile: {
                vendor: SUPPORTED_VENDORS.MIKROTIK,
                osFamily: 'routeros',
                osVersion: '7.16',
                hardwareFamily: 'CRS1xx'
            },
            capabilityRegistry: realRegistry
        });

        assertEqual(res.ok, true);
        assertEqual(res.value.importResult.document.sourceMetadata.completeness, COMPLETENESS_STATES.TRUNCATED);
        assert(res.value.auditReport.integrityWarnings.some((w) => w.includes('truncated')));

        const findingsById = new Map(res.value.auditReport.findings.map((f) => [f.ruleId, f]));
        assertEqual(findingsById.get('MT-ROS7-MGMT-001').status, AUDIT_STATUSES.FAIL);
        assertEqual(findingsById.get('MT-ROS7-MGMT-002').status, AUDIT_STATUSES.FAIL);
        assertEqual(findingsById.get('MT-ROS7-SNMP-001').status, AUDIT_STATUSES.FAIL);
        // CRS1xx con hw=yes -> fail por incompatibilidad de switch chip heredado
        assertEqual(findingsById.get('MT-ROS7-IF-002').status, AUDIT_STATUSES.FAIL);
        assertEqual(findingsById.get('MT-ROS7-IF-002').severity, AUDIT_SEVERITIES.HIGH);
        // Firewall omitido en config truncada -> not-evaluable, nunca pass
        assertEqual(findingsById.get('MT-ROS7-FW-001').status, AUDIT_STATUSES.NOT_EVALUABLE);
    });

    it('importa JSON IR legado, lo migra, redacta secretos y ejecuta AuditEngine sin generación ni red', async () => {
        const matricesRes = await loadCapabilityMatrices({
            urls: [
                '../data/capabilities/cisco-ios-15.json',
                '../data/capabilities/mikrotik-ros-7.json'
            ]
        });
        assertEqual(matricesRes.ok, true);

        const realRegistry = createCapabilityRegistry();
        matricesRes.value.forEach((m) => realRegistry.registerMatrix(m));

        const legacyJson = JSON.stringify({
            irSchemaVersion: '0.2.0',
            sourceMetadata: {
                irId: 'phase5-json-audit-01',
                createdAt: '2026-12-02T09:10:00Z',
                inputOrigin: 'json-import',
                completeness: COMPLETENESS_STATES.PARTIAL,
                secretsRedactedCount: 0,
                targetProfile: {
                    vendor: SUPPORTED_VENDORS.CISCO,
                    osFamily: 'ios',
                    osVersion: '15.5(1)S',
                    licenseTier: 'universalk9'
                }
            },
            applicabilityByDomain: {},
            domainCompleteness: {},
            sections: {
                managementAccess: {
                    httpEnabled: {
                        knowledgeState: 'present',
                        value: true,
                        provenance: {
                            sourceType: 'cli-line',
                            sourceRef: 'L2',
                            redactedSnippet: 'ip http server',
                            parserRuleId: null,
                            negationObserved: false
                        }
                    }
                },
                localAuthAndAaa: {
                    enableSecret: {
                        knowledgeState: 'present',
                        value: 'RawEnableSecret999!',
                        nonSensitiveMetadata: { algorithm: 'md5' },
                        provenance: {
                            sourceType: 'cli-line',
                            sourceRef: 'L3',
                            redactedSnippet: null,
                            parserRuleId: null,
                            negationObserved: false
                        }
                    }
                }
            },
            unrecognizedLines: []
        });

        const res = importAndAuditConfig({
            inputKind: 'json',
            rawJsonText: legacyJson,
            capabilityRegistry: realRegistry
        });
        assertEqual(res.ok, true);
        assert(!JSON.stringify(res.value).includes('RawEnableSecret999!'));
        assertEqual(res.value.generationAuthorized, false);
        assertEqual(res.value.commandGenerationExecuted, false);

        const byId = new Map(res.value.auditReport.findings.map((f) => [f.ruleId, f]));
        assertEqual(byId.get('CISCO-IOS-MGMT-003').status, AUDIT_STATUSES.FAIL);
        assertEqual(byId.get('CISCO-IOS-AUTH-001').status, AUDIT_STATUSES.FAIL);
    });
});
