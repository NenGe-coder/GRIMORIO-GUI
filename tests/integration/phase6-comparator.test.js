import { describe, it, assert, assertEqual } from '../test-harness.js';
import { SUPPORTED_VENDORS } from '../../src/core/ir/ir-schema.js';
import { loadCapabilityMatrices } from '../../src/core/capabilities/capability-loader.js';
import { createCapabilityRegistry } from '../../src/core/capabilities/capability-registry.js';
import { buildAndGenerateConfig } from '../../src/core/builder/config-builder.js';
import { importCliConfigText } from '../../src/core/importer/config-importer.js';
import { compareIrDocumentsWithAudit } from '../../src/core/comparator/ir-comparator.js';
import { CHANGE_TYPES } from '../../src/core/comparator/difference-engine.js';
import { SECURITY_DIRECTIONS, SECURITY_IMPACTS } from '../../src/core/comparator/change-classifier.js';

describe('Suite integral Fase 6: Importación CLI -> Comparador IR + AuditEngine (matrices reales)', () => {
    it('compara dos configuraciones Cisco IOS importadas correlacionando auditoría sin promover capacidades ni filtrar secretos', async () => {
        const matricesRes = await loadCapabilityMatrices({
            urls: [
                '../data/capabilities/cisco-ios-15.json',
                '../data/capabilities/mikrotik-ros-7.json'
            ]
        });
        assertEqual(matricesRes.ok, true);

        const realRegistry = createCapabilityRegistry();
        matricesRes.value.forEach((m) => realRegistry.registerMatrix(m));

        const insecureCli = [
            'version 15.5',
            'hostname R-INSECURE',
            'enable algorithm-type md5 secret OldSecretMd5!',
            'ip ssh version 1',
            'ip http server',
            'line vty 0 4',
            ' transport input telnet ssh',
            '!',
            'snmp-server community PublicSecretOld! RW',
            'router ospf 1'
        ].join('\n');

        const hardenedCli = [
            'version 15.5',
            'hostname R-INSECURE',
            'enable algorithm-type scrypt secret NewStrongSecret99!',
            'ip ssh version 2',
            'no ip http server',
            'line vty 0 4',
            ' transport input ssh',
            '!',
            'snmp-server community NewSecretAcl! RO 10',
            'router bgp 65100'
        ].join('\n');

        const baseImp = importCliConfigText({
            irId: 'cmp-cisco-base',
            createdAt: '2026-12-02T09:20:00Z',
            rawText: insecureCli,
            sourceMode: 'full',
            targetProfile: {
                vendor: SUPPORTED_VENDORS.CISCO,
                osFamily: 'ios',
                osVersion: '15.5(1)S',
                licenseTier: 'universalk9'
            }
        });
        assertEqual(baseImp.ok, true);

        const targetImp = importCliConfigText({
            irId: 'cmp-cisco-target',
            createdAt: '2026-12-02T09:20:00Z',
            rawText: hardenedCli,
            sourceMode: 'full',
            targetProfile: {
                vendor: SUPPORTED_VENDORS.CISCO,
                osFamily: 'ios',
                osVersion: '15.5(1)S',
                licenseTier: 'universalk9'
            }
        });
        assertEqual(targetImp.ok, true);

        const cmpAuditRes = compareIrDocumentsWithAudit(
            baseImp.value.document,
            targetImp.value.document,
            { capabilityRegistry: realRegistry }
        );
        assertEqual(cmpAuditRes.ok, true);

        const serialized = JSON.stringify(cmpAuditRes.value);
        assert(!serialized.includes('OldSecretMd5!'));
        assert(!serialized.includes('NewStrongSecret99!'));
        assert(!serialized.includes('PublicSecretOld!'));
        assert(!serialized.includes('NewSecretAcl!'));

        assertEqual(cmpAuditRes.value.localOnly, true);
        assertEqual(cmpAuditRes.value.generationAuthorized, false);
        assertEqual(cmpAuditRes.value.commandGenerationExecuted, false);
        assertEqual(cmpAuditRes.value.deviceExecutionSupported, false);
        assertEqual(cmpAuditRes.value.remoteExecutionAttempted, false);

        const rep = cmpAuditRes.value.comparisonReport;
        const byPath = new Map(rep.differences.map((d) => [d.canonicalPath, d]));

        assertEqual(byPath.get('managementAccess.httpEnabled').changeType, CHANGE_TYPES.MODIFIED);
        assertEqual(byPath.get('managementAccess.httpEnabled').securityDirection, SECURITY_DIRECTIONS.HARDENING);
        assertEqual(byPath.get('managementAccess.httpEnabled').auditCorrelation.capabilityVerified, false);

        assertEqual(byPath.get('managementAccess.vtyTransportInput').changeType, CHANGE_TYPES.MODIFIED);
        assertEqual(byPath.get('managementAccess.vtyTransportInput').securityDirection, SECURITY_DIRECTIONS.HARDENING);

        assertEqual(byPath.get('localAuthAndAaa.enableSecret').changeType, CHANGE_TYPES.MODIFIED);
        assertEqual(byPath.get('localAuthAndAaa.enableSecret').secretEqualityVerified, false);

        assertEqual(byPath.get('snmp.communities').securityDirection, SECURITY_DIRECTIONS.HARDENING);

        // Reducción confirmada de hallazgos fail en AuditEngine tras endurecimiento
        assert(rep.auditComparison.failDelta < 0);

        // Líneas no reconocidas conservadas para revisión humana
        assertEqual(rep.unrecognizedLinesComparison.baselineLines.length, 1);
        assertEqual(rep.unrecognizedLinesComparison.targetLines.length, 1);

        // Generación real permanece bloqueada (0 verificadas)
        assertEqual(buildAndGenerateConfig(targetImp.value.document, realRegistry).ok, false);
    });

    it('compara dos configuraciones MikroTik RouterOS 7.x detectando debilitamiento en firewall y /ip/service', async () => {
        const matricesRes = await loadCapabilityMatrices({
            urls: [
                '../data/capabilities/cisco-ios-15.json',
                '../data/capabilities/mikrotik-ros-7.json'
            ]
        });
        assertEqual(matricesRes.ok, true);

        const realRegistry = createCapabilityRegistry();
        matricesRes.value.forEach((m) => realRegistry.registerMatrix(m));

        const mtGood = [
            '# by RouterOS 7.16',
            '/ip ssh set strong-crypto=yes',
            '/ip service set telnet disabled=yes',
            '/ip service set ssh disabled=no address=10.10.0.0/24',
            '/ip firewall filter add chain=input action=drop in-interface=ether1'
        ].join('\n');

        const mtWeak = [
            '# by RouterOS 7.16',
            '/ip ssh set strong-crypto=no',
            '/ip service set telnet disabled=no',
            '/ip service set ssh disabled=no address=10.10.0.0/24',
            '/ip firewall filter add chain=forward action=accept'
        ].join('\n');

        const impGood = importCliConfigText({
            irId: 'cmp-mt-good',
            createdAt: '2026-12-02T09:20:00Z',
            rawText: mtGood,
            sourceMode: 'full',
            targetProfile: { vendor: SUPPORTED_VENDORS.MIKROTIK, osFamily: 'routeros', osVersion: '7.16', hardwareFamily: '88E6393X' }
        });
        const impWeak = importCliConfigText({
            irId: 'cmp-mt-weak',
            createdAt: '2026-12-02T09:20:00Z',
            rawText: mtWeak,
            sourceMode: 'full',
            targetProfile: { vendor: SUPPORTED_VENDORS.MIKROTIK, osFamily: 'routeros', osVersion: '7.16', hardwareFamily: '88E6393X' }
        });
        assertEqual(impGood.ok, true);
        assertEqual(impWeak.ok, true);

        const cmpRes = compareIrDocumentsWithAudit(
            impGood.value.document,
            impWeak.value.document,
            { capabilityRegistry: realRegistry }
        );
        assertEqual(cmpRes.ok, true);

        const rep = cmpRes.value.comparisonReport;
        const byPath = new Map(rep.differences.map((d) => [d.canonicalPath, d]));
        assertEqual(byPath.get('managementAccess.sshStrongCrypto').securityDirection, SECURITY_DIRECTIONS.WEAKENING);
        assertEqual(byPath.get('managementAccess.ipServices').securityImpact, SECURITY_IMPACTS.CRITICAL);
        assertEqual(byPath.get('managementAccess.ipServices').securityDirection, SECURITY_DIRECTIONS.WEAKENING);
        assertEqual(byPath.get('l3Filtering.firewallFilter').securityDirection, SECURITY_DIRECTIONS.WEAKENING);
        assert(rep.auditComparison.failDelta > 0);
    });
});
