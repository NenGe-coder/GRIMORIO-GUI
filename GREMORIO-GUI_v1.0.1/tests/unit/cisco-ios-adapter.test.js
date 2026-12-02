import { describe, it, assert, assertEqual } from '../test-harness.js';
import { COMPLETENESS_STATES, KNOWLEDGE_STATES, REDACTED_MARKER, SUPPORTED_VENDORS } from '../../src/core/ir/ir-schema.js';
import { createParserRegistry, parseWithEngine, parseAndNormalizeToIr, PARSER_ERROR_CODES } from '../../src/core/parser/parser-engine.js';
import { ciscoIosParserAdapter } from '../../src/core/parser/adapters/cisco-ios-adapter.js';
import { NORMALIZER_ERROR_CODES } from '../../src/core/normalizer/ir-normalizer.js';

describe('Adaptador Cisco IOS 15.x — Análisis controlado y seguridad (Fase 5)', () => {
    it('rechaza entradas RouterOS, versiones fuera de alcance (12.x/17.x) y ruido no Cisco', () => {
        const reg = createParserRegistry();
        reg.register(ciscoIosParserAdapter);

        const routerOsRes = parseWithEngine(reg, {
            rawText: '/ip/ssh set strong-crypto=yes\n/ip/service set telnet disabled=yes',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S' }
        });
        assertEqual(routerOsRes.ok, false);
        assertEqual(routerOsRes.errors[0].code, PARSER_ERROR_CODES.DETECTION_REJECTED);

        const ios12Res = parseWithEngine(reg, {
            rawText: 'version 12.4\nhostname LEGACY-R1\nip ssh version 2',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S' }
        });
        assertEqual(ios12Res.ok, false);
        assertEqual(ios12Res.errors[0].code, PARSER_ERROR_CODES.DETECTION_REJECTED);

        const noiseRes = parseWithEngine(reg, {
            rawText: 'lorem ipsum random text line 1\nanother unknown line',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S' }
        });
        assertEqual(noiseRes.ok, false);
        assertEqual(noiseRes.errors[0].code, PARSER_ERROR_CODES.DETECTION_REJECTED);
    });

    it('analiza directivas documentadas, bloques VTY/ACL, redacta secretos y conserva unrecognizedLines con procedencia', () => {
        const reg = createParserRegistry();
        reg.register(ciscoIosParserAdapter);

        const config = [
            '!',
            'version 15.5',
            'hostname EDGE-IOS-01',
            'ip domain-name lab.internal',
            'service password-encryption',
            'aaa new-model',
            'enable algorithm-type scrypt secret Sup3rSecretEnable99!',
            'username netadmin privilege 15 algorithm-type sha256 secret Adm1nPass!99',
            'ip ssh version 2',
            'no ip http server',
            'ip http secure-server',
            'logging buffered 16384 informational',
            'logging host 192.0.2.50',
            'service timestamps log datetime msec localtime show-timezone',
            'ntp server 192.0.2.10 prefer',
            'snmp-server community SecretCommRO RO 10',
            'ip access-list standard MGMT-VTY',
            ' permit 10.10.0.0 0.0.0.255 log',
            ' deny any log',
            ' exit',
            'line vty 0 4',
            ' transport input ssh',
            ' exec-timeout 5 0',
            '!',
            'router ospf 1',
            ' network 10.0.0.0 0.0.0.255 area 0'
        ].join('\n');

        const res = parseAndNormalizeToIr(reg, {
            irId: 'cisco-adapter-01',
            createdAt: '2026-12-02T09:00:00Z',
            sourceMode: 'full',
            rawText: config,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.CISCO,
                osFamily: 'ios',
                osVersion: '15.5(1)S',
                licenseTier: 'universalk9'
            }
        });

        assertEqual(res.ok, true);
        const doc = res.value.document;
        const serialized = JSON.stringify(doc);

        // Ningún secreto literal debe sobrevivir en valores, metadata, provenance o unrecognizedLines
        assert(!serialized.includes('Sup3rSecretEnable99!'));
        assert(!serialized.includes('Adm1nPass!99'));
        assert(!serialized.includes('SecretCommRO'));
        assert(doc.sourceMetadata.secretsRedactedCount >= 3);

        // Campos parseados y procedencia exacta
        assertEqual(doc.sections.managementAccess.hostname.value, 'EDGE-IOS-01');
        assertEqual(doc.sections.managementAccess.hostname.provenance.sourceRef, 'L3');
        assertEqual(doc.sections.managementAccess.sshVersion.value, 2);
        assertEqual(doc.sections.managementAccess.httpEnabled.knowledgeState, KNOWLEDGE_STATES.NULL);
        assertEqual(doc.sections.managementAccess.httpsEnabled.value, true);
        assertEqual(doc.sections.managementAccess.vtyTransportInput.value.firstLine, 0);
        assertEqual(doc.sections.managementAccess.vtyTransportInput.value.lastLine, 4);
        assertEqual(doc.sections.managementAccess.vtyTransportInput.value.protocols[0], 'ssh');

        // Credenciales redactadas conservando metadatos no sensibles para auditoría
        assertEqual(doc.sections.localAuthAndAaa.enableSecret.value, null);
        assertEqual(doc.sections.localAuthAndAaa.enableSecret.redaction.isRedacted, true);
        assertEqual(doc.sections.localAuthAndAaa.enableSecret.nonSensitiveMetadata.algorithm, 'scrypt');
        assertEqual(doc.sections.snmp.communities.value, null);
        assertEqual(doc.sections.snmp.communities.redaction.isRedacted, true);
        assertEqual(doc.sections.snmp.communities.nonSensitiveMetadata.accessMode, 'ro');
        assertEqual(doc.sections.snmp.communities.nonSensitiveMetadata.hasAcl, true);

        // Líneas no soportadas preservadas sin descartarse -> completeness partial
        assertEqual(doc.sourceMetadata.completeness, COMPLETENESS_STATES.PARTIAL);
        assertEqual(doc.unrecognizedLines.length, 3);
        assert(doc.unrecognizedLines.some((u) => u.redactedText.includes('exec-timeout 5 0')));
        assert(doc.unrecognizedLines.some((u) => u.redactedText.includes('router ospf 1')));
    });

    it('detecta truncamiento (--More--), rechaza sintaxis malformada y contradicciones en CLI Cisco', () => {
        const reg = createParserRegistry();
        reg.register(ciscoIosParserAdapter);

        const truncated = parseAndNormalizeToIr(reg, {
            irId: 'cisco-trunc',
            createdAt: '2026-12-02T09:00:00Z',
            sourceMode: 'full',
            rawText: 'hostname R1\nip ssh version 2\n--More--',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S' }
        });
        assertEqual(truncated.ok, true);
        assertEqual(truncated.value.document.sourceMetadata.completeness, COMPLETENESS_STATES.TRUNCATED);

        const badSsh = parseWithEngine(reg, {
            rawText: 'hostname R1\nip ssh version 9',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S' }
        });
        assertEqual(badSsh.ok, false);
        assertEqual(badSsh.errors[0].code, PARSER_ERROR_CODES.ANALYSIS_FAILED);

        const contradictory = parseAndNormalizeToIr(reg, {
            irId: 'cisco-contra',
            createdAt: '2026-12-02T09:00:00Z',
            rawText: 'hostname R1\nip ssh version 2\nno ip ssh version',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S' }
        });
        assertEqual(contradictory.ok, false);
        assertEqual(contradictory.errors[0].code, NORMALIZER_ERROR_CODES.CONTRADICTION_DETECTED);
    });
});
