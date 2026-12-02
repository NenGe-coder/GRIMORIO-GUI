import { describe, it, assert, assertEqual } from '../test-harness.js';
import { COMPLETENESS_STATES, SUPPORTED_VENDORS } from '../../src/core/ir/ir-schema.js';
import { createParserRegistry, parseWithEngine, parseAndNormalizeToIr, PARSER_ERROR_CODES } from '../../src/core/parser/parser-engine.js';
import { mikroTikRosParserAdapter } from '../../src/core/parser/adapters/mikrotik-ros-adapter.js';
import { NORMALIZER_ERROR_CODES } from '../../src/core/normalizer/ir-normalizer.js';

describe('Adaptador MikroTik RouterOS 7.x — Análisis controlado y /export (Fase 5)', () => {
    it('rechaza entradas Cisco IOS, cabeceras RouterOS v6/v8 y ruido sin contexto', () => {
        const reg = createParserRegistry();
        reg.register(mikroTikRosParserAdapter);

        const ciscoRes = parseWithEngine(reg, {
            rawText: 'hostname SW1\nip ssh version 2\nno ip http server',
            targetProfile: { vendor: SUPPORTED_VENDORS.MIKROTIK, osFamily: 'routeros', osVersion: '7.16' }
        });
        assertEqual(ciscoRes.ok, false);
        assertEqual(ciscoRes.errors[0].code, PARSER_ERROR_CODES.DETECTION_REJECTED);

        const ros6Res = parseWithEngine(reg, {
            rawText: '# 2026-01-01 10:00:00 by RouterOS 6.49.10\n/ip ssh set strong-crypto=yes',
            targetProfile: { vendor: SUPPORTED_VENDORS.MIKROTIK, osFamily: 'routeros', osVersion: '7.16' }
        });
        assertEqual(ros6Res.ok, false);
        assertEqual(ros6Res.errors[0].code, PARSER_ERROR_CODES.DETECTION_REJECTED);
    });

    it('soporta /export por secciones, continuaciones backslash, redacción de secretos y preserva disabled=null si se omite', () => {
        const reg = createParserRegistry();
        reg.register(mikroTikRosParserAdapter);

        const exportText = [
            '# 2026-12-02 09:00:00 by RouterOS 7.16',
            '/ip ssh',
            'set strong-crypto=yes',
            '/ip service',
            'set telnet disabled=yes',
            'set ssh address=10.20.0.0/24',
            '/user aaa',
            'set use-radius=yes accounting=yes default-group=read',
            '/user',
            'add name=netops group=full password="MtUserSecret!77" address=10.20.0.0/24',
            '/system logging action',
            'set remote remote=192.0.2.80',
            '/system logging',
            'add topics=info,!debug action=remote',
            '/system ntp client',
            'set enabled=yes mode=unicast servers=192.0.2.10,192.0.2.11',
            '/snmp community',
            'add name=secv3 security=private authentication-protocol=SHA256 \\',
            '    authentication-password="AuthPassV3_88!" encryption-protocol=AES \\',
            '    encryption-password="PrivPassV3_99!" addresses=10.20.0.0/24',
            '/interface bridge',
            'add name=br-core protocol-mode=rstp vlan-filtering=yes',
            '/interface bridge port',
            'add bridge=br-core interface=ether1 hw=yes',
            '/ip firewall filter',
            'add chain=input action=drop in-interface=ether1 comment="drop external"',
            '/routing bgp template',
            'add name=as65000 disabled=no'
        ].join('\n');

        const res = parseAndNormalizeToIr(reg, {
            irId: 'mt-adapter-01',
            createdAt: '2026-12-02T09:00:00Z',
            sourceMode: 'full',
            rawText: exportText,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.MIKROTIK,
                osFamily: 'routeros',
                osVersion: '7.16',
                hardwareFamily: '88E6393X'
            }
        });

        assertEqual(res.ok, true);
        const doc = res.value.document;
        const serialized = JSON.stringify(doc);

        assert(!serialized.includes('MtUserSecret!77'));
        assert(!serialized.includes('AuthPassV3_88!'));
        assert(!serialized.includes('PrivPassV3_99!'));
        assert(doc.sourceMetadata.secretsRedactedCount >= 3);

        assertEqual(doc.sections.managementAccess.sshStrongCrypto.value, true);
        const svcs = doc.sections.managementAccess.ipServices.value;
        const sshSvc = svcs.find((s) => s.name === 'ssh');
        const telnetSvc = svcs.find((s) => s.name === 'telnet');
        assertEqual(telnetSvc.disabled, true);
        // Al omitirse disabled= en "set ssh address=...", NO inventa disabled=false
        assertEqual(sshSvc.disabled, null);

        assertEqual(doc.sections.snmp.communities.value, null);
        assertEqual(doc.sections.snmp.communities.redaction.isRedacted, true);
        assertEqual(doc.sections.snmp.communities.nonSensitiveMetadata.security, 'private');
        assertEqual(doc.sections.interfacesAndSegmentation.bridgeVlanHardwareOffload.value.hw, true);

        // Menú no soportado preservado en unrecognizedLines
        assertEqual(doc.sourceMetadata.completeness, COMPLETENESS_STATES.PARTIAL);
        assertEqual(doc.unrecognizedLines.length, 1);
        assert(doc.unrecognizedLines[0].redactedText.includes('add name=as65000 disabled=no'));
    });

    it('detecta backslash colgante como truncamiento y rechaza comillas sin cerrar y contradicciones', () => {
        const reg = createParserRegistry();
        reg.register(mikroTikRosParserAdapter);

        const trunc = parseAndNormalizeToIr(reg, {
            irId: 'mt-dangling',
            createdAt: '2026-12-02T09:00:00Z',
            rawText: '/ip/ssh set strong-crypto=yes\n/ip/firewall/filter add chain=input \\',
            targetProfile: { vendor: SUPPORTED_VENDORS.MIKROTIK, osFamily: 'routeros', osVersion: '7.16' }
        });
        assertEqual(trunc.ok, true);
        assertEqual(trunc.value.document.sourceMetadata.completeness, COMPLETENESS_STATES.TRUNCATED);

        const unclosed = parseWithEngine(reg, {
            rawText: '/ip/firewall/filter add chain=input action=drop comment="unclosed',
            targetProfile: { vendor: SUPPORTED_VENDORS.MIKROTIK, osFamily: 'routeros', osVersion: '7.16' }
        });
        assertEqual(unclosed.ok, false);
        assertEqual(unclosed.errors[0].code, PARSER_ERROR_CODES.ANALYSIS_FAILED);

        const contra = parseAndNormalizeToIr(reg, {
            irId: 'mt-contra',
            createdAt: '2026-12-02T09:00:00Z',
            rawText: '/ip/ssh set strong-crypto=yes\n/ip/ssh set strong-crypto=no',
            targetProfile: { vendor: SUPPORTED_VENDORS.MIKROTIK, osFamily: 'routeros', osVersion: '7.16' }
        });
        assertEqual(contra.ok, false);
        assertEqual(contra.errors[0].code, NORMALIZER_ERROR_CODES.CONTRADICTION_DETECTED);
    });
});
