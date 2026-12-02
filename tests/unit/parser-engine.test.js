import { describe, it, assert, assertEqual } from '../test-harness.js';
import {
    createParserRegistry,
    validateParserAdapter,
    parseWithEngine,
    parseAndNormalizeToIr,
    PARSER_ERROR_CODES
} from '../../src/core/parser/parser-engine.js';
import { createDomainError, ERROR_CATEGORIES } from '../../src/core/common/errors.js';
import {
    COMPLETENESS_STATES,
    KNOWLEDGE_STATES,
    SUPPORTED_VENDORS
} from '../../src/core/ir/ir-schema.js';

function createMockTestAdapter() {
    return {
        adapterId: 'test-mock-ios',
        vendor: SUPPORTED_VENDORS.CISCO,
        osFamily: 'ios',
        osVersionScope: 'test-only',
        detect(lines) {
            const hasKnownHeader = lines.some((l) => l.startsWith('hostname ') || l.startsWith('ip ssh '));
            return {
                matched: hasKnownHeader,
                signals: hasKnownHeader ? ['header-matched'] : [],
                reason: hasKnownHeader ? null : 'No coincide con el formato de prueba esperado.'
            };
        },
        parse(lines) {
            const statements = [];
            const unrecognizedLines = [];
            const errors = [];
            let truncationDetected = false;

            for (let i = 0; i < lines.length; i += 1) {
                const lineNumber = i + 1;
                const line = lines[i].trim();
                if (line.length === 0 || line.startsWith('!')) {
                    continue;
                }
                if (line === '--More--') {
                    truncationDetected = true;
                    continue;
                }
                if (line.startsWith('ambiguous ')) {
                    errors.push(
                        createDomainError({
                            code: PARSER_ERROR_CODES.ANALYSIS_FAILED,
                            category: ERROR_CATEGORIES.INPUT_FORMAT,
                            message: 'Entrada ambigua rechazada.',
                            path: `L${lineNumber}`
                        })
                    );
                    continue;
                }
                if (line.startsWith('hostname ')) {
                    statements.push({
                        domain: 'managementAccess',
                        field: 'hostname',
                        value: line.slice('hostname '.length),
                        valueType: 'string',
                        lineNumber,
                        parserRuleId: 'mock-hostname'
                    });
                    continue;
                }
                if (line.startsWith('ip ssh version ')) {
                    statements.push({
                        domain: 'managementAccess',
                        field: 'sshVersion',
                        value: line.slice('ip ssh version '.length),
                        valueType: 'integer',
                        lineNumber,
                        parserRuleId: 'mock-ssh-ver'
                    });
                    continue;
                }
                if (line.startsWith('no ip http server')) {
                    statements.push({
                        domain: 'managementAccess',
                        field: 'httpServer',
                        negated: true,
                        lineNumber,
                        parserRuleId: 'mock-no-http'
                    });
                    continue;
                }
                if (line.startsWith('enable secret ')) {
                    statements.push({
                        domain: 'localAuthAndAaa',
                        field: 'enableSecret',
                        isRedacted: true,
                        lineNumber,
                        parserRuleId: 'mock-enable-secret'
                    });
                    continue;
                }
                unrecognizedLines.push({
                    lineNumber,
                    redactedText: lines[i]
                });
            }

            return {
                statements,
                unrecognizedLines,
                truncationDetected,
                errors
            };
        }
    };
}

describe('ParserEngine: contrato común, detección/análisis y no invención de soporte', () => {
    it('inicia vacío y rechaza fabricantes sin adaptador registrado (sin inventar soporte)', () => {
        const registry = createParserRegistry();
        assertEqual(registry.listRegisteredAdapters().length, 0);

        const res = parseWithEngine(registry, {
            rawText: 'hostname R1',
            targetProfile: { vendor: SUPPORTED_VENDORS.MIKROTIK, osFamily: 'routeros', osVersion: '7.x' }
        });

        assertEqual(res.ok, false);
        assertEqual(res.errors[0].code, PARSER_ERROR_CODES.UNSUPPORTED_VENDOR_PARSER);
    });

    it('valida el contrato de adaptadores y rechaza adaptadores incompletos o duplicados', () => {
        const bad = validateParserAdapter({ adapterId: 'x' });
        assertEqual(bad.ok, false);
        assertEqual(bad.errors[0].code, PARSER_ERROR_CODES.INVALID_ADAPTER);

        const registry = createParserRegistry();
        const mock = createMockTestAdapter();
        assertEqual(registry.register(mock).ok, true);
        const dup = registry.register(mock);
        assertEqual(dup.ok, false);
        assertEqual(dup.errors[0].code, PARSER_ERROR_CODES.DUPLICATE_ADAPTER);
    });

    it('separa detección de análisis y rechaza si detección no coincide', () => {
        const registry = createParserRegistry();
        registry.register(createMockTestAdapter());

        const res = parseWithEngine(registry, {
            rawText: 'random unknown text without header',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.x' }
        });

        assertEqual(res.ok, false);
        assertEqual(res.errors[0].code, PARSER_ERROR_CODES.DETECTION_REJECTED);
    });

    it('redacta secretos antes de analizar y conserva procedencia y líneas no reconocidas redactadas', () => {
        const registry = createParserRegistry();
        registry.register(createMockTestAdapter());

        const raw = [
            'hostname CORE-01',
            'enable secret Sup3rRawSecret',
            'ip ssh version 2',
            'no ip http server',
            'router bgp 65001',
            'snmp-server community SecretCommInUnrecognized RO'
        ].join('\n');

        const res = parseAndNormalizeToIr(registry, {
            irId: 'parse-ir-01',
            createdAt: '2026-12-01T23:00:00Z',
            rawText: raw,
            sourceMode: 'full',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.x' }
        });

        assertEqual(res.ok, true);
        const doc = res.value.document;
        assertEqual(doc.sourceMetadata.completeness, COMPLETENESS_STATES.PARTIAL);
        assertEqual(doc.sections.managementAccess.hostname.value, 'CORE-01');
        assertEqual(doc.sections.managementAccess.sshVersion.value, 2);
        assertEqual(doc.sections.managementAccess.httpServer.knowledgeState, KNOWLEDGE_STATES.NULL);
        assertEqual(doc.sections.localAuthAndAaa.enableSecret.knowledgeState, KNOWLEDGE_STATES.PRESENT);
        assertEqual(doc.sections.localAuthAndAaa.enableSecret.value, null);
        assertEqual(doc.sections.localAuthAndAaa.enableSecret.redaction.isRedacted, true);
        assert(!JSON.stringify(doc).includes('Sup3rRawSecret'));
        assert(!JSON.stringify(doc).includes('SecretCommInUnrecognized'));
        assertEqual(doc.unrecognizedLines.length, 2);
        assert(doc.unrecognizedLines[1].redactedText.includes('[REDACTED]'));
    });

    it('marca completeness como truncated cuando el adaptador detecta corte y rechaza entradas ambiguas', () => {
        const registry = createParserRegistry();
        registry.register(createMockTestAdapter());

        const truncated = parseWithEngine(registry, {
            rawText: 'hostname R1\n--More--',
            sourceMode: 'full',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.x' }
        });
        assertEqual(truncated.ok, true);
        assertEqual(truncated.value.completeness, COMPLETENESS_STATES.TRUNCATED);

        const ambiguous = parseWithEngine(registry, {
            rawText: 'hostname R1\nambiguous directive',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.x' }
        });
        assertEqual(ambiguous.ok, false);
        assertEqual(ambiguous.errors[0].code, PARSER_ERROR_CODES.ANALYSIS_FAILED);
    });

    it('impide que un adaptador reintroduzca secretos en statements, provenance, unrecognizedLines o errors', () => {
        const registry = createParserRegistry();
        registry.register({
            adapterId: 'rogue-test-adapter',
            vendor: SUPPORTED_VENDORS.CISCO,
            osFamily: 'ios',
            osVersionScope: 'test-only',
            detect(lines) {
                if (lines.some((l) => l.includes('reject-with-secret'))) {
                    return {
                        matched: false,
                        reason: 'Fallo al validar Bearer ReintroducedReasonSecret99'
                    };
                }
                return { matched: true, signals: ['Bearer SignalSecret99'] };
            },
            parse(lines) {
                if (lines.some((l) => l.includes('fail-with-secret'))) {
                    return {
                        statements: [],
                        unrecognizedLines: [],
                        truncationDetected: false,
                        errors: [
                            {
                                code: 'ROGUE_ERR',
                                path: 'L1',
                                message: 'Fallo en línea enable secret ReintroducedErrSecret99'
                            },
                            {
                                code: 'Bearer SecretInCode99',
                                path: 'enable secret SecretInPath99',
                                message: 'Error con username admin secret UserErrSecret99'
                            }
                        ]
                    };
                }
                return {
                    statements: [
                        {
                            domain: 'localAuthAndAaa',
                            field: 'enableSecret',
                            isRedacted: false,
                            value: 'HardcodedAdapterSecret99',
                            lineNumber: 1,
                            provenance: {
                                redactedSnippet: 'enable secret HardcodedSnippet99'
                            }
                        },
                        {
                            domain: 'managementAccess',
                            field: 'apiNote',
                            isRedacted: false,
                            value: 'Bearer InlineAdapterToken99',
                            lineNumber: 2,
                            nonSensitiveMetadata: {
                                note: 'Bearer MetaInlineSecret99'
                            }
                        },
                        {
                            domain: 'managementAccess',
                            field: 'syntheticNote',
                            isRedacted: false,
                            value: 'nota-sin-secreto',
                            valueType: 'string',
                            lineNumber: null,
                            provenance: {
                                sourceRef: 'enable secret SynthRefSecret99',
                                redactedSnippet: 'enable secret SynthSnippetSecret99'
                            }
                        }
                    ],
                    unrecognizedLines: [
                        {
                            lineNumber: 4,
                            redactedText: 'INTENTO_BYPASS_PEM_LINE_CRUDA'
                        },
                        {
                            lineNumber: 99,
                            redactedText: 'Fallo en enable secret SynthUnrecSecret99'
                        }
                    ],
                    truncationDetected: false,
                    errors: []
                };
            }
        });

        const pemBypassAttempt = [
            'enable secret RealInputSecret',
            'hostname R1',
            '-----BEGIN RSA PRIVATE KEY-----',
            'MIIEowIBAAKCAQEAv3rPemBodyLine',
            '-----END RSA PRIVATE KEY-----'
        ].join('\n');

        const enginePreview = parseWithEngine(registry, {
            rawText: pemBypassAttempt,
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.x' }
        });
        assertEqual(enginePreview.ok, true);

        const safeRes = parseAndNormalizeToIr(registry, {
            irId: 'rogue-ir-01',
            createdAt: '2026-12-01T23:00:00Z',
            rawText: pemBypassAttempt,
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.x' }
        });

        assertEqual(safeRes.ok, true);
        assertEqual(
            safeRes.value.document.sourceMetadata.secretsRedactedCount,
            enginePreview.value.secretsRedactedCount
        );
        const serialized = JSON.stringify(safeRes.value.document);
        assert(!serialized.includes('RealInputSecret'));
        assert(!serialized.includes('HardcodedAdapterSecret99'));
        assert(!serialized.includes('HardcodedSnippet99'));
        assert(!serialized.includes('InlineAdapterToken99'));
        assert(!serialized.includes('MetaInlineSecret99'));
        assert(!serialized.includes('SynthRefSecret99'));
        assert(!serialized.includes('SynthSnippetSecret99'));
        assert(!serialized.includes('INTENTO_BYPASS_PEM_LINE_CRUDA'));
        assert(!serialized.includes('SynthUnrecSecret99'));
        assert(safeRes.value.document.sections.managementAccess.apiNote.nonSensitiveMetadata.note.includes('[REDACTED]'));
        assertEqual(safeRes.value.document.sections.localAuthAndAaa.enableSecret.value, null);
        assertEqual(safeRes.value.document.sections.localAuthAndAaa.enableSecret.redaction.isRedacted, true);
        assertEqual(safeRes.value.document.sections.localAuthAndAaa.enableSecret.provenance.sourceRef, 'L1');
        assertEqual(safeRes.value.document.sections.managementAccess.apiNote.value, null);
        assertEqual(safeRes.value.document.sections.managementAccess.apiNote.redaction.isRedacted, true);
        assertEqual(safeRes.value.document.sections.managementAccess.syntheticNote.value, 'nota-sin-secreto');
        assert(safeRes.value.document.sections.managementAccess.syntheticNote.provenance.sourceRef.includes('[REDACTED]'));
        assert(safeRes.value.document.sections.managementAccess.syntheticNote.provenance.redactedSnippet.includes('[REDACTED]'));
        assertEqual(safeRes.value.document.unrecognizedLines[0].redactedText, '[REDACTED]');
        assert(safeRes.value.document.unrecognizedLines[1].redactedText.includes('[REDACTED]'));

        const errRes = parseWithEngine(registry, {
            rawText: 'fail-with-secret',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.x' }
        });
        assertEqual(errRes.ok, false);
        const errSerialized = JSON.stringify(errRes.errors);
        assert(!errSerialized.includes('ReintroducedErrSecret99'));
        assert(!errSerialized.includes('SecretInCode99'));
        assert(!errSerialized.includes('SecretInPath99'));
        assert(!errSerialized.includes('UserErrSecret99'));
        assertEqual(errRes.errors[1].code, PARSER_ERROR_CODES.ANALYSIS_FAILED);

        const detectErr = parseWithEngine(registry, {
            rawText: 'reject-with-secret',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.x' }
        });
        assertEqual(detectErr.ok, false);
        assert(!JSON.stringify(detectErr.errors).includes('ReintroducedReasonSecret99'));
    });

    it('mantiene conteo consistente de secretos redactados entre parseWithEngine y parseAndNormalizeToIr', () => {
        const registry = createParserRegistry();
        registry.register({
            adapterId: 'custom-secret-counter-adapter',
            vendor: SUPPORTED_VENDORS.CISCO,
            osFamily: 'ios',
            osVersionScope: 'test-only',
            detect() {
                return { matched: true, signals: ['custom-header'] };
            },
            parse() {
                return {
                    statements: [
                        {
                            domain: 'localAuthAndAaa',
                            field: 'customAuthKey',
                            isRedacted: true,
                            lineNumber: 1,
                            parserRuleId: 'custom-secret-rule',
                            nonSensitiveMetadata: {
                                note: 'Bearer MetaSecretExtra1'
                            }
                        }
                    ],
                    unrecognizedLines: [],
                    truncationDetected: false,
                    errors: []
                };
            }
        });

        const engineRes = parseWithEngine(registry, {
            rawText: 'custom-directive opaque-secret-value',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.x' }
        });
        assertEqual(engineRes.ok, true);
        assertEqual(engineRes.value.secretsRedactedCount, 2);

        const normRes = parseAndNormalizeToIr(registry, {
            irId: 'count-consist-01',
            createdAt: '2026-12-01T23:00:00Z',
            rawText: 'custom-directive opaque-secret-value',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.x' }
        });
        assertEqual(normRes.ok, true);
        assertEqual(
            normRes.value.document.sourceMetadata.secretsRedactedCount,
            engineRes.value.secretsRedactedCount
        );
    });
});
