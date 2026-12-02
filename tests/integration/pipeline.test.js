import { describe, it, assert, assertEqual } from '../test-harness.js';
import { parseSafeJson } from '../../src/infrastructure/json/safe-json.js';
import { migrateIrDocument } from '../../src/core/ir/ir-migrator.js';
import { buildStructuredPlanFromIr, BUILDER_ERROR_CODES } from '../../src/core/builder/config-builder.js';
import { createParserRegistry, parseAndNormalizeToIr } from '../../src/core/parser/parser-engine.js';
import { KNOWLEDGE_STATES, COMPLETENESS_STATES, SUPPORTED_VENDORS } from '../../src/core/ir/ir-schema.js';

describe('Suite integral Fase 2.2: flujo completo de seguridad y procesamiento del IR', () => {
    it('ejecuta flujo completo JSON legado -> SafeJSON -> SecretRedactor -> IRMigrator -> ConfigBuilder', () => {
        const legacyJsonText = JSON.stringify({
            irSchemaVersion: '0.1.0',
            metadata: {
                irId: 'int-mig-01',
                createdAt: '2026-12-01T23:00:00Z',
                inputOrigin: 'json-import',
                completeness: 'complete',
                targetProfile: {
                    vendor: SUPPORTED_VENDORS.CISCO,
                    osFamily: 'ios',
                    osVersion: '15.x'
                }
            },
            sections: {
                managementAccess: {
                    sshVersion: {
                        knowledgeState: 'present',
                        value: 2,
                        provenance: {
                            sourceType: 'cli-line',
                            sourceRef: 'L8',
                            redactedSnippet: 'ip ssh version 2'
                        }
                    }
                },
                localAuthAndAaa: {
                    enableSecret: {
                        knowledgeState: 'present',
                        value: 'LegacyPlaintextSecret123',
                        provenance: {
                            sourceType: 'cli-line',
                            sourceRef: 'L2',
                            redactedSnippet: 'enable secret LegacyPlaintextSecret123'
                        }
                    }
                }
            }
        });

        const parsedJson = parseSafeJson(legacyJsonText);
        assertEqual(parsedJson.ok, true);

        const migrated = migrateIrDocument(parsedJson.value);
        assertEqual(migrated.ok, true);
        assert(!JSON.stringify(migrated.value.document).includes('LegacyPlaintextSecret123'));

        const planOk = buildStructuredPlanFromIr(migrated.value.document, {
            requiredPaths: ['managementAccess.sshVersion'],
            requireComplete: true
        });
        assertEqual(planOk.ok, true);
        assertEqual(planOk.value.readyFields.length, 1);
        assertEqual(planOk.value.redactedFields.length, 1);

        const planBlockedOnSecret = buildStructuredPlanFromIr(migrated.value.document, {
            requiredPaths: ['localAuthAndAaa.enableSecret']
        });
        assertEqual(planBlockedOnSecret.ok, false);
        assertEqual(planBlockedOnSecret.errors[0].code, BUILDER_ERROR_CODES.REDACTED_SECRET_REQUIRED);
    });

    it('ejecuta flujo ParserEngine -> Normalizer -> ConfigBuilder bloqueando alcance incompleto', () => {
        const registry = createParserRegistry();
        registry.register({
            adapterId: 'int-test-adapter',
            vendor: SUPPORTED_VENDORS.MIKROTIK,
            osFamily: 'routeros',
            osVersionScope: 'test-only',
            detect(lines) {
                return {
                    matched: lines.some((l) => l.startsWith('/system identity set ')),
                    signals: ['identity-found']
                };
            },
            parse(lines) {
                const statements = [];
                const unrecognizedLines = [];
                for (let i = 0; i < lines.length; i += 1) {
                    const lineNumber = i + 1;
                    const line = lines[i].trim();
                    if (line.startsWith('/system identity set name=')) {
                        statements.push({
                            domain: 'managementAccess',
                            field: 'hostname',
                            value: line.slice('/system identity set name='.length),
                            valueType: 'string',
                            lineNumber,
                            parserRuleId: 'int-identity'
                        });
                    } else if (line.length > 0) {
                        unrecognizedLines.push({ lineNumber, redactedText: lines[i] });
                    }
                }
                return { statements, unrecognizedLines, truncationDetected: false, errors: [] };
            }
        });

        const irRes = parseAndNormalizeToIr(registry, {
            irId: 'int-parse-01',
            createdAt: '2026-12-01T23:00:00Z',
            rawText: '/system identity set name=MK-EDGE-01\n/ip firewall filter add action=accept',
            sourceMode: 'fragment',
            targetProfile: {
                vendor: SUPPORTED_VENDORS.MIKROTIK,
                osFamily: 'routeros',
                osVersion: '7.x'
            }
        });

        assertEqual(irRes.ok, true);
        assertEqual(irRes.value.document.sourceMetadata.completeness, COMPLETENESS_STATES.PARTIAL);
        assertEqual(irRes.value.document.sections.managementAccess.hostname.value, 'MK-EDGE-01');

        const strictBuilder = buildStructuredPlanFromIr(irRes.value.document, {
            requireComplete: true
        });
        assertEqual(strictBuilder.ok, false);
        assertEqual(strictBuilder.errors[0].code, BUILDER_ERROR_CODES.TRUNCATED_IR_NOT_BUILDABLE);

        const partialBuilder = buildStructuredPlanFromIr(irRes.value.document, {
            requiredPaths: ['managementAccess.hostname'],
            requireComplete: false
        });
        assertEqual(partialBuilder.ok, true);
        assertEqual(partialBuilder.value.readyFields[0].value, 'MK-EDGE-01');
    });
});
