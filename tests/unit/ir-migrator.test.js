import { describe, it, assert, assertEqual } from '../test-harness.js';
import { migrateIrDocument, parseSemVer, compareSemVer, MIGRATOR_ERROR_CODES } from '../../src/core/ir/ir-migrator.js';
import { ERROR_CODES } from '../../src/core/common/errors.js';
import { KNOWLEDGE_STATES, INPUT_ORIGINS, COMPLETENESS_STATES, SUPPORTED_VENDORS } from '../../src/core/ir/ir-schema.js';
import { deepFreeze } from '../../src/core/ir/ir-value.js';

describe('IRMigrator: migraciones versionadas deterministas del IR', () => {
    it('parsea y compara versiones SemVer correctamente', () => {
        assertEqual(compareSemVer('0.1.0', '0.2.0'), -1);
        assertEqual(compareSemVer('1.0.0', '1.0.0'), 0);
        assertEqual(compareSemVer('2.0.0', '1.0.0'), 1);
        assertEqual(parseSemVer('invalid'), null);
    });

    it('migra secuencialmente 0.1.0 -> 0.2.0 -> 1.0.0 preservando procedencia y unknown', () => {
        const legacy010 = {
            irSchemaVersion: '0.1.0',
            metadata: {
                irId: 'legacy-01',
                createdAt: '2026-12-01T23:00:00Z',
                inputOrigin: INPUT_ORIGINS.PARSER,
                completeness: COMPLETENESS_STATES.PARTIAL,
                targetProfile: {
                    vendor: SUPPORTED_VENDORS.CISCO,
                    osFamily: 'ios',
                    osVersion: '15.x'
                }
            },
            sections: {
                managementAccess: {
                    sshVersion: {
                        knowledgeState: KNOWLEDGE_STATES.PRESENT,
                        value: 2,
                        provenance: {
                            sourceType: 'cli-line',
                            sourceRef: 'L5',
                            redactedSnippet: 'ip ssh version 2',
                            parserRuleId: 'legacy-ssh',
                            negationObserved: false
                        }
                    },
                    telnetEnabled: {
                        knowledgeState: KNOWLEDGE_STATES.UNKNOWN,
                        value: null,
                        provenance: null
                    }
                }
            }
        };

        const res = migrateIrDocument(legacy010);
        assertEqual(res.ok, true);
        assertEqual(res.value.sourceVersion, '0.1.0');
        assertEqual(res.value.targetVersion, '1.0.0');
        assertEqual(res.value.appliedSteps.length, 2);
        assertEqual(res.value.appliedSteps[0], '0.1.0->0.2.0');
        assertEqual(res.value.appliedSteps[1], '0.2.0->1.0.0');
        assertEqual(res.value.document.sections.managementAccess.telnetEnabled.knowledgeState, KNOWLEDGE_STATES.UNKNOWN);
        assertEqual(res.value.document.sections.managementAccess.telnetEnabled.value, null);
        assertEqual(res.value.document.applicabilityByDomain.managementAccess, 'undetermined');
        assertEqual(res.value.document.domainCompleteness.managementAccess, 'partial');
    });

    it('no descarta campos desconocidos silenciosamente y los preserva explícitamente', () => {
        const docWithExtra = {
            irSchemaVersion: '0.2.0',
            sourceMetadata: {
                irId: 'legacy-extra',
                createdAt: '2026-12-01T23:00:00Z',
                inputOrigin: INPUT_ORIGINS.JSON_IMPORT,
                completeness: COMPLETENESS_STATES.PARTIAL,
                secretsRedactedCount: 0,
                targetProfile: {
                    vendor: SUPPORTED_VENDORS.MIKROTIK,
                    osFamily: 'routeros',
                    osVersion: '7.x'
                }
            },
            applicabilityByDomain: {},
            domainCompleteness: {},
            sections: {},
            unrecognizedLines: [],
            customFutureExtension: { note: 'campo adicional no estandar' }
        };

        const preserved = migrateIrDocument(docWithExtra);
        assertEqual(preserved.ok, true);
        assertEqual(preserved.value.hasPreservedUnknownFields, true);
        assertEqual(preserved.value.preservedUnknownFields.customFutureExtension.note, 'campo adicional no estandar');

        const strictRejected = migrateIrDocument(docWithExtra, { rejectUnknownRootFields: true });
        assertEqual(strictRejected.ok, false);
        assertEqual(strictRejected.errors[0].code, ERROR_CODES.IR_INVALID_SCHEMA);
    });

    it('rechaza versiones MAJOR incompatibles o sin ruta de migración', () => {
        const futureMajor = migrateIrDocument({ irSchemaVersion: '2.0.0' });
        assertEqual(futureMajor.ok, false);
        assertEqual(futureMajor.errors[0].code, ERROR_CODES.IR_UNSUPPORTED_VERSION);

        const noPath = migrateIrDocument({ irSchemaVersion: '0.5.0' });
        assertEqual(noPath.ok, false);
        assertEqual(noPath.errors[0].code, MIGRATOR_ERROR_CODES.NO_MIGRATION_PATH);

        const badSemver = migrateIrDocument({ irSchemaVersion: 'v1' });
        assertEqual(badSemver.ok, false);
        assertEqual(badSemver.errors[0].code, ERROR_CODES.IR_UNSUPPORTED_VERSION);

        const missingVersion = migrateIrDocument({ sections: {} });
        assertEqual(missingVersion.ok, false);
        assertEqual(missingVersion.errors[0].code, ERROR_CODES.IR_INVALID_SCHEMA);

        const emptyVersion = migrateIrDocument({ irSchemaVersion: '   ' });
        assertEqual(emptyVersion.ok, false);
        assertEqual(emptyVersion.errors[0].code, ERROR_CODES.IR_INVALID_SCHEMA);
    });

    it('redacta secretos antes de migrar y valida el resultado final con ir-validator', () => {
        const docWithSecret = {
            irSchemaVersion: '0.2.0',
            sourceMetadata: {
                irId: 'legacy-sec',
                createdAt: '2026-12-01T23:00:00Z',
                inputOrigin: INPUT_ORIGINS.JSON_IMPORT,
                completeness: COMPLETENESS_STATES.COMPLETE,
                targetProfile: {
                    vendor: SUPPORTED_VENDORS.CISCO,
                    osFamily: 'ios',
                    osVersion: '15.x'
                }
            },
            applicabilityByDomain: { localAuthAndAaa: 'applicable' },
            domainCompleteness: { localAuthAndAaa: 'complete' },
            sections: {
                localAuthAndAaa: {
                    enableSecret: {
                        knowledgeState: KNOWLEDGE_STATES.PRESENT,
                        value: 'RawUnredactedPass',
                        provenance: {
                            sourceType: 'cli-line',
                            sourceRef: 'L2',
                            redactedSnippet: 'enable secret RawUnredactedPass'
                        }
                    }
                }
            },
            unrecognizedLines: []
        };

        const res = migrateIrDocument(docWithSecret);
        assertEqual(res.ok, true);
        assert(res.value.secretsRedactedDuringMigration >= 1);
        const secretNode = res.value.document.sections.localAuthAndAaa.enableSecret;
        assertEqual(secretNode.knowledgeState, KNOWLEDGE_STATES.PRESENT);
        assertEqual(secretNode.value, null);
        assertEqual(secretNode.redaction.isRedacted, true);
        assert(!secretNode.provenance.redactedSnippet.includes('RawUnredactedPass'));
        assert(res.value.document.sourceMetadata.secretsRedactedCount >= 1);
    });

    it('no muta documentos originales congelados ni descarta campos extra en nodos TrackedValue', () => {
        const frozen020 = deepFreeze({
            irSchemaVersion: '0.2.0',
            sourceMetadata: {
                irId: 'frozen-mig-01',
                createdAt: '2026-12-01T23:00:00Z',
                inputOrigin: INPUT_ORIGINS.JSON_IMPORT,
                completeness: COMPLETENESS_STATES.PARTIAL,
                secretsRedactedCount: 0,
                targetProfile: {
                    vendor: SUPPORTED_VENDORS.CISCO,
                    osFamily: 'ios',
                    osVersion: '15.x'
                }
            },
            applicabilityByDomain: { managementAccess: 'applicable' },
            domainCompleteness: { managementAccess: 'partial' },
            sections: {
                managementAccess: {
                    sshVersion: {
                        knowledgeState: KNOWLEDGE_STATES.PRESENT,
                        value: 2,
                        legacyNote: 'campo extra en nodo',
                        provenance: {
                            sourceType: 'cli-line',
                            sourceRef: 'L3',
                            redactedSnippet: 'ip ssh version 2'
                        }
                    }
                }
            },
            unrecognizedLines: []
        });

        const res = migrateIrDocument(frozen020);
        assertEqual(res.ok, true);
        assertEqual(frozen020.irSchemaVersion, '0.2.0');
        assertEqual(frozen020.sections.managementAccess.sshVersion.legacyNote, 'campo extra en nodo');
        assertEqual(res.value.hasPreservedUnknownFields, true);
        assertEqual(
            res.value.preservedUnknownNodeFields['sections.managementAccess.sshVersion'].legacyNote,
            'campo extra en nodo'
        );
    });
});
