import { describe, it, assert, assertEqual, assertThrows } from '../test-harness.js';
import { ERROR_CODES } from '../../src/core/common/errors.js';
import {
    TRACKED_VALUE_KIND,
    KNOWLEDGE_STATES,
    APPLICABILITY_STATES,
    COMPLETENESS_STATES,
    INPUT_ORIGINS,
    PROVENANCE_SOURCE_TYPES,
    REDACTED_MARKER,
    SUPPORTED_VENDORS
} from '../../src/core/ir/ir-schema.js';
import {
    createProvenance,
    createPresentValue,
    createNullValue,
    createUnknownValue,
    createRedactedValue,
    createIrDocument,
    isPresentKnowledge,
    isExplicitNullKnowledge,
    isUnknownKnowledge,
    isRedactedTrackedValue,
    hasUsableLiteralValue
} from '../../src/core/ir/ir-value.js';
import { validateIrDocument } from '../../src/core/ir/ir-validator.js';

function buildSampleValidIr(overrides = {}) {
    const provCli = createProvenance({
        sourceType: PROVENANCE_SOURCE_TYPES.CLI_LINE,
        sourceRef: 'L10',
        redactedSnippet: 'ip ssh version 2',
        parserRuleId: 'rule-ssh-ver',
        negationObserved: false
    });
    const provNull = createProvenance({
        sourceType: PROVENANCE_SOURCE_TYPES.CLI_LINE,
        sourceRef: 'L12',
        redactedSnippet: 'no ip http server',
        parserRuleId: 'rule-http-off',
        negationObserved: true
    });
    const provRedacted = createProvenance({
        sourceType: PROVENANCE_SOURCE_TYPES.CLI_LINE,
        sourceRef: 'L5',
        redactedSnippet: 'enable secret [REDACTED]',
        parserRuleId: 'rule-enable-secret',
        negationObserved: false
    });

    const base = createIrDocument({
        irId: 'ir-test-001',
        createdAt: '2026-12-01T23:00:00Z',
        inputOrigin: INPUT_ORIGINS.PARSER,
        completeness: COMPLETENESS_STATES.PARTIAL,
        secretsRedactedCount: 1,
        targetProfile: {
            vendor: SUPPORTED_VENDORS.CISCO,
            osFamily: 'ios',
            osVersion: '15.x',
            hardwareFamily: null,
            licenseTier: null
        },
        applicabilityByDomain: {
            managementAccess: APPLICABILITY_STATES.APPLICABLE,
            localAuthAndAaa: APPLICABILITY_STATES.APPLICABLE,
            snmp: APPLICABILITY_STATES.UNDETERMINED
        },
        domainCompleteness: {
            managementAccess: COMPLETENESS_STATES.COMPLETE,
            localAuthAndAaa: COMPLETENESS_STATES.PARTIAL,
            snmp: COMPLETENESS_STATES.PARTIAL
        },
        sections: {
            managementAccess: {
                sshVersion: createPresentValue(2, provCli),
                httpEnabled: createNullValue(provNull)
            },
            localAuthAndAaa: {
                enableSecret: createRedactedValue(provRedacted, { declaredType: 'secret' }),
                aaaNewModel: createUnknownValue()
            }
        },
        unrecognizedLines: [
            { lineNumber: 30, redactedText: '! bloque no implementado aún' }
        ]
    });

    return {
        ...base,
        ...overrides
    };
}

describe('Modelo IR, estados de conocimiento, procedencia y redacción', () => {
    it('valida un documento IR completo y correctamente estructurado', () => {
        const doc = buildSampleValidIr();
        const res = validateIrDocument(doc);
        assertEqual(res.ok, true);
    });

    it('mantiene separados los tres estados de conocimiento sin conversiones implícitas', () => {
        const prov = createProvenance({
            sourceType: PROVENANCE_SOURCE_TYPES.CLI_LINE,
            sourceRef: 'L1',
            redactedSnippet: 'hostname R1'
        });

        const presentVal = createPresentValue('R1', prov);
        const nullVal = createNullValue(prov);
        const unknownVal = createUnknownValue();

        assertEqual(isPresentKnowledge(presentVal), true);
        assertEqual(hasUsableLiteralValue(presentVal), true);

        assertEqual(isExplicitNullKnowledge(nullVal), true);
        assertEqual(isUnknownKnowledge(nullVal), false);
        assertEqual(hasUsableLiteralValue(nullVal), false);

        assertEqual(isUnknownKnowledge(unknownVal), true);
        assertEqual(isExplicitNullKnowledge(unknownVal), false);
        assertEqual(unknownVal.value, null);
        assertEqual(hasUsableLiteralValue(unknownVal), false);
    });

    it('prohíbe crear present con null, undefined o [REDACTED] mediante constructores', () => {
        const prov = createProvenance({
            sourceType: PROVENANCE_SOURCE_TYPES.BUILDER_FIELD,
            sourceRef: 'field-1'
        });
        assertThrows(() => createPresentValue(null, prov));
        assertThrows(() => createPresentValue(undefined, prov));
        assertThrows(() => createPresentValue(REDACTED_MARKER, prov));
    });

    it('representa valores redactados con present + value null + isRedacted true sin exponer secreto', () => {
        const prov = createProvenance({
            sourceType: PROVENANCE_SOURCE_TYPES.CLI_LINE,
            sourceRef: 'L7',
            redactedSnippet: 'username admin secret [REDACTED]'
        });
        const redacted = createRedactedValue(prov, { hashType: 'scrypt' });

        assertEqual(redacted.knowledgeState, KNOWLEDGE_STATES.PRESENT);
        assertEqual(redacted.value, null);
        assertEqual(redacted.redaction.isRedacted, true);
        assertEqual(redacted.redaction.reason, 'secret-detected');
        assertEqual(isRedactedTrackedValue(redacted), true);
        assertEqual(hasUsableLiteralValue(redacted), false);
        assertEqual(redacted.provenance.redactedSnippet, 'username admin secret [REDACTED]');
    });

    it('rechaza valores redactados inconsistentes en el validador IR', () => {
        const base = buildSampleValidIr();
        const validProv = base.sections.localAuthAndAaa.enableSecret.provenance;

        const redactedWithNullState = buildSampleValidIr({
            sections: {
                localAuthAndAaa: {
                    bad1: {
                        kind: TRACKED_VALUE_KIND,
                        knowledgeState: KNOWLEDGE_STATES.NULL,
                        value: null,
                        redaction: { isRedacted: true, reason: 'secret-detected' },
                        nonSensitiveMetadata: null,
                        provenance: validProv
                    }
                }
            }
        });
        const res1 = validateIrDocument(redactedWithNullState);
        assertEqual(res1.ok, false);
        assert(res1.errors.some((e) => e.code === ERROR_CODES.IR_REDACTION_INCONSISTENT));

        const redactedWithUnknownState = buildSampleValidIr({
            sections: {
                localAuthAndAaa: {
                    bad2: {
                        kind: TRACKED_VALUE_KIND,
                        knowledgeState: KNOWLEDGE_STATES.UNKNOWN,
                        value: null,
                        redaction: { isRedacted: true, reason: 'secret-detected' },
                        nonSensitiveMetadata: null,
                        provenance: validProv
                    }
                }
            }
        });
        const res2 = validateIrDocument(redactedWithUnknownState);
        assertEqual(res2.ok, false);
        assert(res2.errors.some((e) => e.code === ERROR_CODES.IR_REDACTION_INCONSISTENT));

        const redactedWithLiteralMarker = buildSampleValidIr({
            sections: {
                localAuthAndAaa: {
                    bad3: {
                        kind: TRACKED_VALUE_KIND,
                        knowledgeState: KNOWLEDGE_STATES.PRESENT,
                        value: REDACTED_MARKER,
                        redaction: { isRedacted: true, reason: 'secret-detected' },
                        nonSensitiveMetadata: null,
                        provenance: validProv
                    }
                }
            }
        });
        const res3 = validateIrDocument(redactedWithLiteralMarker);
        assertEqual(res3.ok, false);
        assert(res3.errors.some((e) => e.code === ERROR_CODES.IR_REDACTION_INCONSISTENT));

        const presentWithLiteralRedactedMarker = buildSampleValidIr({
            sections: {
                localAuthAndAaa: {
                    bad4: {
                        kind: TRACKED_VALUE_KIND,
                        knowledgeState: KNOWLEDGE_STATES.PRESENT,
                        value: REDACTED_MARKER,
                        redaction: { isRedacted: false, reason: null },
                        nonSensitiveMetadata: null,
                        provenance: validProv
                    }
                }
            }
        });
        const res4 = validateIrDocument(presentWithLiteralRedactedMarker);
        assertEqual(res4.ok, false);
        assert(res4.errors.some((e) => e.code === ERROR_CODES.IR_REDACTED_MARKER_AS_VALUE));

        const redactedWithBadReason = buildSampleValidIr({
            sections: {
                localAuthAndAaa: {
                    bad5: {
                        kind: TRACKED_VALUE_KIND,
                        knowledgeState: KNOWLEDGE_STATES.PRESENT,
                        value: null,
                        redaction: { isRedacted: true, reason: 'other-reason' },
                        nonSensitiveMetadata: null,
                        provenance: validProv
                    }
                }
            }
        });
        const res5 = validateIrDocument(redactedWithBadReason);
        assertEqual(res5.ok, false);
        assert(res5.errors.some((e) => e.code === ERROR_CODES.IR_REDACTION_INCONSISTENT));
    });

    it('rechaza unknown convertido en false o present con value null sin redacción', () => {
        const base = buildSampleValidIr();
        const validProv = base.sections.managementAccess.sshVersion.provenance;

        const unknownFalse = buildSampleValidIr({
            sections: {
                managementAccess: {
                    aaa: {
                        kind: TRACKED_VALUE_KIND,
                        knowledgeState: KNOWLEDGE_STATES.UNKNOWN,
                        value: false,
                        redaction: { isRedacted: false, reason: null },
                        nonSensitiveMetadata: null,
                        provenance: null
                    }
                }
            }
        });
        const res1 = validateIrDocument(unknownFalse);
        assertEqual(res1.ok, false);
        assert(res1.errors.some((e) => e.code === ERROR_CODES.IR_INVALID_STATE_VALUE_COMBINATION));

        const presentNull = buildSampleValidIr({
            sections: {
                managementAccess: {
                    bbb: {
                        kind: TRACKED_VALUE_KIND,
                        knowledgeState: KNOWLEDGE_STATES.PRESENT,
                        value: null,
                        redaction: { isRedacted: false, reason: null },
                        nonSensitiveMetadata: null,
                        provenance: validProv
                    }
                }
            }
        });
        const res2 = validateIrDocument(presentNull);
        assertEqual(res2.ok, false);
        assert(res2.errors.some((e) => e.code === ERROR_CODES.IR_INVALID_STATE_VALUE_COMBINATION));
    });

    it('rechaza procedencia ausente o inválida en present, null y redactados', () => {
        const missingProvPresent = buildSampleValidIr({
            sections: {
                managementAccess: {
                    ssh: {
                        kind: TRACKED_VALUE_KIND,
                        knowledgeState: KNOWLEDGE_STATES.PRESENT,
                        value: 2,
                        redaction: { isRedacted: false, reason: null },
                        nonSensitiveMetadata: null,
                        provenance: null
                    }
                }
            }
        });
        const res1 = validateIrDocument(missingProvPresent);
        assertEqual(res1.ok, false);
        assert(res1.errors.some((e) => e.code === ERROR_CODES.IR_MISSING_PROVENANCE));

        const missingProvNull = buildSampleValidIr({
            sections: {
                managementAccess: {
                    http: {
                        kind: TRACKED_VALUE_KIND,
                        knowledgeState: KNOWLEDGE_STATES.NULL,
                        value: null,
                        redaction: { isRedacted: false, reason: null },
                        nonSensitiveMetadata: null,
                        provenance: null
                    }
                }
            }
        });
        const res2 = validateIrDocument(missingProvNull);
        assertEqual(res2.ok, false);
        assert(res2.errors.some((e) => e.code === ERROR_CODES.IR_MISSING_PROVENANCE));

        const badProv = buildSampleValidIr({
            sections: {
                managementAccess: {
                    ssh: {
                        kind: TRACKED_VALUE_KIND,
                        knowledgeState: KNOWLEDGE_STATES.PRESENT,
                        value: 2,
                        redaction: { isRedacted: false, reason: null },
                        nonSensitiveMetadata: null,
                        provenance: {
                            sourceType: 'unknown-source',
                            sourceRef: 'L1\ninjected'
                        }
                    }
                }
            }
        });
        const res3 = validateIrDocument(badProv);
        assertEqual(res3.ok, false);
        assert(res3.errors.some((e) => e.code === ERROR_CODES.IR_INVALID_PROVENANCE));
        assert(res3.errors.some((e) => e.code === ERROR_CODES.FORBIDDEN_CRLF_IN_SCALAR));
    });

    it('rechaza versión IR incompatible, claves secretas en metadatos y hojas sin TrackedValue', () => {
        const badVer = buildSampleValidIr({ irSchemaVersion: '2.0.0' });
        const resVer = validateIrDocument(badVer);
        assertEqual(resVer.ok, false);
        assert(resVer.errors.some((e) => e.code === ERROR_CODES.IR_UNSUPPORTED_VERSION));

        const base = buildSampleValidIr();
        const secretKeyMeta = buildSampleValidIr({
            sections: {
                localAuthAndAaa: {
                    userSecret: createRedactedValue(
                        base.sections.localAuthAndAaa.enableSecret.provenance,
                        { password: 'leaked-field-name' }
                    )
                }
            }
        });
        const resSecretKey = validateIrDocument(secretKeyMeta);
        assertEqual(resSecretKey.ok, false);
        assert(resSecretKey.errors.some((e) => e.code === ERROR_CODES.IR_FORBIDDEN_CREDENTIAL_KEY));

        const untrackedLeaf = buildSampleValidIr({
            sections: {
                managementAccess: {
                    rawHostname: 'R1'
                }
            }
        });
        const resLeaf = validateIrDocument(untrackedLeaf);
        assertEqual(resLeaf.ok, false);
        assert(resLeaf.errors.some((e) => e.code === ERROR_CODES.IR_UNTRACKED_LEAF_VALUE));
    });

    it('rechaza entradas desconocidas o no válidas al validador IR sin fallos no controlados', () => {
        for (const badInput of [null, undefined, 'texto arbitrario', 42, [], { random: true }]) {
            const res = validateIrDocument(badInput);
            assertEqual(res.ok, false);
            assert(res.errors.length > 0);
        }

        const missingVersion = validateIrDocument({ random: true });
        assertEqual(missingVersion.ok, false);
        assertEqual(missingVersion.errors[0].code, ERROR_CODES.IR_INVALID_SCHEMA);
    });

    it('rechaza claves __proto__, constructor y prototype en cualquier nivel del IR', () => {
        const base = buildSampleValidIr();
        const protoSection = JSON.parse('{"__proto__":{"polluted":true}}');
        const badSectionsDoc = {
            ...base,
            sections: protoSection
        };
        const resProto = validateIrDocument(badSectionsDoc);
        assertEqual(resProto.ok, false);
        assert(resProto.errors.some((e) => e.code === ERROR_CODES.JSON_PROTOTYPE_POLLUTION));

        const badRootDoc = JSON.parse(JSON.stringify(base));
        badRootDoc.constructor = { evil: true };
        const resCtor = validateIrDocument(badRootDoc);
        assertEqual(resCtor.ok, false);
        assert(resCtor.errors.some((e) => e.code === ERROR_CODES.JSON_PROTOTYPE_POLLUTION));

        const badPrototypeDoc = JSON.parse('{"irSchemaVersion":"1.0.0","prototype":{"evil":true}}');
        const resPrototype = validateIrDocument(badPrototypeDoc);
        assertEqual(resPrototype.ok, false);
        assert(resPrototype.errors.some((e) => e.code === ERROR_CODES.JSON_PROTOTYPE_POLLUTION));
    });
});
