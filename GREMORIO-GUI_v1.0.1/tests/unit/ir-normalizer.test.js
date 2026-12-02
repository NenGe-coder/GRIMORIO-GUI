import { describe, it, assert, assertEqual } from '../test-harness.js';
import { normalizeToIr, NORMALIZER_ERROR_CODES } from '../../src/core/normalizer/ir-normalizer.js';
import { ERROR_CODES } from '../../src/core/common/errors.js';
import {
    KNOWLEDGE_STATES,
    APPLICABILITY_STATES,
    COMPLETENESS_STATES,
    INPUT_ORIGINS,
    SUPPORTED_VENDORS
} from '../../src/core/ir/ir-schema.js';

const BASE_PROFILE = {
    vendor: SUPPORTED_VENDORS.CISCO,
    osFamily: 'ios',
    osVersion: '15.x',
    hardwareFamily: null,
    licenseTier: null
};

describe('Normalizer: normalización controlada, negaciones, contradicciones y unknown', () => {
    it('normaliza valores conservando original, separa aplicabilidad y preserva unknown', () => {
        const res = normalizeToIr({
            irId: 'norm-001',
            createdAt: '2026-12-01T23:00:00Z',
            inputOrigin: INPUT_ORIGINS.PARSER,
            completeness: COMPLETENESS_STATES.PARTIAL,
            targetProfile: BASE_PROFILE,
            applicabilityByDomain: {
                managementAccess: APPLICABILITY_STATES.APPLICABLE,
                snmp: APPLICABILITY_STATES.NOT_APPLICABLE
            },
            entries: [
                {
                    domain: 'managementAccess',
                    field: 'sshEnabled',
                    value: 'YES',
                    valueType: 'boolean',
                    preserveOriginal: true,
                    provenance: { sourceType: 'cli-line', sourceRef: 'L1', redactedSnippet: 'ssh enabled' }
                },
                {
                    domain: 'managementAccess',
                    field: 'hostname',
                    value: '  R1-CORE  ',
                    valueType: 'string',
                    preserveOriginal: true,
                    provenance: { sourceType: 'cli-line', sourceRef: 'L2', redactedSnippet: 'hostname R1-CORE' }
                },
                {
                    domain: 'managementAccess',
                    field: 'httpServer',
                    negated: true,
                    provenance: { sourceType: 'cli-line', sourceRef: 'L3', redactedSnippet: 'no ip http server' }
                },
                {
                    domain: 'localAuthAndAaa',
                    field: 'aaaNewModel',
                    knowledgeState: KNOWLEDGE_STATES.UNKNOWN
                }
            ]
        });

        assertEqual(res.ok, true);
        const doc = res.value.document;
        assertEqual(doc.sections.managementAccess.sshEnabled.value, true);
        assertEqual(doc.sections.managementAccess.sshEnabled.nonSensitiveMetadata.originalValue, 'YES');
        assertEqual(doc.sections.managementAccess.hostname.value, 'R1-CORE');
        assertEqual(doc.sections.managementAccess.hostname.nonSensitiveMetadata.originalValue, '  R1-CORE  ');
        assertEqual(doc.sections.managementAccess.httpServer.knowledgeState, KNOWLEDGE_STATES.NULL);
        assertEqual(doc.sections.managementAccess.httpServer.provenance.negationObserved, true);
        assertEqual(doc.sections.localAuthAndAaa.aaaNewModel.knowledgeState, KNOWLEDGE_STATES.UNKNOWN);
        assertEqual(doc.sections.localAuthAndAaa.aaaNewModel.value, null);
        assertEqual(doc.applicabilityByDomain.snmp, APPLICABILITY_STATES.NOT_APPLICABLE);
        assert(res.value.trace.length === 4);
    });

    it('detecta contradicciones entre afirmación y negación o valores distintos del mismo campo', () => {
        const conflictBool = normalizeToIr({
            irId: 'norm-conflict-1',
            createdAt: '2026-12-01T23:00:00Z',
            targetProfile: BASE_PROFILE,
            entries: [
                {
                    domain: 'managementAccess',
                    field: 'httpServer',
                    value: true,
                    valueType: 'boolean',
                    provenance: { sourceType: 'cli-line', sourceRef: 'L5' }
                },
                {
                    domain: 'managementAccess',
                    field: 'httpServer',
                    negated: true,
                    provenance: { sourceType: 'cli-line', sourceRef: 'L9' }
                }
            ]
        });
        assertEqual(conflictBool.ok, false);
        assertEqual(conflictBool.errors[0].code, NORMALIZER_ERROR_CODES.CONTRADICTION_DETECTED);

        const conflictScalar = normalizeToIr({
            irId: 'norm-conflict-2',
            createdAt: '2026-12-01T23:00:00Z',
            targetProfile: BASE_PROFILE,
            entries: [
                {
                    domain: 'managementAccess',
                    field: 'sshVersion',
                    value: 1,
                    valueType: 'integer',
                    provenance: { sourceType: 'cli-line', sourceRef: 'L2' }
                },
                {
                    domain: 'managementAccess',
                    field: 'sshVersion',
                    value: 2,
                    valueType: 'integer',
                    provenance: { sourceType: 'cli-line', sourceRef: 'L8' }
                }
            ]
        });
        assertEqual(conflictScalar.ok, false);
        assertEqual(conflictScalar.errors[0].code, NORMALIZER_ERROR_CODES.CONTRADICTION_DETECTED);
    });

    it('rechaza valores ambiguos en lugar de convertirlos o adivinar', () => {
        const res = normalizeToIr({
            irId: 'norm-ambig',
            createdAt: '2026-12-01T23:00:00Z',
            targetProfile: BASE_PROFILE,
            entries: [
                {
                    domain: 'managementAccess',
                    field: 'sshEnabled',
                    value: 'maybe-later',
                    valueType: 'boolean',
                    provenance: { sourceType: 'builder-field', sourceRef: 'ssh-toggle' }
                }
            ]
        });
        assertEqual(res.ok, false);
        assertEqual(res.errors[0].code, NORMALIZER_ERROR_CODES.AMBIGUOUS_VALUE);
    });

    it('redacta secretos introducidos accidentalmente antes de construir el IR', () => {
        const res = normalizeToIr({
            irId: 'norm-secret',
            createdAt: '2026-12-01T23:00:00Z',
            targetProfile: BASE_PROFILE,
            entries: [
                {
                    domain: 'localAuthAndAaa',
                    field: 'enableSecret',
                    isRedacted: true,
                    provenance: {
                        sourceType: 'cli-line',
                        sourceRef: 'L4',
                        redactedSnippet: 'enable secret ExposedPass99'
                    }
                }
            ]
        });
        assertEqual(res.ok, true);
        const node = res.value.document.sections.localAuthAndAaa.enableSecret;
        assertEqual(node.knowledgeState, KNOWLEDGE_STATES.PRESENT);
        assertEqual(node.value, null);
        assertEqual(node.redaction.isRedacted, true);
        assert(!node.provenance.redactedSnippet.includes('ExposedPass99'));
    });

    it('redacta automáticamente campos cuyo nombre sea credencial sensible con valor literal', () => {
        const res = normalizeToIr({
            irId: 'norm-sens-field',
            createdAt: '2026-12-01T23:00:00Z',
            targetProfile: BASE_PROFILE,
            entries: [
                {
                    domain: 'localAuthAndAaa',
                    field: 'password',
                    value: 'BareLiteralPassword123',
                    valueType: 'string',
                    provenance: {
                        sourceType: 'builder-field',
                        sourceRef: 'pwd-input',
                        redactedSnippet: 'BareLiteralPassword123'
                    }
                }
            ]
        });

        assertEqual(res.ok, true);
        const pwdNode = res.value.document.sections.localAuthAndAaa.password;
        assertEqual(pwdNode.knowledgeState, KNOWLEDGE_STATES.PRESENT);
        assertEqual(pwdNode.value, null);
        assertEqual(pwdNode.redaction.isRedacted, true);
        assert(!JSON.stringify(res.value.document).includes('BareLiteralPassword123'));
    });

    it('rechaza __proto__/constructor en dominios y contradicciones sobre unknown', () => {
        const protoRes = normalizeToIr({
            irId: 'norm-proto',
            createdAt: '2026-12-01T23:00:00Z',
            targetProfile: BASE_PROFILE,
            entries: [
                {
                    domain: '__proto__',
                    field: 'sshVersion',
                    value: 2,
                    provenance: { sourceType: 'cli-line', sourceRef: 'L1' }
                }
            ]
        });
        assertEqual(protoRes.ok, false);
        assertEqual(protoRes.errors[0].code, ERROR_CODES.JSON_PROTOTYPE_POLLUTION);

        const unknownConflict = normalizeToIr({
            irId: 'norm-unk-conflict',
            createdAt: '2026-12-01T23:00:00Z',
            targetProfile: BASE_PROFILE,
            entries: [
                {
                    domain: 'managementAccess',
                    field: 'sshVersion',
                    knowledgeState: KNOWLEDGE_STATES.UNKNOWN,
                    negated: true
                }
            ]
        });
        assertEqual(unknownConflict.ok, false);
        assertEqual(unknownConflict.errors[0].code, NORMALIZER_ERROR_CODES.CONTRADICTION_DETECTED);

        const unknownOnly = normalizeToIr({
            irId: 'norm-unk-app',
            createdAt: '2026-12-01T23:00:00Z',
            targetProfile: BASE_PROFILE,
            entries: [
                {
                    domain: 'snmp',
                    field: 'v3Only',
                    knowledgeState: KNOWLEDGE_STATES.UNKNOWN
                }
            ]
        });
        assertEqual(unknownOnly.ok, true);
        assertEqual(unknownOnly.value.document.applicabilityByDomain.snmp, APPLICABILITY_STATES.UNDETERMINED);

        const undefinedOptionalKeys = normalizeToIr({
            irId: 'norm-undef-opt',
            createdAt: '2026-12-01T23:00:00Z',
            targetProfile: BASE_PROFILE,
            entries: [
                {
                    domain: 'managementAccess',
                    field: 'httpServer',
                    negated: true,
                    value: undefined,
                    knowledgeState: undefined,
                    provenance: { sourceType: 'cli-line', sourceRef: 'L1', redactedSnippet: 'no ip http server' }
                }
            ]
        });
        assertEqual(undefinedOptionalKeys.ok, true);
        assertEqual(undefinedOptionalKeys.value.document.sections.managementAccess.httpServer.knowledgeState, KNOWLEDGE_STATES.NULL);
    });

    it('preserva domain/field cuando una entrada tiene knowledgeState present y secreto inline sin doble conteo', () => {
        const inlineWithState = normalizeToIr({
            irId: 'norm-inline-present',
            createdAt: '2026-12-01T23:00:00Z',
            targetProfile: BASE_PROFILE,
            entries: [
                {
                    domain: 'localAuthAndAaa',
                    field: 'customToken',
                    knowledgeState: KNOWLEDGE_STATES.PRESENT,
                    value: 'Bearer SecretToken1234',
                    valueType: 'string',
                    provenance: {
                        sourceType: 'cli-line',
                        sourceRef: 'L1',
                        redactedSnippet: 'Authorization: Bearer SecretToken1234'
                    }
                }
            ]
        });

        assertEqual(inlineWithState.ok, true);
        const tokenNode = inlineWithState.value.document.sections.localAuthAndAaa.customToken;
        assertEqual(tokenNode.knowledgeState, KNOWLEDGE_STATES.PRESENT);
        assertEqual(tokenNode.value, null);
        assertEqual(tokenNode.redaction.isRedacted, true);
        assertEqual(inlineWithState.value.document.sourceMetadata.secretsRedactedCount, 1);
        assert(!JSON.stringify(inlineWithState.value.document).includes('SecretToken1234'));

        const sensitiveFieldNoDoubleCount = normalizeToIr({
            irId: 'norm-sensitive-count',
            createdAt: '2026-12-01T23:00:00Z',
            targetProfile: BASE_PROFILE,
            entries: [
                {
                    domain: 'localAuthAndAaa',
                    field: 'password',
                    knowledgeState: KNOWLEDGE_STATES.PRESENT,
                    value: 'BarePass987',
                    valueType: 'string',
                    provenance: {
                        sourceType: 'cli-line',
                        sourceRef: 'L2',
                        redactedSnippet: 'enable secret BarePass987'
                    }
                }
            ]
        });

        assertEqual(sensitiveFieldNoDoubleCount.ok, true);
        assertEqual(sensitiveFieldNoDoubleCount.value.document.sourceMetadata.secretsRedactedCount, 1);
        assert(!JSON.stringify(sensitiveFieldNoDoubleCount.value.document).includes('BarePass987'));
    });
});
