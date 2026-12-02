import { describe, it, assert, assertEqual } from '../test-harness.js';
import {
    buildStructuredPlanFromIr,
    buildIrFromGuidedDraft,
    BUILDER_ERROR_CODES
} from '../../src/core/builder/config-builder.js';
import {
    KNOWLEDGE_STATES,
    COMPLETENESS_STATES,
    SUPPORTED_VENDORS
} from '../../src/core/ir/ir-schema.js';
import {
    createProvenance,
    createPresentValue,
    createNullValue,
    createUnknownValue,
    createRedactedValue,
    createIrDocument
} from '../../src/core/ir/ir-value.js';
import { ERROR_CODES } from '../../src/core/common/errors.js';

const TARGET_PROFILE = {
    vendor: SUPPORTED_VENDORS.CISCO,
    osFamily: 'ios',
    osVersion: '15.x',
    hardwareFamily: null,
    licenseTier: null
};

describe('ConfigBuilder: infraestructura estructurada y validación previa', () => {
    it('construye un plan estructurado desde un IR validado sin ejecutar comandos ni conectarse a equipos', () => {
        const prov = createProvenance({
            sourceType: 'builder-field',
            sourceRef: 'ctrl-ssh',
            redactedSnippet: 'ssh v2'
        });
        const provOff = createProvenance({
            sourceType: 'builder-field',
            sourceRef: 'ctrl-http',
            negationObserved: true
        });
        const ir = createIrDocument({
            irId: 'bld-001',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: TARGET_PROFILE,
            applicabilityByDomain: { managementAccess: 'applicable' },
            domainCompleteness: { managementAccess: 'complete' },
            sections: {
                managementAccess: {
                    sshVersion: createPresentValue(2, prov),
                    httpEnabled: createNullValue(provOff),
                    bannerNotice: createUnknownValue()
                }
            }
        });

        const res = buildStructuredPlanFromIr(ir, {
            requiredPaths: ['managementAccess.sshVersion'],
            requireComplete: true
        });

        assertEqual(res.ok, true);
        assertEqual(res.value.readyFields.length, 1);
        assertEqual(res.value.explicitlyDisabledFields.length, 1);
        assertEqual(res.value.unknownFields.length, 1);
        assertEqual(res.value.deviceExecutionSupported, false);
        assertEqual(res.value.commandGenerationExecuted, false);
    });

    it('rechaza un IR inválido antes de construir el plan', () => {
        const res = buildStructuredPlanFromIr({ bad: true });
        assertEqual(res.ok, false);
        assertEqual(res.errors[0].code, ERROR_CODES.IR_INVALID_SCHEMA);
    });

    it('rechaza datos insuficientes si falta un campo requerido o está en unknown o redactado', () => {
        const prov = createProvenance({ sourceType: 'cli-line', sourceRef: 'L1' });
        const ir = createIrDocument({
            irId: 'bld-002',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.PARTIAL,
            targetProfile: TARGET_PROFILE,
            applicabilityByDomain: { managementAccess: 'applicable', localAuthAndAaa: 'applicable' },
            domainCompleteness: { managementAccess: 'partial', localAuthAndAaa: 'partial' },
            sections: {
                managementAccess: {
                    sshVersion: createUnknownValue()
                },
                localAuthAndAaa: {
                    enableSecret: createRedactedValue(prov)
                }
            }
        });

        const missingReq = buildStructuredPlanFromIr(ir, {
            requiredPaths: ['managementAccess.nonExistent'],
            allowEmptyPlan: true
        });
        assertEqual(missingReq.ok, false);
        assertEqual(missingReq.errors[0].code, BUILDER_ERROR_CODES.INSUFFICIENT_DATA);

        const unknownReq = buildStructuredPlanFromIr(ir, {
            requiredPaths: ['managementAccess.sshVersion'],
            allowEmptyPlan: true
        });
        assertEqual(unknownReq.ok, false);
        assertEqual(unknownReq.errors[0].code, BUILDER_ERROR_CODES.INSUFFICIENT_DATA);

        const redactedReq = buildStructuredPlanFromIr(ir, {
            requiredPaths: ['localAuthAndAaa.enableSecret'],
            allowEmptyPlan: true
        });
        assertEqual(redactedReq.ok, false);
        assertEqual(redactedReq.errors[0].code, BUILDER_ERROR_CODES.REDACTED_SECRET_REQUIRED);

        const truncatedReq = buildStructuredPlanFromIr(ir, {
            requireComplete: true,
            allowEmptyPlan: true
        });
        assertEqual(truncatedReq.ok, false);
        assertEqual(truncatedReq.errors[0].code, BUILDER_ERROR_CODES.TRUNCATED_IR_NOT_BUILDABLE);
    });

    it('construye un IR válido desde un borrador guiado preservando unknown y null explícito', () => {
        const res = buildIrFromGuidedDraft({
            irId: 'draft-001',
            createdAt: '2026-12-01T23:00:00Z',
            targetProfile: TARGET_PROFILE,
            fields: [
                {
                    controlId: 'ssh-v',
                    domain: 'managementAccess',
                    field: 'sshVersion',
                    value: 2,
                    valueType: 'integer'
                },
                {
                    controlId: 'telnet-off',
                    domain: 'managementAccess',
                    field: 'telnetEnabled',
                    knowledgeState: KNOWLEDGE_STATES.NULL
                },
                {
                    controlId: 'ntp-unk',
                    domain: 'loggingAndNtp',
                    field: 'ntpServer',
                    knowledgeState: KNOWLEDGE_STATES.UNKNOWN
                }
            ]
        });

        assertEqual(res.ok, true);
        assertEqual(res.value.document.sections.managementAccess.sshVersion.value, 2);
        assertEqual(res.value.document.sections.managementAccess.telnetEnabled.knowledgeState, KNOWLEDGE_STATES.NULL);
        assertEqual(res.value.document.sections.loggingAndNtp.ntpServer.knowledgeState, KNOWLEDGE_STATES.UNKNOWN);
    });

    it('rechaza contradicciones en borradores guiados y redacta campos sensibles entrantes', () => {
        const contradictoryDraft = buildIrFromGuidedDraft({
            irId: 'draft-bad',
            createdAt: '2026-12-01T23:00:00Z',
            targetProfile: TARGET_PROFILE,
            fields: [
                {
                    controlId: 'bad-1',
                    domain: 'managementAccess',
                    field: 'sshVersion',
                    knowledgeState: KNOWLEDGE_STATES.UNKNOWN,
                    disabled: true
                }
            ]
        });
        assertEqual(contradictoryDraft.ok, false);
        assertEqual(contradictoryDraft.errors[0].code, BUILDER_ERROR_CODES.INVALID_DRAFT);

        const secretDraft = buildIrFromGuidedDraft({
            irId: 'draft-sec',
            createdAt: '2026-12-01T23:00:00Z',
            targetProfile: TARGET_PROFILE,
            fields: [
                {
                    controlId: 'pwd-1',
                    domain: 'localAuthAndAaa',
                    field: 'apiKey',
                    value: 'BuilderRawApiSecret99',
                    valueType: 'string'
                }
            ]
        });
        assertEqual(secretDraft.ok, true);
        assertEqual(secretDraft.value.document.sections.localAuthAndAaa.apiKey.value, null);
        assertEqual(secretDraft.value.document.sections.localAuthAndAaa.apiKey.redaction.isRedacted, true);
        assert(!JSON.stringify(secretDraft.value.document).includes('BuilderRawApiSecret99'));
    });
});
