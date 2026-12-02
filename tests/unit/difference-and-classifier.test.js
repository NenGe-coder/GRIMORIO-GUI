import { describe, it, assert, assertEqual } from '../test-harness.js';
import {
    COMPLETENESS_STATES,
    KNOWLEDGE_STATES,
    REDACTED_MARKER,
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
import {
    CHANGE_TYPES,
    canonicalValuesEqual,
    computeIrDifferences
} from '../../src/core/comparator/difference-engine.js';
import {
    CHANGE_CERTAINTIES,
    SECURITY_DIRECTIONS,
    SECURITY_IMPACTS,
    classifyDifferences
} from '../../src/core/comparator/change-classifier.js';

describe('DifferenceEngine y ChangeClassifier (Fase 6)', () => {
    it('detecta added, removed, modified, unchanged y nunca iguala unknown, null ni secretos redactados', () => {
        const provA = createProvenance({ sourceType: 'cli-line', sourceRef: 'L1', redactedSnippet: 'base' });
        const provB = createProvenance({ sourceType: 'cli-line', sourceRef: 'L2', redactedSnippet: 'target' });
        const provNull = createProvenance({ sourceType: 'cli-line', sourceRef: 'L3', negationObserved: true });

        const irA = createIrDocument({
            irId: 'diff-a',
            createdAt: '2026-12-02T09:20:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S' },
            sections: {
                managementAccess: {
                    hostname: createPresentValue('EDGE-01', provA),
                    httpEnabled: createPresentValue(true, provA),
                    httpsEnabled: createPresentValue(true, provA),
                    sshVersion: createUnknownValue(provA)
                },
                localAuthAndAaa: {
                    aaaNewModel: createNullValue(provNull),
                    enableSecret: createRedactedValue(provA, { algorithm: 'md5' })
                },
                snmp: {
                    communities: createRedactedValue(provA, { accessMode: 'ro', hasAcl: true })
                }
            }
        });

        const irB = createIrDocument({
            irId: 'diff-b',
            createdAt: '2026-12-02T09:20:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S' },
            sections: {
                managementAccess: {
                    hostname: createPresentValue('EDGE-01', provB),
                    httpEnabled: createNullValue(provNull),
                    sshVersion: createUnknownValue(provB)
                },
                localAuthAndAaa: {
                    aaaNewModel: createNullValue(provNull),
                    enableSecret: createRedactedValue(provB, { algorithm: 'scrypt' }),
                    servicePasswordEncryption: createPresentValue(true, provB)
                },
                snmp: {
                    communities: createRedactedValue(provB, { accessMode: 'ro', hasAcl: true })
                }
            }
        });

        const diffRes = computeIrDifferences(irA, irB);
        assertEqual(diffRes.ok, true);
        const classified = classifyDifferences(diffRes.value);
        const byPath = new Map(classified.map((d) => [d.canonicalPath, d]));

        // Present literal == present literal -> unchanged / confirmed
        assertEqual(byPath.get('managementAccess.hostname').changeType, CHANGE_TYPES.UNCHANGED);
        assertEqual(byPath.get('managementAccess.hostname').equalityConfirmed, true);
        assertEqual(byPath.get('managementAccess.hostname').certainty, CHANGE_CERTAINTIES.CONFIRMED);

        // Removed / added
        assertEqual(byPath.get('managementAccess.httpsEnabled').changeType, CHANGE_TYPES.REMOVED);
        assertEqual(byPath.get('localAuthAndAaa.servicePasswordEncryption').changeType, CHANGE_TYPES.ADDED);

        // HTTP true -> explicit-null -> modified / hardening / high
        assertEqual(byPath.get('managementAccess.httpEnabled').changeType, CHANGE_TYPES.MODIFIED);
        assertEqual(byPath.get('managementAccess.httpEnabled').securityDirection, SECURITY_DIRECTIONS.HARDENING);
        assertEqual(byPath.get('managementAccess.httpEnabled').securityImpact, SECURITY_IMPACTS.HIGH);

        // unknown vs unknown MUST NOT be unchanged
        assertEqual(byPath.get('managementAccess.sshVersion').changeType, CHANGE_TYPES.NOT_COMPARABLE);
        assertEqual(byPath.get('managementAccess.sshVersion').equalityConfirmed, false);
        assertEqual(byPath.get('managementAccess.sshVersion').certainty, CHANGE_CERTAINTIES.UNCERTAIN);

        // explicit null vs null MUST NOT be assumed equal
        assertEqual(byPath.get('localAuthAndAaa.aaaNewModel').changeType, CHANGE_TYPES.NOT_COMPARABLE);
        assertEqual(byPath.get('localAuthAndAaa.aaaNewModel').equalityConfirmed, false);

        // redacted enableSecret md5 -> scrypt -> metadata modified, plaintext unverified, hardening
        assertEqual(byPath.get('localAuthAndAaa.enableSecret').changeType, CHANGE_TYPES.MODIFIED);
        assertEqual(byPath.get('localAuthAndAaa.enableSecret').secretEqualityVerified, false);
        assertEqual(byPath.get('localAuthAndAaa.enableSecret').securityDirection, SECURITY_DIRECTIONS.HARDENING);
        assertEqual(byPath.get('localAuthAndAaa.enableSecret').baseline.valueSummary, REDACTED_MARKER);

        // redacted snmp communities with identical metadata -> NOT comparable in plaintext!
        assertEqual(byPath.get('snmp.communities').changeType, CHANGE_TYPES.NOT_COMPARABLE);
        assertEqual(byPath.get('snmp.communities').secretEqualityVerified, false);
        assertEqual(byPath.get('snmp.communities').equalityConfirmed, false);
    });

    it('evita falsos positivos por orden, duplicados, formatos equivalentes y alias; detecta orden ACL y contradicciones', () => {
        const prov = createProvenance({ sourceType: 'cli-line', sourceRef: 'L1' });

        // Misma equivalencia semántica con alias y distinto orden de protocolos/servicios
        const ir1 = createIrDocument({
            irId: 'fmt-1',
            createdAt: '2026-12-02T09:20:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S' },
            sections: {
                managementAccess: {
                    httpServer: createPresentValue(false, prov),
                    sshVersion: createPresentValue({ version: 2 }, prov),
                    vtyTransportInput: createPresentValue({ firstLine: 0, lastLine: 4, protocols: ['telnet', 'ssh', 'ssh'] }, prov)
                },
                loggingAndNtp: {
                    loggingHost: createPresentValue('192.0.2.50', prov)
                },
                l3Filtering: {
                    standardAccessList: createPresentValue(
                        { nameOrNumber: '10', entries: [{ action: 'permit', source: { host: '10.0.0.1' } }, { action: 'deny', source: 'any' }] },
                        prov
                    )
                }
            }
        });

        const ir2 = createIrDocument({
            irId: 'fmt-2',
            createdAt: '2026-12-02T09:20:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S' },
            sections: {
                managementAccess: {
                    httpEnabled: createPresentValue(false, prov),
                    sshVersion: createPresentValue(2, prov),
                    transportInput: createPresentValue({ lastLine: 4, protocols: ['SSH', 'telnet'], firstLine: 0 }, prov)
                },
                loggingAndNtp: {
                    loggingHost: createPresentValue({ host: '192.0.2.50' }, prov)
                },
                l3Filtering: {
                    ipAccessListStandard: createPresentValue(
                        { nameOrNumber: '10', entries: [{ action: 'deny', source: 'any' }, { action: 'permit', source: { host: '10.0.0.1' } }] },
                        prov
                    )
                }
            }
        });

        const diffRes = computeIrDifferences(ir1, ir2);
        assertEqual(diffRes.ok, true);
        const byPath = new Map(diffRes.value.map((d) => [d.canonicalPath, d]));

        // Alias + formato equivalente + orden set VTY -> sin falsos positivos (todos unchanged!)
        assertEqual(byPath.get('managementAccess.httpEnabled').changeType, CHANGE_TYPES.UNCHANGED);
        assertEqual(byPath.get('managementAccess.sshVersion').changeType, CHANGE_TYPES.UNCHANGED);
        assertEqual(byPath.get('managementAccess.vtyTransportInput').changeType, CHANGE_TYPES.UNCHANGED);
        assertEqual(byPath.get('loggingAndNtp.loggingHost').changeType, CHANGE_TYPES.UNCHANGED);

        // El orden secuencial de reglas ACL SÍ altera la política -> modified
        assertEqual(byPath.get('l3Filtering.standardAccessList').changeType, CHANGE_TYPES.MODIFIED);
        assertEqual(canonicalValuesEqual(['ssh', 'telnet'], ['TELNET', 'ssh', 'ssh'], 'managementAccess.vtyTransportInput.protocols'), true);

        // Contradicción interna entre alias en el mismo IR -> not-comparable con alias-contradiction
        const irContradictory = createIrDocument({
            irId: 'fmt-contra',
            createdAt: '2026-12-02T09:20:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S' },
            sections: {
                managementAccess: {
                    httpServer: createPresentValue(true, prov),
                    httpEnabled: createPresentValue(false, prov)
                }
            }
        });
        const contraDiff = computeIrDifferences(irContradictory, ir2);
        assertEqual(contraDiff.ok, true);
        const httpDiff = contraDiff.value.find((d) => d.canonicalPath === 'managementAccess.httpEnabled');
        assertEqual(httpDiff.changeType, CHANGE_TYPES.NOT_COMPARABLE);
        assertEqual(httpDiff.uncertaintyReason, 'alias-contradiction-detected');
    });
});
