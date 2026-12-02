import { describe, it, assert, assertEqual } from '../test-harness.js';
import { ERROR_CODES } from '../../src/core/common/errors.js';
import { COMPLETENESS_STATES, REDACTED_MARKER, SUPPORTED_VENDORS } from '../../src/core/ir/ir-schema.js';
import {
    createProvenance,
    createPresentValue,
    createRedactedValue,
    createIrDocument
} from '../../src/core/ir/ir-value.js';
import {
    COMPARATOR_ERROR_CODES,
    compareIrDocuments
} from '../../src/core/comparator/ir-comparator.js';
import { CHANGE_TYPES } from '../../src/core/comparator/difference-engine.js';
import { CHANGE_CERTAINTIES, SECURITY_DIRECTIONS, SECURITY_IMPACTS } from '../../src/core/comparator/change-classifier.js';

describe('IRComparator y ComparisonReportBuilder (Fase 6)', () => {
    it('rechaza plataformas incompatibles, versiones fuera de alcance y entradas maliciosas', () => {
        const prov = createProvenance({ sourceType: 'cli-line', sourceRef: 'L1' });

        const ciscoIr = createIrDocument({
            irId: 'cmp-cisco',
            createdAt: '2026-12-02T09:20:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S' },
            sections: { managementAccess: { hostname: createPresentValue('C1', prov) } }
        });

        const mtIr = createIrDocument({
            irId: 'cmp-mt',
            createdAt: '2026-12-02T09:20:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: SUPPORTED_VENDORS.MIKROTIK, osFamily: 'routeros', osVersion: '7.16' },
            sections: { managementAccess: { sshStrongCrypto: createPresentValue(true, prov) } }
        });

        const mismatch = compareIrDocuments(ciscoIr, mtIr);
        assertEqual(mismatch.ok, false);
        assertEqual(mismatch.errors[0].code, COMPARATOR_ERROR_CODES.PLATFORM_MISMATCH);

        const badVer = createIrDocument({
            irId: 'cmp-v6',
            createdAt: '2026-12-02T09:20:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: SUPPORTED_VENDORS.MIKROTIK, osFamily: 'routeros', osVersion: '6.49.10' },
            sections: { managementAccess: { sshStrongCrypto: createPresentValue(true, prov) } }
        });
        const verErr = compareIrDocuments(mtIr, badVer);
        assertEqual(verErr.ok, false);
        assertEqual(verErr.errors[0].code, COMPARATOR_ERROR_CODES.UNSUPPORTED_VERSION);

        const maliciousIr = JSON.parse('{"__proto__":{"polluted":true}}');
        const malRes = compareIrDocuments(ciscoIr, maliciousIr);
        assertEqual(malRes.ok, false);
        assertEqual(malRes.errors[0].code, ERROR_CODES.JSON_PROTOTYPE_POLLUTION);
    });

    it('compara configuraciones idénticas, preserva procedencia, redacta secretos y mantiene determinismo', () => {
        const prov1 = createProvenance({ sourceType: 'cli-line', sourceRef: 'L10', redactedSnippet: 'strong-crypto=yes' });
        const provLeak = createProvenance({
            sourceType: 'cli-line',
            sourceRef: 'L11',
            redactedSnippet: 'snmp-server community SecretLeakInProv99! RO'
        });

        const mtBase = createIrDocument({
            irId: 'mt-same-a',
            createdAt: '2026-12-02T09:20:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: SUPPORTED_VENDORS.MIKROTIK, osFamily: 'routeros', osVersion: '7.16' },
            sections: {
                managementAccess: {
                    sshStrongCrypto: createPresentValue(true, prov1),
                    ipServices: createPresentValue(
                        [
                            { name: 'www', disabled: true },
                            { name: 'ssh', disabled: false, address: ['10.1.0.0/24', '10.2.0.0/24'] }
                        ],
                        prov1
                    )
                },
                snmp: {
                    communities: createRedactedValue(provLeak, { security: 'private', addresses: '10.1.0.0/24' })
                }
            }
        });

        const mtCloneDifferentOrder = createIrDocument({
            irId: 'mt-same-b',
            createdAt: '2026-12-02T09:20:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: SUPPORTED_VENDORS.MIKROTIK, osFamily: 'routeros', osVersion: '7.16' },
            sections: {
                snmp: {
                    communities: createRedactedValue(provLeak, { security: 'private', addresses: '10.1.0.0/24' })
                },
                managementAccess: {
                    ipServices: createPresentValue(
                        [
                            { name: 'ssh', address: ['10.2.0.0/24', '10.1.0.0/24'], disabled: false },
                            { name: 'www', disabled: true }
                        ],
                        prov1
                    ),
                    sshStrongCrypto: createPresentValue(true, prov1)
                }
            }
        });

        const run1 = compareIrDocuments(mtBase, mtCloneDifferentOrder);
        const run2 = compareIrDocuments(mtBase, mtCloneDifferentOrder);
        assertEqual(run1.ok, true);
        assertEqual(run2.ok, true);
        assertEqual(JSON.stringify(run1.value), JSON.stringify(run2.value));

        const report = run1.value;
        assertEqual(report.comparisonSchemaVersion, '1.0.0');
        assertEqual(report.localOnly, true);
        assertEqual(report.generationAuthorized, false);
        assertEqual(report.commandGenerationExecuted, false);
        assertEqual(report.deviceExecutionSupported, false);
        assertEqual(report.remoteExecutionAttempted, false);

        // sshStrongCrypto e ipServices -> unchanged; snmp.communities redactado -> not-comparable sin filtrar secreto
        assertEqual(report.summary.byChangeType[CHANGE_TYPES.UNCHANGED], 2);
        assertEqual(report.summary.byChangeType[CHANGE_TYPES.NOT_COMPARABLE], 1);
        assertEqual(report.summary.byChangeType[CHANGE_TYPES.MODIFIED], 0);
        assert(!JSON.stringify(report).includes('SecretLeakInProv99!'));
        assert(JSON.stringify(report).includes(REDACTED_MARKER));
    });

    it('marca incertidumbre cuando una IR está truncada o es parcial y clasifica debilitamiento crítico', () => {
        const prov = createProvenance({ sourceType: 'cli-line', sourceRef: 'L2' });
        const completeBase = createIrDocument({
            irId: 'mt-comp-base',
            createdAt: '2026-12-02T09:20:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: { vendor: SUPPORTED_VENDORS.MIKROTIK, osFamily: 'routeros', osVersion: '7.14' },
            sections: {
                managementAccess: {
                    sshStrongCrypto: createPresentValue(true, prov),
                    ipServices: createPresentValue([{ name: 'telnet', disabled: true }], prov)
                }
            }
        });

        const truncatedTarget = createIrDocument({
            irId: 'mt-trunc-target',
            createdAt: '2026-12-02T09:20:00Z',
            completeness: COMPLETENESS_STATES.TRUNCATED,
            targetProfile: { vendor: SUPPORTED_VENDORS.MIKROTIK, osFamily: 'routeros', osVersion: '7.16' },
            sections: {
                managementAccess: {
                    ipServices: createPresentValue([{ name: 'telnet', disabled: false }], prov)
                }
            },
            unrecognizedLines: [{ lineNumber: 9, redactedText: '/routing ospf instance add name=default' }]
        });

        const res = compareIrDocuments(completeBase, truncatedTarget);
        assertEqual(res.ok, true);
        const rep = res.value;
        const byPath = new Map(rep.differences.map((d) => [d.canonicalPath, d]));

        assertEqual(byPath.get('managementAccess.ipServices').changeType, CHANGE_TYPES.MODIFIED);
        assertEqual(byPath.get('managementAccess.ipServices').securityImpact, SECURITY_IMPACTS.CRITICAL);
        assertEqual(byPath.get('managementAccess.ipServices').securityDirection, SECURITY_DIRECTIONS.WEAKENING);

        // sshStrongCrypto omitido en IR truncado -> removed pero con certeza uncertain
        assertEqual(byPath.get('managementAccess.sshStrongCrypto').changeType, CHANGE_TYPES.REMOVED);
        assertEqual(byPath.get('managementAccess.sshStrongCrypto').certainty, CHANGE_CERTAINTIES.UNCERTAIN);

        assert(rep.integrityWarnings.some((w) => w.includes('truncated')));
        assert(rep.integrityWarnings.some((w) => w.includes('versiones objetivo difieren')));
        assertEqual(rep.unrecognizedLinesComparison.targetLines.length, 1);
    });
});
