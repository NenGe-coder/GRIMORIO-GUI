import { describe, it, assert, assertEqual } from '../test-harness.js';
import {
    KNOWLEDGE_STATES,
    COMPLETENESS_STATES,
    APPLICABILITY_STATES,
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
import { loadCapabilityMatrices } from '../../src/core/capabilities/capability-loader.js';
import { createCapabilityRegistry } from '../../src/core/capabilities/capability-registry.js';
import {
    evaluateGenerationGate,
    authorizeGeneration,
    GATE_ERROR_CODES
} from '../../src/core/generation/generation-gate.js';

function buildSyntheticVerifiedCiscoMatrix() {
    return {
        matrixSchemaVersion: '1.2.0',
        vendor: 'cisco',
        osFamily: 'ios',
        targetVersionScope: '15.x',
        profileStatus: 'verified',
        capabilities: [
            {
                capabilityId: 'mgmt.ssh.version_enforcement',
                domain: 'managementAccess',
                featureName: 'SSH v2',
                introducedIn: '15.x',
                documentedVersionScope: 'Cisco IOS 15M&T',
                validatedVersion: '15.5(1)S',
                osVersionConstraint: '15.x',
                hardwareFamily: 'IOS 15.x',
                releaseConstraints: ['Requiere claves RSA'],
                cryptoPackageRequirements: ['Requiere paquete -k9'],
                compatibility: 'compatible',
                documentedSyntax: ['ip ssh version 2'],
                commandMode: 'global (config#)',
                docReferences: [
                    {
                        publisher: 'Cisco Systems',
                        officialUrl: 'https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/s1/sec-s1-cr-book/sec-s1-cr-i3.html',
                        documentTitle: 'Cisco IOS Security Command Reference',
                        sectionOrCommand: 'ip ssh version',
                        applicableVersion: 'Cisco IOS 15M&T',
                        sourceVerification: 'direct-url-observed-in-search'
                    }
                ],
                testFixtureIds: ['fixture-synthetic-ssh-v2'],
                verificationStatus: 'verified'
            }
        ]
    };
}

describe('GenerationGate: autorización estricta basada en capacidades verificadas e IR', () => {
    it('mantiene la generación estrictamente bloqueada con las matrices reales actuales (0 verificadas)', async () => {
        const loaded = await loadCapabilityMatrices({
            urls: [
                '../data/capabilities/cisco-ios-15.json',
                '../data/capabilities/mikrotik-ros-7.json'
            ]
        });
        assertEqual(loaded.ok, true);

        const registry = createCapabilityRegistry();
        for (const m of loaded.value) {
            const regRes = registry.registerMatrix(m);
            assertEqual(regRes.ok, true, regRes.errors ? JSON.stringify(regRes.errors) : 'registerMatrix');
        }

        const prov = createProvenance({
            sourceType: 'builder-field',
            sourceRef: 'ctrl-1',
            redactedSnippet: 'ip ssh version 2'
        });
        const provNull = createProvenance({
            sourceType: 'builder-field',
            sourceRef: 'ctrl-2',
            negationObserved: true
        });
        const ir = createIrDocument({
            irId: 'gate-real-01',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: {
                vendor: SUPPORTED_VENDORS.CISCO,
                osFamily: 'ios',
                osVersion: '15.5(1)S',
                hardwareFamily: 'Catalyst-L2',
                licenseTier: 'universalk9'
            },
            applicabilityByDomain: {
                managementAccess: APPLICABILITY_STATES.APPLICABLE,
                interfacesAndSegmentation: APPLICABILITY_STATES.APPLICABLE,
                loggingAndNtp: APPLICABILITY_STATES.UNDETERMINED
            },
            domainCompleteness: {
                managementAccess: COMPLETENESS_STATES.COMPLETE,
                interfacesAndSegmentation: COMPLETENESS_STATES.COMPLETE,
                loggingAndNtp: COMPLETENESS_STATES.PARTIAL
            },
            sections: {
                managementAccess: {
                    sshVersion: createPresentValue(2, prov),
                    httpEnabled: createNullValue(provNull)
                },
                interfacesAndSegmentation: {
                    switchportMode: createPresentValue('access', prov)
                },
                loggingAndNtp: {
                    ntpServer: createUnknownValue()
                }
            }
        });

        const evalRes = evaluateGenerationGate(ir, registry);
        assertEqual(evalRes.ok, true, evalRes.errors ? JSON.stringify(evalRes.errors) : 'evalRes');
        assertEqual(evalRes.value.authorized, false);
        assertEqual(evalRes.value.generationAllowed, false);
        assertEqual(evalRes.value.commandGenerationExecuted, false);
        assertEqual(evalRes.value.authorizedFields.length, 0);
        assertEqual(evalRes.value.blockedFields.length, 3);
        assertEqual(evalRes.value.explicitlyDisabledFields.length, 1);
        assertEqual(evalRes.value.unknownFields.length, 1);

        const strictRes = authorizeGeneration(ir, registry);
        assertEqual(strictRes.ok, false);
        assertEqual(strictRes.errors[0].code, GATE_ERROR_CODES.GENERATION_BLOCKED);
    });

    it('rechaza IR truncado, plataformas no soportadas, versiones incompatibles y secretos redactados', () => {
        const registry = createCapabilityRegistry();
        registry.registerMatrix(buildSyntheticVerifiedCiscoMatrix());

        const prov = createProvenance({ sourceType: 'cli-line', sourceRef: 'L1' });

        const truncatedIr = createIrDocument({
            irId: 'gate-trunc',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.TRUNCATED,
            targetProfile: {
                vendor: 'cisco',
                osFamily: 'ios',
                osVersion: '15.5(1)S',
                licenseTier: 'universalk9'
            },
            sections: {
                managementAccess: { sshVersion: createPresentValue(2, prov) }
            }
        });
        const truncRes = authorizeGeneration(truncatedIr, registry, { requireComplete: false });
        assertEqual(truncRes.ok, false);
        assertEqual(truncRes.errors[0].code, GATE_ERROR_CODES.TRUNCATED_IR_BLOCKED);

        const badVerIr = createIrDocument({
            irId: 'gate-badver',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: {
                vendor: 'cisco',
                osFamily: 'ios',
                osVersion: '12.4(24)T'
            },
            sections: {
                managementAccess: { sshVersion: createPresentValue(2, prov) }
            }
        });
        const verRes = authorizeGeneration(badVerIr, registry);
        assertEqual(verRes.ok, false);
        assertEqual(verRes.errors[0].code, 'NCA_CAP_UNSUPPORTED_VERSION');

        const redactedSecretIr = createIrDocument({
            irId: 'gate-secret',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: {
                vendor: 'cisco',
                osFamily: 'ios',
                osVersion: '15.5(1)S',
                licenseTier: 'universalk9'
            },
            sections: {
                managementAccess: {
                    sshVersion: createPresentValue(2, prov),
                    enableSecret: createRedactedValue(prov)
                }
            }
        });
        const secGate = evaluateGenerationGate(redactedSecretIr, registry);
        assertEqual(secGate.ok, true);
        assertEqual(secGate.value.authorized, false);
        assertEqual(secGate.value.redactedFields.length, 1);
        assert(secGate.value.blockReasons.includes('redacted-secret-present'));
    });

    it('autoriza únicamente capacidades con estado verified, evidencia válida y versión/licencia compatibles', () => {
        const registry = createCapabilityRegistry();
        registry.registerMatrix(buildSyntheticVerifiedCiscoMatrix());

        const prov = createProvenance({
            sourceType: 'builder-field',
            sourceRef: 'ctrl-ssh',
            redactedSnippet: 'ip ssh version 2'
        });

        const noCryptoIr = createIrDocument({
            irId: 'gate-nocrypto',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: {
                vendor: 'cisco',
                osFamily: 'ios',
                osVersion: '15.5(1)S',
                licenseTier: 'ipbase-npe'
            },
            sections: {
                managementAccess: {
                    sshVersion: createPresentValue(2, prov)
                }
            }
        });
        const noCryptoRes = authorizeGeneration(noCryptoIr, registry);
        assertEqual(noCryptoRes.ok, false);
        assertEqual(noCryptoRes.errors[0].code, GATE_ERROR_CODES.GENERATION_BLOCKED);

        const validIr = createIrDocument({
            irId: 'gate-ok',
            createdAt: '2026-12-01T23:00:00Z',
            completeness: COMPLETENESS_STATES.COMPLETE,
            targetProfile: {
                vendor: 'cisco',
                osFamily: 'ios',
                osVersion: '15.5(1)S',
                licenseTier: 'advsecurityk9'
            },
            sections: {
                managementAccess: {
                    sshVersion: createPresentValue(2, prov),
                    bannerNotice: createUnknownValue()
                }
            }
        });
        const authRes = authorizeGeneration(validIr, registry);
        assertEqual(authRes.ok, true);
        assertEqual(authRes.value.authorized, true);
        assertEqual(authRes.value.commandGenerationExecuted, false);
        assertEqual(authRes.value.authorizedFields.length, 1);
        assertEqual(authRes.value.authorizedFields[0].capabilityId, 'mgmt.ssh.version_enforcement');
        assertEqual(authRes.value.unknownFields.length, 1);

        const strictUnknownRes = authorizeGeneration(validIr, registry, { strictUnknown: true });
        assertEqual(strictUnknownRes.ok, false);
        assertEqual(strictUnknownRes.errors[0].code, GATE_ERROR_CODES.GENERATION_BLOCKED);
    });
});
