import { describe, it, assert, assertEqual } from '../test-harness.js';
import { ERROR_CODES } from '../../src/core/common/errors.js';
import {
    parseCapabilityMatrixJson,
    validateCapabilityMatrix,
    loadCapabilityMatrices,
    CAPABILITY_LOADER_ERROR_CODES,
    CAPABILITY_VERIFICATION_STATES
} from '../../src/core/capabilities/capability-loader.js';
import {
    createCapabilityRegistry,
    CAPABILITY_REGISTRY_ERROR_CODES
} from '../../src/core/capabilities/capability-registry.js';

function buildMinimalValidMatrix(overrides = {}) {
    return {
        matrixSchemaVersion: '1.2.0',
        vendor: 'cisco',
        osFamily: 'ios',
        targetVersionScope: '15.x',
        profileStatus: 'provisional',
        capabilities: [
            {
                capabilityId: 'mgmt.ssh.version_enforcement',
                domain: 'managementAccess',
                featureName: 'SSH v2',
                introducedIn: '15.x',
                documentedVersionScope: 'Cisco IOS 15M&T',
                validatedVersion: null,
                osVersionConstraint: '15.x',
                hardwareFamily: 'IOS 15.x',
                releaseConstraints: ['Requiere -k9'],
                cryptoPackageRequirements: ['Requiere -k9'],
                compatibility: 'provisional',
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
                testFixtureIds: [],
                verificationStatus: 'provisional'
            }
        ],
        ...overrides
    };
}

describe('CapabilityLoader y CapabilityRegistry (Fase 3 Etapa 2)', () => {
    it('carga y valida vía fetch las matrices reales sin ninguna capacidad verificada', async () => {
        const res = await loadCapabilityMatrices({
            urls: [
                '../data/capabilities/cisco-ios-15.json',
                '../data/capabilities/mikrotik-ros-7.json'
            ]
        });

        assertEqual(res.ok, true);
        assertEqual(res.value.length, 2);

        const cisco = res.value[0];
        const mikrotik = res.value[1];
        assertEqual(cisco.vendor, 'cisco');
        assertEqual(cisco.stats.total, 12);
        assertEqual(cisco.stats.verifiedCount, 0);
        assertEqual(cisco.stats.provisionalCount, 11);
        assertEqual(cisco.stats.unknownCount, 1);

        assertEqual(mikrotik.vendor, 'mikrotik');
        assertEqual(mikrotik.stats.total, 10);
        assertEqual(mikrotik.stats.verifiedCount, 0);
        assertEqual(mikrotik.stats.provisionalCount, 10);
        assertEqual(mikrotik.stats.unknownCount, 0);
    });

    it('rechaza matrices manipuladas (generationAllowed, verified sin evidencia, prototype pollution y versión incompatible)', () => {
        const withGenAllowed = buildMinimalValidMatrix({ generationAllowed: true });
        const resGen = validateCapabilityMatrix(withGenAllowed);
        assertEqual(resGen.ok, false);
        assertEqual(resGen.errors[0].code, CAPABILITY_LOADER_ERROR_CODES.TAMPERED_OR_UNVERIFIED_EVIDENCE);

        const fakeVerifiedNoEvidence = buildMinimalValidMatrix();
        fakeVerifiedNoEvidence.capabilities[0].verificationStatus = 'verificado';
        const resFake = validateCapabilityMatrix(fakeVerifiedNoEvidence);
        assertEqual(resFake.ok, false);
        assertEqual(resFake.errors[0].code, CAPABILITY_LOADER_ERROR_CODES.TAMPERED_OR_UNVERIFIED_EVIDENCE);

        const badMajor = parseCapabilityMatrixJson(JSON.stringify(buildMinimalValidMatrix({ matrixSchemaVersion: '2.0.0' })));
        assertEqual(badMajor.ok, false);
        assertEqual(badMajor.errors[0].code, CAPABILITY_LOADER_ERROR_CODES.UNSUPPORTED_MATRIX_VERSION);

        const polluted = parseCapabilityMatrixJson('{"__proto__":{"polluted":true}}');
        assertEqual(polluted.ok, false);
        assertEqual(polluted.errors[0].code, ERROR_CODES.JSON_PROTOTYPE_POLLUTION);
    });

    it('consulta capacidades reales respetando versiones Cisco 15.3(3)M vs 15.3(3)M3 y chips MikroTik', async () => {
        const loaded = await loadCapabilityMatrices({
            urls: [
                '../data/capabilities/cisco-ios-15.json',
                '../data/capabilities/mikrotik-ros-7.json'
            ]
        });
        assertEqual(loaded.ok, true);

        const registry = createCapabilityRegistry();
        for (const matrix of loaded.value) {
            const regRes = registry.registerMatrix(matrix);
            assertEqual(regRes.ok, true);
        }

        const dupRes = registry.registerMatrix(loaded.value[0]);
        assertEqual(dupRes.ok, false);
        assertEqual(dupRes.errors[0].code, CAPABILITY_REGISTRY_ERROR_CODES.DUPLICATE_MATRIX);

        const badCiscoVer = registry.queryCapabilities({
            vendor: 'cisco',
            osFamily: 'ios',
            osVersion: '12.4(24)T'
        });
        assertEqual(badCiscoVer.ok, false);
        assertEqual(badCiscoVer.errors[0].code, CAPABILITY_REGISTRY_ERROR_CODES.UNSUPPORTED_VERSION);

        const badMikrotikVer = registry.queryCapabilities({
            vendor: 'mikrotik',
            osFamily: 'routeros',
            osVersion: '6.49.10'
        });
        assertEqual(badMikrotikVer.ok, false);
        assertEqual(badMikrotikVer.errors[0].code, CAPABILITY_REGISTRY_ERROR_CODES.UNSUPPORTED_VERSION);

        const userOn1533M = registry.resolveFieldCapability({
            vendor: 'cisco',
            osFamily: 'ios',
            osVersion: '15.3(3)M',
            domain: 'localAuthAndAaa',
            field: 'usernameAlgorithmType'
        });
        assertEqual(userOn1533M.ok, true);
        assertEqual(userOn1533M.value.capability.normalizedStatus, CAPABILITY_VERIFICATION_STATES.PROVISIONAL);
        assertEqual(userOn1533M.value.compatibility.versionStatus, 'compatible');

        const enableOn1533M = registry.resolveFieldCapability({
            vendor: 'cisco',
            osFamily: 'ios',
            osVersion: '15.3(3)M',
            domain: 'localAuthAndAaa',
            field: 'enableAlgorithmType'
        });
        assertEqual(enableOn1533M.ok, true);
        assertEqual(enableOn1533M.value.compatibility.versionStatus, 'incompatible-version');

        const enableOn1533M3 = registry.resolveFieldCapability({
            vendor: 'cisco',
            osFamily: 'ios',
            osVersion: '15.3(3)M3',
            domain: 'localAuthAndAaa',
            field: 'enableAlgorithmType'
        });
        assertEqual(enableOn1533M3.ok, true);
        assertEqual(enableOn1533M3.value.compatibility.versionStatus, 'compatible');

        const swOnLegacy = registry.resolveFieldCapability({
            vendor: 'mikrotik',
            osFamily: 'routeros',
            osVersion: '7.16',
            hardwareFamily: 'CRS1xx',
            domain: 'interfacesAndSegmentation',
            field: 'bridgeVlanFiltering'
        });
        assertEqual(swOnLegacy.ok, true);
        assertEqual(swOnLegacy.value.compatibility.hardwareStatus, 'compatible');

        const hwOnLegacy = registry.resolveFieldCapability({
            vendor: 'mikrotik',
            osFamily: 'routeros',
            osVersion: '7.16',
            hardwareFamily: 'CRS1xx',
            domain: 'interfacesAndSegmentation',
            field: 'bridgeVlanHardwareOffload'
        });
        assertEqual(hwOnLegacy.ok, true);
        assertEqual(hwOnLegacy.value.compatibility.hardwareStatus, 'incompatible-hardware');

        const hwOn88E6393X = registry.resolveFieldCapability({
            vendor: 'mikrotik',
            osFamily: 'routeros',
            osVersion: '7.16',
            hardwareFamily: '88E6393X',
            domain: 'interfacesAndSegmentation',
            field: 'bridgeVlanHardwareOffload'
        });
        assertEqual(hwOn88E6393X.ok, true);
        assertEqual(hwOn88E6393X.value.compatibility.hardwareStatus, 'compatible');
        assertEqual(hwOn88E6393X.value.capability.normalizedStatus, CAPABILITY_VERIFICATION_STATES.PROVISIONAL);

        const ambiguousLookup = registry.resolveFieldCapability({
            vendor: 'cisco',
            osFamily: 'ios',
            osVersion: '15.5(1)S',
            domain: 'managementAccess',
            field: 'ambiguousField',
            fieldCapabilityMap: {
                'cisco::ios': {
                    'managementAccess.ambiguousField': ['mgmt.ssh.version_enforcement', 'mgmt.vty.transport_input']
                }
            }
        });
        assertEqual(ambiguousLookup.ok, false);
        assertEqual(ambiguousLookup.errors[0].code, CAPABILITY_REGISTRY_ERROR_CODES.AMBIGUOUS_CAPABILITY);
    });
});
