import { describe, it, assert, assertEqual } from '../test-harness.js';
import { ERROR_CODES } from '../../src/core/common/errors.js';
import { OPERATIONAL_LIMITS } from '../../src/core/common/limits.js';
import { COMPLETENESS_STATES, REDACTED_MARKER, SUPPORTED_VENDORS } from '../../src/core/ir/ir-schema.js';
import {
    IMPORTER_ERROR_CODES,
    createDefaultParserRegistry,
    importCliConfigText,
    importJsonIrText,
    readLocalBrowserFileControlled
} from '../../src/core/importer/config-importer.js';

describe('ConfigImporter — Importación local controlada, límites y seguridad (Fase 5)', () => {
    it('inicializa ParserRegistry por defecto únicamente con adaptadores Cisco IOS 15.x y MikroTik RouterOS 7.x', () => {
        const regRes = createDefaultParserRegistry();
        assertEqual(regRes.ok, true);
        const ids = regRes.value.listRegisteredAdapters();
        assert(ids.includes('cisco-ios-15-adapter'));
        assert(ids.includes('mikrotik-ros-7-adapter'));
    });

    it('lee Blob/File local aplicando límite de tamaño previo y rechaza entradas vacías o nulas', async () => {
        const invalidRes = await readLocalBrowserFileControlled({ size: 10 });
        assertEqual(invalidRes.ok, false);
        assertEqual(invalidRes.errors[0].code, IMPORTER_ERROR_CODES.INVALID_LOCAL_FILE);

        const emptyBlob = new Blob([''], { type: 'text/plain' });
        const emptyRes = await readLocalBrowserFileControlled(emptyBlob);
        assertEqual(emptyRes.ok, false);
        assertEqual(emptyRes.errors[0].code, ERROR_CODES.EMPTY_REQUIRED_VALUE);

        const bigBlob = new Blob(['x'.repeat(2048)], { type: 'text/plain' });
        const overRes = await readLocalBrowserFileControlled(bigBlob, { maxBytes: 1024 });
        assertEqual(overRes.ok, false);
        assertEqual(overRes.errors[0].code, ERROR_CODES.SIZE_LIMIT_EXCEEDED);

        const okBlob = new Blob(['hostname R-LOCAL\nip ssh version 2'], { type: 'text/plain' });
        const okRes = await readLocalBrowserFileControlled(okBlob, { maxBytes: OPERATIONAL_LIMITS.CLI_MAX_BYTES });
        assertEqual(okRes.ok, true);
        assertEqual(okRes.value.byteSize, okBlob.size);
    });

    it('impide versiones fuera de alcance, exceso de límites CLI y caracteres binarios de control', () => {
        const badVer = importCliConfigText({
            rawText: 'hostname R1\nip ssh version 2',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '12.4(24)T' }
        });
        assertEqual(badVer.ok, false);
        assertEqual(badVer.errors[0].code, IMPORTER_ERROR_CODES.UNSUPPORTED_TARGET_VERSION);

        const badCtrl = importCliConfigText({
            rawText: 'hostname R1\x00\nip ssh version 2',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S' }
        });
        assertEqual(badCtrl.ok, false);
        assertEqual(badCtrl.errors[0].code, ERROR_CODES.FORBIDDEN_CONTROL_CHAR);

        const tooManyLines = importCliConfigText({
            rawText: 'hostname R1\n' + Array(20005).fill('!').join('\n'),
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S' }
        });
        assertEqual(tooManyLines.ok, false);
        assertEqual(tooManyLines.errors[0].code, ERROR_CODES.LINE_COUNT_EXCEEDED);
    });

    it('importa JSON IR legado mediante SafeJSON, redactando secretos y rechazando prototype pollution', () => {
        const polluted = importJsonIrText({
            rawJsonText: '{"__proto__":{"x":1}}'
        });
        assertEqual(polluted.ok, false);
        assertEqual(polluted.errors[0].code, ERROR_CODES.JSON_PROTOTYPE_POLLUTION);

        const legacyJson = JSON.stringify({
            irSchemaVersion: '0.1.0',
            metadata: {
                irId: 'legacy-imp-01',
                createdAt: '2026-12-02T09:00:00Z',
                inputOrigin: 'parser',
                completeness: COMPLETENESS_STATES.PARTIAL,
                targetProfile: {
                    vendor: SUPPORTED_VENDORS.CISCO,
                    osFamily: 'ios',
                    osVersion: '15.5(1)S'
                }
            },
            sections: {
                localAuthAndAaa: {
                    enableSecret: {
                        knowledgeState: 'present',
                        value: 'RawLegacySecret!88',
                        provenance: {
                            sourceType: 'cli-line',
                            sourceRef: 'L5',
                            redactedSnippet: null,
                            parserRuleId: null,
                            negationObserved: false
                        }
                    }
                }
            },
            customVendorNote: 'preserve-me'
        });

        const impOk = importJsonIrText({ rawJsonText: legacyJson });
        assertEqual(impOk.ok, true);
        assertEqual(impOk.value.localOnly, true);
        assertEqual(impOk.value.remoteTransmissionAttempted, false);
        assertEqual(impOk.value.migrationReport.targetVersion, '1.0.0');
        assertEqual(impOk.value.migrationReport.hasPreservedUnknownFields, true);
        assertEqual(impOk.value.document.sections.localAuthAndAaa.enableSecret.value, null);
        assertEqual(impOk.value.document.sections.localAuthAndAaa.enableSecret.redaction.isRedacted, true);
        assert(!JSON.stringify(impOk.value).includes('RawLegacySecret!88'));
        assert(impOk.value.warnings.some((w) => w.includes('campos desconocidos')));
        assert(REDACTED_MARKER === '[REDACTED]');
    });
});
