import { describe, it, assert, assertEqual } from '../test-harness.js';
import { ERROR_CODES } from '../../src/core/common/errors.js';
import { OPERATIONAL_LIMITS } from '../../src/core/common/limits.js';
import { COMPLETENESS_STATES, REDACTED_MARKER, SUPPORTED_VENDORS } from '../../src/core/ir/ir-schema.js';
import { loadCapabilityMatrices } from '../../src/core/capabilities/capability-loader.js';
import { createCapabilityRegistry } from '../../src/core/capabilities/capability-registry.js';
import {
    importAndAuditConfig,
    importCliConfigText,
    importJsonIrText
} from '../../src/core/importer/config-importer.js';
import { compareIrDocumentsWithAudit } from '../../src/core/comparator/ir-comparator.js';
import {
    buildExportFilename,
    exportContentControlled,
    exportIrDocumentControlled,
    formatAuditReportAsText,
    formatComparisonReportAsText,
    getPendingExportUrlCount,
    prepareAuditJsonExport,
    prepareComparisonJsonExport,
    revokeAllPendingExportUrls
} from '../../src/infrastructure/export/file-exporter.js';

describe('Suite integral Fase 8: Consolidación de exportaciones, seguridad E2E y rendimiento medido', () => {
    it('exporta IR JSON reimportable, auditoría JSON/TXT y comparación JSON/TXT con metadatos, estados inciertos y errores controlados', async () => {
        const matricesRes = await loadCapabilityMatrices({
            urls: [
                '../data/capabilities/cisco-ios-15.json',
                '../data/capabilities/mikrotik-ros-7.json'
            ]
        });
        assertEqual(matricesRes.ok, true);
        const reg = createCapabilityRegistry();
        matricesRes.value.forEach((m) => reg.registerMatrix(m));

        const cliA = [
            'version 15.5',
            'hostname CORE-EXP',
            'enable algorithm-type md5 secret SecretExportE2E_A!',
            'ip http server',
            'snmp-server community CommLeakExp! RW',
            'radius-server host 10.0.0.5 key RadKeySecretExp99!',
            'banner login ^Bearer tok_exp_12345678^',
            '--More--'
        ].join('\n');

        const cliB = [
            'version 15.5',
            'hostname CORE-EXP',
            'enable algorithm-type scrypt secret SecretExportE2E_B!',
            'no ip http server',
            'ip ssh version 2',
            'snmp-server community CommLeakExp2! RO 10'
        ].join('\n');

        const resA = importAndAuditConfig({
            irId: 'p8-exp-a',
            createdAt: '2026-12-02T09:50:00Z',
            rawText: cliA,
            sourceMode: 'full',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S', licenseTier: 'universalk9' },
            capabilityRegistry: reg
        });
        const impB = importCliConfigText({
            irId: 'p8-exp-b',
            createdAt: '2026-12-02T09:50:00Z',
            rawText: cliB,
            sourceMode: 'full',
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S', licenseTier: 'universalk9' }
        });
        assertEqual(resA.ok, true);
        assertEqual(impB.ok, true);

        const irDocA = resA.value.importResult.document;
        const irExport = exportIrDocumentControlled(irDocA, { triggerDownload: false, revokeDelayMs: 5000 });
        assertEqual(irExport.ok, true);
        assert(irExport.value.filename.startsWith('netconfig-ir-cisco-p8-exp-a'));

        // Reimportación round-trip de IR exportada
        const reimported = importJsonIrText({ rawJsonText: irExport.value.previewText });
        assertEqual(reimported.ok, true);
        assertEqual(reimported.value.document.sourceMetadata.completeness, COMPLETENESS_STATES.TRUNCATED);

        // Exportación Auditoría JSON + TXT
        const auditJsonExp = exportContentControlled({
            content: prepareAuditJsonExport(resA.value.auditReport),
            mimeType: 'application/json;charset=utf-8',
            filename: buildExportFilename('audit', { vendor: 'cisco', irId: 'p8-exp-a', ext: 'json' }),
            triggerDownload: false
        });
        const auditTxtExp = exportContentControlled({
            content: formatAuditReportAsText(resA.value.auditReport),
            mimeType: 'text/plain;charset=utf-8',
            filename: buildExportFilename('audit', { vendor: 'cisco', irId: 'p8-exp-a', ext: 'txt' }),
            triggerDownload: false
        });
        assertEqual(auditJsonExp.ok, true);
        assertEqual(auditTxtExp.ok, true);
        assert(auditTxtExp.value.previewText.includes('Completitud: truncated'));
        assert(auditTxtExp.value.previewText.includes('unknown'));
        assert(auditTxtExp.value.previewText.includes('Evidencia:'));

        // Exportación Comparación JSON + TXT
        const cmpRes = compareIrDocumentsWithAudit(irDocA, impB.value.document, { capabilityRegistry: reg });
        assertEqual(cmpRes.ok, true);
        const cmpJsonExp = exportContentControlled({
            content: prepareComparisonJsonExport(cmpRes.value),
            mimeType: 'application/json;charset=utf-8',
            filename: buildExportFilename('compare', { vendor: 'cisco', irId: 'p8-exp-a', targetId: 'p8-exp-b', ext: 'json' }),
            triggerDownload: false
        });
        const cmpTxtExp = exportContentControlled({
            content: formatComparisonReportAsText(cmpRes.value),
            mimeType: 'text/plain;charset=utf-8',
            filename: buildExportFilename('compare', { vendor: 'cisco', irId: 'p8-exp-a', targetId: 'p8-exp-b', ext: 'txt' }),
            triggerDownload: false
        });
        assertEqual(cmpJsonExp.ok, true);
        assertEqual(cmpTxtExp.ok, true);
        assert(cmpTxtExp.value.previewText.includes('igualdadConfirmada='));

        // Cero secretos en todas las exportaciones
        const allOutputs = [
            irExport.value.previewText,
            auditJsonExp.value.previewText,
            auditTxtExp.value.previewText,
            cmpJsonExp.value.previewText,
            cmpTxtExp.value.previewText
        ].join('\n');
        assert(!allOutputs.includes('SecretExportE2E_A!'));
        assert(!allOutputs.includes('SecretExportE2E_B!'));
        assert(!allOutputs.includes('CommLeakExp!'));
        assert(!allOutputs.includes('RadKeySecretExp99!'));
        assert(!allOutputs.includes('tok_exp_12345678'));
        assert(allOutputs.includes(REDACTED_MARKER));

        // Manejo controlado de JSON inválido o prototype pollution al exportar
        const badJsonExp = exportContentControlled({ content: '{malformed', mimeType: 'application/json', triggerDownload: false });
        assertEqual(badJsonExp.ok, false);
        assertEqual(badJsonExp.errors[0].code, ERROR_CODES.JSON_MALFORMED);

        const protoJsonExp = exportContentControlled({ content: '{"__proto__":{"x":1}}', mimeType: 'application/json', triggerDownload: false });
        assertEqual(protoJsonExp.ok, false);
        assertEqual(protoJsonExp.errors[0].code, ERROR_CODES.JSON_PROTOTYPE_POLLUTION);

        // Liberación verificada de ObjectURLs pendientes
        assert(getPendingExportUrlCount() >= 1);
        revokeAllPendingExportUrls();
        assertEqual(getPendingExportUrlCount(), 0);
    });

    it('mide rendimiento real en entradas pequeñas, medianas, cercanas al límite y ciclos repetidos con liberación', async () => {
        const matricesRes = await loadCapabilityMatrices({
            urls: [
                '../data/capabilities/cisco-ios-15.json',
                '../data/capabilities/mikrotik-ros-7.json'
            ]
        });
        assertEqual(matricesRes.ok, true);
        const reg = createCapabilityRegistry();
        matricesRes.value.forEach((m) => reg.registerMatrix(m));

        const makeCiscoCli = (unrecognizedCount) => {
            const lines = [
                'version 15.5',
                'hostname BENCH-IOS',
                'enable algorithm-type scrypt secret BenchEnablePass99!',
                'ip ssh version 2',
                'no ip http server',
                'line vty 0 4',
                ' transport input ssh',
                '!',
                'ntp server 192.0.2.10'
            ];
            for (let i = 0; i < unrecognizedCount; i += 1) {
                lines.push(`description interface-port-${i}-benchmark-padding-config`);
            }
            return lines.join('\n');
        };

        const smallCli = makeCiscoCli(10);
        const mediumCli = makeCiscoCli(2500);
        const nearLimitCli = makeCiscoCli(18000); // 18,009 líneas (~890 KiB) cercano al límite 20,000 / 1 MiB

        const t0 = performance.now();
        const rSmall = importAndAuditConfig({
            irId: 'bench-small',
            createdAt: '2026-12-02T09:50:00Z',
            rawText: smallCli,
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S', licenseTier: 'universalk9' },
            capabilityRegistry: reg
        });
        const tSmallMs = Number((performance.now() - t0).toFixed(2));
        assertEqual(rSmall.ok, true);

        const t1 = performance.now();
        const rMed = importAndAuditConfig({
            irId: 'bench-med',
            createdAt: '2026-12-02T09:50:00Z',
            rawText: mediumCli,
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S', licenseTier: 'universalk9' },
            capabilityRegistry: reg
        });
        const tMedMs = Number((performance.now() - t1).toFixed(2));
        assertEqual(rMed.ok, true);

        const t2 = performance.now();
        const rNear = importAndAuditConfig({
            irId: 'bench-near',
            createdAt: '2026-12-02T09:50:00Z',
            rawText: nearLimitCli,
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S', licenseTier: 'universalk9' },
            capabilityRegistry: reg
        });
        const tNearMs = Number((performance.now() - t2).toFixed(2));
        assertEqual(rNear.ok, true);

        const t3 = performance.now();
        const cmpNear = compareIrDocumentsWithAudit(
            rMed.value.importResult.document,
            rNear.value.importResult.document,
            { capabilityRegistry: reg }
        );
        const tCmpMs = Number((performance.now() - t3).toFixed(2));
        assertEqual(cmpNear.ok, true);

        const t4 = performance.now();
        for (let i = 0; i < 20; i += 1) {
            const c = importAndAuditConfig({
                irId: `bench-loop-${i}`,
                createdAt: '2026-12-02T09:50:00Z',
                rawText: smallCli,
                targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S', licenseTier: 'universalk9' },
                capabilityRegistry: reg
            });
            assertEqual(c.ok, true);
            const ex = exportIrDocumentControlled(c.value.importResult.document, { triggerDownload: false, revokeDelayMs: 1000 });
            assertEqual(ex.ok, true);
        }
        revokeAllPendingExportUrls();
        const tLoop20Ms = Number((performance.now() - t4).toFixed(2));
        assertEqual(getPendingExportUrlCount(), 0);

        // Exceso por encima de límite sigue bloqueado rápidamente
        const overBytesRes = importCliConfigText({
            irId: 'bench-over',
            createdAt: '2026-12-02T09:50:00Z',
            rawText: 'a'.repeat(OPERATIONAL_LIMITS.CLI_MAX_BYTES + 10),
            targetProfile: { vendor: SUPPORTED_VENDORS.CISCO, osFamily: 'ios', osVersion: '15.5(1)S' }
        });
        assertEqual(overBytesRes.ok, false);
        assertEqual(overBytesRes.errors[0].code, ERROR_CODES.SIZE_LIMIT_EXCEEDED);

        const metrics = {
            smallLines: smallCli.split('\n').length,
            smallMs: tSmallMs,
            mediumLines: mediumCli.split('\n').length,
            mediumMs: tMedMs,
            nearLimitLines: nearLimitCli.split('\n').length,
            nearLimitBytes: new TextEncoder().encode(nearLimitCli).length,
            nearLimitMs: tNearMs,
            compareNearLimitMs: tCmpMs,
            loop20CyclesMs: tLoop20Ms
        };

        if (typeof globalThis !== 'undefined') {
            globalThis.__phase8Benchmarks = metrics;
        }
        assert(Number.isFinite(tNearMs) && tNearMs >= 0);
    });
});
